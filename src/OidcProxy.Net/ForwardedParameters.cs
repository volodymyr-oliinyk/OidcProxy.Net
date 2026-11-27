using Microsoft.AspNetCore.Http;

namespace OidcProxy.Net;

/// <summary>
/// Identity-provider-specific query parameters the proxy passes through, each limited to configured values:
/// <list type="bullet">
/// <item>authorize parameters: from a login request (/start, /sign_in, /native/start) into the authorization
/// request, for example Keycloak's kc_action;</item>
/// <item>callback parameters: from the identity provider's callback to the page or app the login returns to, for
/// example Keycloak's kc_action_status. Only for logins that forwarded at least one authorize parameter.</item>
/// </list>
/// </summary>
internal sealed class ForwardedParameters
{
    public static readonly ForwardedParameters None = new(
        new Dictionary<string, HashSet<string>>(), new Dictionary<string, HashSet<string>>());

    private static readonly IReadOnlyDictionary<string, string> NoParameters = new Dictionary<string, string>();

    // Parameters the proxy or the OAuth/OIDC protocol owns. Forwarding them would let a caller change the client,
    // the redirect, the scopes or the PKCE/state binding of the login.
    private static readonly HashSet<string> ReservedAuthorizeParameters = new(StringComparer.OrdinalIgnoreCase)
    {
        "response_type", "response_mode", "client_id", "client_secret", "client_assertion", "client_assertion_type",
        "redirect_uri", "scope", "state", "nonce", "code_challenge", "code_challenge_method", "code_verifier",
        "request", "request_uri", "grant_type", "code",
        // The proxy's own login parameters.
        "rd", "landingpage"
    };

    // Parameters the proxy itself puts on the app redirect, or that carry the result of the login.
    private static readonly HashSet<string> ReservedCallbackParameters = new(StringComparer.OrdinalIgnoreCase)
    {
        "code", "state", "error", "error_description", "error_uri", "iss", "session_state"
    };

    private readonly IReadOnlyDictionary<string, HashSet<string>> _authorize;
    private readonly IReadOnlyDictionary<string, HashSet<string>> _callback;

    private ForwardedParameters(IReadOnlyDictionary<string, HashSet<string>> authorize,
        IReadOnlyDictionary<string, HashSet<string>> callback)
    {
        _authorize = authorize;
        _callback = callback;
    }

    public IReadOnlyCollection<string> AuthorizeParameterNames => _authorize.Keys.ToArray();

    public IReadOnlyCollection<string> CallbackParameterNames => _callback.Keys.ToArray();

    /// <summary>
    /// Validates the configuration. Throws a NotSupportedException for a reserved or empty name, a parameter
    /// without allowed values, or callback parameters without any authorize parameter.
    /// </summary>
    public static ForwardedParameters Create(IEnumerable<KeyValuePair<string, string[]>>? authorizeParameters,
        IEnumerable<KeyValuePair<string, string[]>>? callbackParameters)
    {
        var authorize = ToAllowList(authorizeParameters, ReservedAuthorizeParameters, "ForwardedAuthorizeParameters");
        var callback = ToAllowList(callbackParameters, ReservedCallbackParameters, "ForwardedCallbackParameters");

        if (authorize.Count == 0 && callback.Count > 0)
        {
            throw ConfigurationError("ForwardedCallbackParameters are only passed on for logins that forwarded an " +
                                     "authorize parameter. Configure ForwardedAuthorizeParameters too.");
        }

        return authorize.Count == 0 ? None : new ForwardedParameters(authorize, callback);
    }

    /// <summary>
    /// Reads the configured authorize parameters from a login request. Returns true with the parameters to forward
    /// (empty when the request carries none of them). Returns false, with the name of the offending parameter, when
    /// a configured parameter is repeated or has a value outside its allow-list. Other query parameters are ignored.
    /// </summary>
    public bool TryReadAuthorizeParameters(IQueryCollection query,
        out IReadOnlyDictionary<string, string> parameters,
        out string? rejectedParameter)
    {
        parameters = NoParameters;
        rejectedParameter = null;

        Dictionary<string, string>? found = null;
        foreach (var (name, allowedValues) in _authorize)
        {
            if (!query.TryGetValue(name, out var values))
            {
                continue;
            }

            if (values.Count != 1 || values[0] is not { } value || !allowedValues.Contains(value))
            {
                rejectedParameter = name;
                return false;
            }

            found ??= new Dictionary<string, string>(StringComparer.Ordinal);
            found[name] = value;
        }

        if (found != null)
        {
            parameters = found;
        }

        return true;
    }

    /// <summary>
    /// The configured callback parameters present on the identity provider's callback with an allowed value.
    /// Repeated or unknown values are dropped.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>> ReadCallbackParameters(IQueryCollection query)
    {
        var result = new List<KeyValuePair<string, string>>();
        foreach (var (name, allowedValues) in _callback)
        {
            var values = query[name];
            if (values.Count == 1 && values[0] is { } value && allowedValues.Contains(value))
            {
                result.Add(KeyValuePair.Create(name, value));
            }
        }

        return result;
    }

    /// <summary>
    /// Adds query parameters to a relative URL, keeping its path, its other query parameters and its fragment.
    /// A parameter the URL already carries is replaced.
    /// </summary>
    public static string AppendToUrl(string url, IReadOnlyList<KeyValuePair<string, string>> parameters)
    {
        if (parameters.Count == 0)
        {
            return url;
        }

        var fragmentStart = url.IndexOf('#');
        var fragment = fragmentStart < 0 ? string.Empty : url[fragmentStart..];
        var withoutFragment = fragmentStart < 0 ? url : url[..fragmentStart];

        var queryStart = withoutFragment.IndexOf('?');
        var path = queryStart < 0 ? withoutFragment : withoutFragment[..queryStart];
        var query = queryStart < 0 ? string.Empty : withoutFragment[(queryStart + 1)..];

        var names = parameters.Select(p => p.Key).ToHashSet(StringComparer.Ordinal);
        var merged = query
            .Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Where(p => !names.Contains(Uri.UnescapeDataString(p.Split('=', 2)[0])))
            .Concat(parameters.Select(p => $"{Uri.EscapeDataString(p.Key)}={Uri.EscapeDataString(p.Value)}"));

        return $"{path}?{string.Join('&', merged)}{fragment}";
    }

    private static Dictionary<string, HashSet<string>> ToAllowList(
        IEnumerable<KeyValuePair<string, string[]>>? parameters,
        HashSet<string> reserved,
        string setting)
    {
        var result = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        if (parameters == null)
        {
            return result;
        }

        foreach (var (rawName, rawValues) in parameters)
        {
            var name = rawName?.Trim();
            if (string.IsNullOrEmpty(name))
            {
                throw ConfigurationError($"{setting} contains an empty parameter name.");
            }

            if (reserved.Contains(name))
            {
                throw ConfigurationError($"{setting} cannot forward \"{name}\": the proxy or the OAuth protocol owns it.");
            }

            var values = (rawValues ?? Array.Empty<string>())
                .Select(v => v?.Trim())
                .Where(v => !string.IsNullOrEmpty(v))
                .Cast<string>()
                .ToHashSet(StringComparer.Ordinal);

            if (values.Count == 0)
            {
                throw ConfigurationError($"{setting}:{name} needs at least one allowed value.");
            }

            result[name] = values;
        }

        return result;
    }

    private static NotSupportedException ConfigurationError(string message)
        => new("GNC-B-5d8e1c4a7b20: Cannot initialize OidcProxy.Net. Invalid forwarded parameters. " + message);
}
