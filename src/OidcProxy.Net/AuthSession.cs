using System.Text.Json;
using Microsoft.AspNetCore.Http;
using OidcProxy.Net.IdentityProviders;
using OidcProxy.Net.Native;
using OidcProxy.Net.OpenIdConnect;

namespace OidcProxy.Net;

internal class AuthSession : IAuthSession
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly IRedirectUriFactory _redirectUriFactory;
    private readonly IIdentityProvider _identityProvider;
    private readonly EndpointName _oidcProxyReservedEndpointName;
    
    private static string DateFormat => "yyyy-MM-dd HH:mm:ss.fff";
    
    private static string VerifierKey => $"{typeof(IIdentityProvider)}-verifier_key";

    public static string TokenKey => $"{typeof(IIdentityProvider)}-token_key";

    private static string IdTokenKey => $"{typeof(IIdentityProvider)}-id_token_key";
    
    private static string RefreshTokenKey => $"{typeof(IIdentityProvider)}-refresh_token_key";
    
    private static string ExpiryKey => $"{typeof(IIdentityProvider)}-expires";
    
    private static string UserPreferredLandingPageKey => $"{typeof(IIdentityProvider)}-user_preferred_landing_page";

    private static string NativeLoginKey => $"{typeof(IIdentityProvider)}-native_login";

    private static string ForwardedParametersKey => $"{typeof(IIdentityProvider)}-forwarded_parameters";

    public ISession Session { get; private set; }
    
    /// <summary>
    /// Creates a new instance of the SessionWrapper class.
    /// </summary>
    /// <param name="httpContextAccessor">An instance of the IHttpContextAccessor to access the session.
    /// To instantiate this class with the ISession directly, use the HttpSession.Create factory method.</param>    /// <param name="redirectUriFactory"></param>
    /// <param name="identityProvider">An instance of the IIdentityProvider interface.</param>
    /// <param name="oidcProxyReservedEndpointName">The path to the oidc-proxy reserved endpoints</param>
    public AuthSession(IHttpContextAccessor httpContextAccessor, 
        IRedirectUriFactory redirectUriFactory,
        IIdentityProvider identityProvider,
        EndpointName oidcProxyReservedEndpointName)
    {
        if (httpContextAccessor.HttpContext?.Session == null)
        {
            throw new NotSupportedException("There is no session.");
        }

        _httpContextAccessor = httpContextAccessor;
        _redirectUriFactory = redirectUriFactory;
        _identityProvider = identityProvider;
        _oidcProxyReservedEndpointName = oidcProxyReservedEndpointName;
        this.Session = httpContextAccessor.HttpContext?.Session!;
    }

    /// <summary>
    /// Replaces the session of this request with the one that is in the store now. The new object has no changes, so
    /// the end of the request does not write these values over a later renewal.
    /// </summary>
    internal async Task ReloadAsync(ISessionReloader sessionReloader)
    {
        Session = await sessionReloader.ReloadAsync(Session);
        _httpContextAccessor.HttpContext!.Session = Session;
    }

    /// <summary>
    /// Checks http session for presence of an `id_token`.
    /// </summary>
    /// <returns>A boolean value indicating whether the http session contains an `id_token`.</returns>
    public bool HasIdToken() => Session.Keys.Contains(IdTokenKey);
    
    /// <summary>
    /// Checks the http-session for presence of an `access_token`.
    /// </summary>
    /// <returns>A boolean value indicating whether the http session contains an `access_token`.</returns>
    public bool HasAccessToken() => Session.Keys.Contains(TokenKey);
    
    /// <summary>
    /// Checks the http-session for presence of an `access_token`.
    /// </summary>
    /// <param name="session">A reference to the http session</param>
    /// <returns>A boolean value indicating whether the http session contains an `access_token`.</returns>
    internal static bool HasAccessToken(ISession session) => session.Keys.Contains(TokenKey);
    
    /// <summary>
    /// Checks the http-session for presence of an `refresh_token`.
    /// </summary>
    /// <returns>A boolean value indicating whether the http session contains an `refresh_token`.</returns>    
    public bool HasRefreshToken() => Session.Keys.Contains(RefreshTokenKey);
    
    /// <summary>
    /// Collects the `id_token` from the http session
    /// </summary>
    /// <returns>Null, or the `id_token`</returns>
    public string? GetIdToken() => Session?.GetString(IdTokenKey);
    
    /// <summary>
    /// Collects the `access_token` from the http session
    /// </summary>
    /// <returns>Null, or the `access_token`</returns>
    public string? GetAccessToken() => GetAccessTokenFromSession(Session);

    /// <summary>
    /// Collects the `access_token` from the http session
    /// </summary>
    /// <param name="session">A reference to the http session</param>
    /// <returns>Null, or the `access_token`</returns>
    internal static string? GetAccessTokenFromSession(ISession session) => session?.GetString(TokenKey);
    
    /// <summary>
    /// Collects the `refresh_token` from the http session
    /// </summary>
    /// <returns>Null, or the `refresh_token`</returns>
    public string? GetRefreshToken() => Session?.GetString(RefreshTokenKey);
    
    /// <summary>
    /// Collects a datetime value from the http session that indicates when the `access_token` expires.
    /// </summary>
    /// <returns>A datetime value from the http session that indicates when the `access_token` expires.</returns>
    public DateTime? GetExpirationDate() => this.GetDateTime(ExpiryKey);
    
    /// <summary>
    /// Increases the value that indicates when the `access_token` expires.
    /// </summary>
    /// <param name="seconds">The number of seconds to prolong the expiration date.</param>
    /// <exception cref="NotSupportedException">Throws a `NotSupportedException` if the date is not present in the http-session</exception>
    internal async Task ProlongExpirationDate(int seconds)
    {
        var current = this.GetDateTime(ExpiryKey);
        if (current == null)
        {
            throw new NotSupportedException("Cannot prolong access token validity. Can only prolong based on expiry date. " +
                                            "But the Expiry was not set in the session.");
        }

        await this.SetDateTimeAsync(ExpiryKey, current.Value.AddSeconds(seconds));
    }
    
    /// <summary>
    /// Collects a value that indicates where the user wants to be redirected after authenticating successfully.
    /// </summary>
    /// <returns>The user-defined landing page.</returns>
    public string? GetUserPreferredLandingPage() => Session?.GetString(UserPreferredLandingPageKey);
    
    /// <summary>
    /// Removes the user-defined landing page from the http session.
    /// </summary>
    public async Task RemoveUserPreferredLandingPageAsyncAsync() => await this.RemoveAsync(UserPreferredLandingPageKey);
    
    /// <summary>
    /// Collects the `code_verifier` that was set when initiating the authorize-request from the http-session.
    /// </summary>
    /// <returns>The `code_verifier` that was set when initiating the authorize-request.</returns>
    public string? GetCodeVerifier() => Session?.GetString(VerifierKey);
    
    /// <summary>
    /// Saves the `code_verifier` to the http-session.
    /// </summary>
    /// <param name="codeVerifier"></param>
    public async Task SetCodeVerifierAsync(string codeVerifier) => await this.SaveAsync(VerifierKey, codeVerifier);
    
    /// <summary>
    /// Removes the `code_verifier` from the http_session.
    /// </summary>
    public async Task RemoveCodeVerifierAsync() => await this.RemoveAsync(VerifierKey);

    /// <summary>
    /// Collects the context of a login that was started by a native application, if any.
    /// </summary>
    public NativeLoginContext? GetNativeLoginContext()
    {
        var json = Session?.GetString(NativeLoginKey);
        if (string.IsNullOrEmpty(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<NativeLoginContext>(json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Stores the context of a login that was started by a native application.
    /// </summary>
    public async Task SetNativeLoginContextAsync(NativeLoginContext context)
        => await this.SaveAsync(NativeLoginKey, JsonSerializer.Serialize(context));

    /// <summary>
    /// Removes the native login context from the http session.
    /// </summary>
    public async Task RemoveNativeLoginContextAsync() => await this.RemoveAsync(NativeLoginKey);

    /// <summary>
    /// The parameters the current login sequence forwarded to the identity provider, or null when it forwarded none.
    /// </summary>
    public IReadOnlyDictionary<string, string>? GetForwardedParameters()
    {
        var json = Session?.GetString(ForwardedParametersKey);
        if (string.IsNullOrEmpty(json))
        {
            return null;
        }

        try
        {
            var parameters = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            return parameters is { Count: > 0 } ? parameters : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Records the parameters the current login sequence forwarded to the identity provider. Empty removes them.
    /// </summary>
    public async Task SetForwardedParametersAsync(IReadOnlyDictionary<string, string> parameters)
        => await this.SaveAsync(ForwardedParametersKey, parameters.Count == 0 ? null : JsonSerializer.Serialize(parameters));

    /// <summary>
    /// Removes the forwarded parameters from the http session.
    /// </summary>
    public async Task RemoveForwardedParametersAsync() => await this.RemoveAsync(ForwardedParametersKey);

    /// <summary>
    /// Save the token response to the Http Session.
    /// </summary>
    /// <param name="tokenResponse">The response received from the /token endpoint.</param>
    public async Task SaveAsync(TokenResponse tokenResponse)
    {
        await this.SaveAsync(TokenKey, tokenResponse.access_token);
        await this.SaveAsync(IdTokenKey, tokenResponse.id_token);
        await this.SaveAsync(RefreshTokenKey, tokenResponse.refresh_token);
        await this.SetDateTimeAsync(ExpiryKey, tokenResponse.ExpiryDate);
    }

    /// <summary>
    /// Updates the `access_token`, the `refresh_token`, and the expiration date in the Http Session.
    /// </summary>
    /// <param name="tokenResponse">The response received from the /token endpoint.</param>
    public async Task UpdateAccessAndRefreshTokenAsync(TokenResponse tokenResponse)
    {
        await this.SaveAsync(TokenKey, tokenResponse.access_token);
        await this.SetDateTimeAsync(ExpiryKey, tokenResponse.ExpiryDate);
        
        if (!string.IsNullOrEmpty(tokenResponse.refresh_token))
        {
            await this.SaveAsync(RefreshTokenKey, tokenResponse.refresh_token);
        }
    }
    
    /// <summary>
    /// Stores the user defined landing page in the the Session.
    /// </summary>
    /// <param name="userPreferredLandingPage">The user preferred landing-page</param>
    /// <exception cref="NotSupportedException">Throws a NotSupportedException if the user-preferred landing page is not defined</exception>
    public async Task SetUserPreferredLandingPageAsync(string? userPreferredLandingPage)
    {   
        if (string.IsNullOrEmpty(userPreferredLandingPage))
        {
            await this.RemoveAsync(UserPreferredLandingPageKey);
            return;
        }

        if (!LandingPage.TryParse(userPreferredLandingPage, out _))
        {
            throw new NotSupportedException($"Will not redirect user to {userPreferredLandingPage}");
        }

        await this.SaveAsync(UserPreferredLandingPageKey, userPreferredLandingPage);
    }

    public Task<AuthorizeRequest> InitiateAuthenticationSequence(string userPreferredLandingPage)
        => InitiateAuthenticationSequence(userPreferredLandingPage, new Dictionary<string, string>());

    /// <summary>
    /// Generates the authorize url and saves the code verifier. <paramref name="forwardedParameters"/> are added to
    /// the authorization request and remembered until the callback.
    /// </summary>
    public async Task<AuthorizeRequest> InitiateAuthenticationSequence(string userPreferredLandingPage,
        IReadOnlyDictionary<string, string> forwardedParameters)
    {
        await SetUserPreferredLandingPageAsync(userPreferredLandingPage);

        // A new sequence supersedes any native login, and any forwarded parameters, that were started earlier in
        // this browser session.
        await RemoveNativeLoginContextAsync();
        await SetForwardedParametersAsync(forwardedParameters);

        var redirectUri = _redirectUriFactory.DetermineRedirectUri(
            _httpContextAccessor.HttpContext,
            _oidcProxyReservedEndpointName.ToString()
        );

        var authorizeRequest = await _identityProvider.GetAuthorizeUrlAsync(redirectUri, forwardedParameters);
        
        if (!string.IsNullOrEmpty(authorizeRequest.CodeVerifier))
        {
            await SetCodeVerifierAsync(authorizeRequest.CodeVerifier);
        }

        return authorizeRequest;
    }

    private DateTime? GetDateTime(string key)
    {
        var date = Session.GetString(key);
        if (date == null)
        {
            return null;
        }

        return DateTime.ParseExact(date, DateFormat, null);
    }

    private async Task SetDateTimeAsync(string key, DateTime? value)
    {
        var stringValue = value?.ToString(DateFormat);
        await this.SaveAsync(key, stringValue);
    }

    private async Task RemoveAsync(string key)
    {
        Session.Remove(key);
        await Session.CommitAsync();
    }
    
    private async Task SaveAsync(string key, string? value)
    {
        if (value == null && Session.Keys.Contains(key))
        {
            Session.Remove(key);
        }
        
        else if(value != null)
        {
            Session.SetString(key, value);
        }
        
        else
        {
            Session.Remove(key);
        }
        
        await Session.CommitAsync();
    }
}