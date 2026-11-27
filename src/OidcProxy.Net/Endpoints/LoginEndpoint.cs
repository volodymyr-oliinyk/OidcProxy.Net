using OidcProxy.Net.Logging;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using OidcProxy.Net.IdentityProviders;
using OidcProxy.Net.ModuleInitializers;
using OidcProxy.Net.OpenIdConnect;

namespace OidcProxy.Net.Endpoints;

internal static class LoginEndpoint
{
    private const string LandingPageParameter = "landingpage";

    // oauth2-proxy's name for the page to return to after login (/oauth2/start?rd=...).
    private const string ReturnPathParameter = "rd";

    /// <summary>
    /// GET /{endpoint}/sign_in?landingpage=... The landing page is honoured only when user-preferred landing pages
    /// are enabled in the configuration.
    /// </summary>
    public static Task Get(HttpContext context,
            [FromServices] EndpointName endpointName,
            [FromServices] AuthSession authSession,
            [FromServices] ProxyOptions options,
            [FromServices] ILogger logger,
            [FromServices] IRedirectUriFactory redirectUriFactory,
            [FromServices] IIdentityProvider identityProvider)
        => SignInAsync(context, endpointName, authSession, options, logger, redirectUriFactory, identityProvider,
            LandingPageParameter,
            options.EnableUserPreferredLandingPages || options.AllowedUserPreferredLandingPages.Any());

    /// <summary>
    /// GET /{endpoint}/start?rd=... (the oauth2-proxy address). rd is always honoured when it is a path on this
    /// host; a configured landing-page allow-list still applies.
    /// </summary>
    public static Task Start(HttpContext context,
            [FromServices] EndpointName endpointName,
            [FromServices] AuthSession authSession,
            [FromServices] ProxyOptions options,
            [FromServices] ILogger logger,
            [FromServices] IRedirectUriFactory redirectUriFactory,
            [FromServices] IIdentityProvider identityProvider)
        => SignInAsync(context, endpointName, authSession, options, logger, redirectUriFactory, identityProvider,
            ReturnPathParameter,
            honourLandingPage: true);

    private static async Task SignInAsync(HttpContext context,
            EndpointName endpointName,
            AuthSession authSession,
            ProxyOptions options,
            ILogger logger,
            IRedirectUriFactory redirectUriFactory,
            IIdentityProvider identityProvider,
            string landingPageParameter,
            bool honourLandingPage)
    {
        try
        {
            if (!options.ForwardedParameters.TryReadAuthorizeParameters(context.Request.Query,
                    out var forwardedParameters, out var rejectedParameter))
            {
                // The value is not logged: it is caller input and it is not on the allow-list.
                await logger.WarnAsync($"Login rejected: the value of {rejectedParameter} is not allowed.");
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            // Discard whatever a previous (possibly attacker-planted) session contains before a new authentication
            // sequence starts. The session key and its cookie are deliberately kept: the values stored below (landing
            // page, PKCE code_verifier) must survive until /callback. The session is regenerated there, through the
            // pending token store, and that regeneration is what defeats session fixation.
            context.Session.Clear();
            await context.Session.CommitAsync();

            if (honourLandingPage)
            {
                try
                {
                    await SaveUserPreferredLandingPage(context, authSession, options.AllowedUserPreferredLandingPages,
                        landingPageParameter);
                }
                catch (Exception e)  when (e is ArgumentException or NotSupportedException)
                {
                    var userPreferredLandingPage = context.Request.Query[landingPageParameter];
                    await logger.WarnAsync($"Suspicious activity detected. User provided an invalid landing page at " +
                                      $"login. Value provided: \"{userPreferredLandingPage}\"");

                    context.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
            }

            var redirectUri = redirectUriFactory.DetermineRedirectUri(context, endpointName.ToString());

            var authorizeRequest = await identityProvider.GetAuthorizeUrlAsync(redirectUri, forwardedParameters);

            if (!string.IsNullOrEmpty(authorizeRequest.CodeVerifier))
            {
                await authSession.SetCodeVerifierAsync(authorizeRequest.CodeVerifier);
            }

            if (forwardedParameters.Count > 0)
            {
                await authSession.SetForwardedParametersAsync(forwardedParameters);
                await logger.InformAsync($"Login forwards {Describe(forwardedParameters)} to the identity provider.");
            }

            await logger.InformAsync($"Redirect({LogRedaction.WithoutQuery(authorizeRequest.AuthorizeUri)})");

            context.Response.Redirect(authorizeRequest.AuthorizeUri.ToString());
        }
        catch (Exception e)
        {
            await logger.WarnAsync(e);
            throw;
        }
    }

    private static async Task SaveUserPreferredLandingPage(HttpContext context,
        AuthSession authSession,
        LandingPage[] allowedLandingPages,
        string landingPageParameter)
    {
        var userPreferredLandingPage = context.Request.Query[landingPageParameter].ToString();

        if (!string.IsNullOrEmpty(userPreferredLandingPage) && !IsPathOnThisHost(userPreferredLandingPage))
        {
            throw new NotSupportedException($"Will not redirect user to {userPreferredLandingPage}");
        }

        if (context.Request.Path
            .RemoveQueryString()
            .Equals(userPreferredLandingPage, StringComparison.InvariantCultureIgnoreCase))
        {
            throw new NotSupportedException($"Will not redirect user to {userPreferredLandingPage}");
        }

        // If there is a whitelist of landing pages configured in the config, and if the user preferred landing page
        // is not in it, throw an exception
        if (allowedLandingPages.Any()
            && !string.IsNullOrEmpty(userPreferredLandingPage)
            && !allowedLandingPages.Any(x => x.Equals(userPreferredLandingPage)))
        {
            throw new NotSupportedException($"Will not redirect user to {userPreferredLandingPage}");
        }

        await authSession.SetUserPreferredLandingPageAsync(userPreferredLandingPage);
    }

    /// <summary>
    /// True for a path on this host, such as "/cases/42?tab=docs". Rejects anything a browser could resolve to
    /// another origin: a scheme-relative "//host" or "/\host", also when percent-encoded (/%2F, /%5C), and values
    /// with control characters, which browsers strip from URLs ("/%09/host" becomes "//host").
    /// </summary>
    // Values are allow-listed in the configuration, so they are safe to log.
    internal static string Describe(IEnumerable<KeyValuePair<string, string>> parameters)
        => string.Join(", ", parameters.Select(p => $"{p.Key}={p.Value}"));

    internal static bool IsPathOnThisHost(string value)
    {
        foreach (var candidate in new[] { value, Uri.UnescapeDataString(value) })
        {
            if (candidate.Length == 0 || candidate[0] != '/')
            {
                return false;
            }

            if (candidate.Length > 1 && candidate[1] is '/' or '\\')
            {
                return false;
            }

            if (candidate.Any(c => c == '\\' || char.IsControl(c)))
            {
                return false;
            }
        }

        return true;
    }
}
