using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using OidcProxy.Net.Cryptography;
using OidcProxy.Net.IdentityProviders;
using OidcProxy.Net.Jwt;
using OidcProxy.Net.Jwt.SignatureValidation;
using OidcProxy.Net.Middleware;
using OidcProxy.Net.ModuleInitializers.Configuration;
using OidcProxy.Net.Native;
using OidcProxy.Net.OpenIdConnect;
using StackExchange.Redis;
using Yarp.ReverseProxy.Configuration;

namespace OidcProxy.Net.ModuleInitializers;

public class ProxyOptions
{
    #region Bootstrapping

    private Action<IOidcProxyBootstrap> _configureCallbackHandler = _ => { };

    private Action<IOidcProxyBootstrap> _configureClaimsTransformation = _ => { };

    private Action<YarpBootstrap> _configureYarpBootstrap = _ => { };

    private readonly List<Type> _customYarpMiddleware = [typeof(TokenRenewalMiddleware)];

    private IOidcProxyBootstrap? _oidcProxyBootstrap = null;

    private readonly SessionBootstrap _sessionBootstrap = new();

    private readonly YarpBootstrap _yarpBootstrap = new();

    private readonly AuthorizationBootstrap _authorizationBootstrap = new();

    private IBootstrap[]? _bootstraps;

    internal IEnumerable<IBootstrap> GetConfiguration()
    {
        // Both AddOidcProxy and UseOidcProxy call this. Building it twice appended the YARP middleware list
        // twice, so every IYarpMiddleware (TokenRenewalMiddleware included) ran more than once per request.
        if (_bootstraps != null)
        {
            return _bootstraps;
        }

        if (_oidcProxyBootstrap == null)
        {
            throw new NotSupportedException("Unable to bootstrap OidcProxy.Net. " +
                                            "No IdentityProviders configured.");
        }
        
        _configureCallbackHandler.Invoke(_oidcProxyBootstrap);
        _configureClaimsTransformation.Invoke(_oidcProxyBootstrap);

        _configureYarpBootstrap.Invoke(_yarpBootstrap);
        
        _yarpBootstrap.AddYarpMiddleware(_customYarpMiddleware);

        var bootstraps = new List<IBootstrap?>
        {
            _sessionBootstrap,
            _authorizationBootstrap,
            _oidcProxyBootstrap,
        };

        if (Mode != Mode.AuthenticateOnly)
        {
            bootstraps.Add(_yarpBootstrap);
        }

        _bootstraps = bootstraps
            .Where(x => x != null)
            .Cast<IBootstrap>()
            .ToArray();

        return _bootstraps;
    }

    #endregion

    #region Public properties

    public string EndpointName { get; set; } = "oauth2";

    internal Uri? CustomHostName = null;

    internal LandingPage ErrorPage;

    internal LandingPage LandingPage;

    internal LandingPage[] AllowedUserPreferredLandingPages = Array.Empty<LandingPage>();

    /// <summary>
    /// Gets or sets the Mode of OidcProxy. When setting to `AuthenticateOnly`, requests will not be relayed downstream automatically.
    /// </summary>
    public Mode Mode { get; set; }
    
    /// <summary>
    /// Gets or sets the name of the cookie.
    /// </summary>
    public string CookieName { get; set; } = "oidcproxy.cookie";

    /// <summary>
    /// Get or set a value that indicates the amount of time of inactivity after which the session will be abandoned.
    /// </summary>
    public TimeSpan SessionIdleTimeout { get; set; } = TimeSpan.FromMinutes(20);

    /// <summary>
    /// Gets ors sets a value which indicates whether or not the redirect_uri will automatically be rewritten to http
    /// instead of https. This feature might come in handy when hosting the software in a Docker image.
    /// </summary>
    public bool AlwaysRedirectToHttps { get; set; } = true;

    /// <summary>
    /// Gets or sets a value that indicates whether or not the user is allowed to specify the page he/she wants to be
    /// redirected to after authenticating successfully.
    /// </summary>
    public bool EnableUserPreferredLandingPages { get; set; } = false;

    /// <summary>
    /// The name of the claim that represents the username.
    /// </summary>
    public string NameClaim { get; set; } = "sub";

    /// <summary>
    /// The name of the claim that represents the username.
    /// </summary>
    public string RoleClaim { get; set; } = "role";

    /// <summary>
    /// Allow or disallow anonymous access. When set to false, unauthenticated requests are redirected to the
    /// /authorize endpoint of the identity provider.
    /// </summary>
    public bool AllowAnonymousAccess { get; set; } = true;

    public IEnumerable<string> SkipAuthRoutes { get; set; } = new List<string>();
    public bool? CookieSecure { get; set; }
    public string? CookieDomain { get; set; }
    public SameSiteMode? CookieSameSite { get; set; }
    public IEnumerable<string> ApiRoutes { get; set; } = new List<string>();
    public bool SkipJwtBearerTokens { get; set; }

    /// <summary>
    /// Exact-match allow-list of redirect URIs that native (iOS/Android) applications may use with
    /// /{EndpointName}/native/start. Empty (the default) disables the native endpoints. Set it with SetNativeRedirectUris.
    /// </summary>
    public IReadOnlyList<string> NativeRedirectUris => _nativeRedirectUris;

    /// <summary>
    /// Where the identity provider sends the browser after /{EndpointName}/native/sign_out ends the IdP session,
    /// for example com.example.app:/logout. Null (the default) keeps the post-logout redirect of the browser flow.
    /// The identity provider must allow this URI as a post-logout redirect URI of the proxy client.
    /// Set it with SetNativePostLogoutRedirectUri.
    /// </summary>
    public string? NativePostLogoutRedirectUri { get; private set; }

    /// <summary>
    /// Lifetime of the one-time code handed to a native application at the end of the browser login.
    /// </summary>
    public TimeSpan NativeCodeTtl { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Lifetime of tokens parked between /callback and the request that establishes the session (browser flow).
    /// </summary>
    public TimeSpan PendingTokenTtl { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Name of a rate-limiting policy (registered by the host with AddRateLimiter) to apply to
    /// /{EndpointName}/native/token. Null disables rate limiting of that endpoint.
    /// </summary>
    public string? NativeTokenRateLimitPolicy { get; set; }

    /// <summary>
    /// Tolerance applied when checking the exp and nbf claims of access tokens.
    /// </summary>
    public TimeSpan JwtClockSkew { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// When not empty, access tokens must carry one of these values in the iss claim.
    /// </summary>
    public IEnumerable<string> ValidIssuers { get; set; } = new List<string>();

    /// <summary>
    /// When not empty, access tokens must carry one of these values in the aud claim.
    /// Include the client id so that back-channel logout tokens keep validating.
    /// </summary>
    public IEnumerable<string> ValidAudiences { get; set; } = new List<string>();

    internal bool NativeLoginEnabled => _nativeRedirectUris.Count > 0;

    /// <summary>
    /// Query parameters passed from a login request to the identity provider, and from its callback back to the
    /// page or app the login returns to. Set it with SetForwardedParameters.
    /// </summary>
    internal ForwardedParameters ForwardedParameters { get; private set; } = ForwardedParameters.None;

    private readonly List<string> _nativeRedirectUris = new();

    #endregion

    /// <summary>
    /// Sets a custom page to redirect to when the authentication on the OIDC Server failed.
    /// The url will be augmented with an additional query string parameter to indicate what error occured.
    /// </summary>
    /// <param name="errorPage">A relative path to the error page</param>
    public void SetAuthenticationErrorPage(string errorPage)
    {
        const string errorMessage = "GNC-B-faa80ff1e452: " +
                                    "Cannot initialize OidcProxy.Net. " +
                                    "Invalid error page. " +
                                    "The path to the error page must be relative and may not have a querystring.";

        if (!LandingPage.TryParse(errorPage, out var value))
        {
            throw new NotSupportedException(errorMessage);
        }

        if (errorPage.Contains('?') || errorPage.Contains('#'))
        {
            throw new NotSupportedException(errorMessage);
        }

        ErrorPage = value;
    }

    /// <summary>
    /// Set the page the user will be redirected to after authenticating successfully
    /// </summary>
    /// <param name="landingPage">The relative path the user will be redirected to.</param>
    public void SetLandingPage(string landingPage)
    {
        if (!LandingPage.TryParse(landingPage, out var value))
        {
            const string errorMessage = "GNC-B-f30ab76dde63: " +
                                        "Cannot initialize OidcProxy.Net. " +
                                        "Invalid landing page. " +
                                        "The path to the landing page must be relative.";

            throw new NotSupportedException(errorMessage);
        }

        LandingPage = value;
    }

    /// <summary>
    /// Set the whitelist of endpoints a user may return to after authenticating successfully.
    /// </summary>
    /// <param name="landingPages">A collection of endpoints</param>
    public void SetAllowedLandingPages(IEnumerable<string>? landingPages)
    {
        if (landingPages == null || !landingPages.Any())
        {
            return;
        }

        var allowedLandingPages = new List<LandingPage>();

        foreach (var landingPage in landingPages)
        {
            if (!LandingPage.TryParse(landingPage, out var value))
            {
                const string errorMessage = "GNC-B-f30ab76dde63: " +
                                            "Cannot initialize OidcProxy.Net. " +
                                            "Invalid landing page. " +
                                            "The path to the landing page must be relative.";

                throw new NotSupportedException(errorMessage);
            }

            allowedLandingPages.Add(value);
        }

        AllowedUserPreferredLandingPages = allowedLandingPages.ToArray();
    }

    /// <summary>
    /// Set the exact-match allow-list of redirect URIs for native (iOS/Android) applications. Configuring at least
    /// one URI enables the /{EndpointName}/native/* endpoints. Allowed forms are claimed https URIs and private-use
    /// schemes based on a reverse domain name (RFC 8252, section 7).
    /// </summary>
    /// <param name="redirectUris">The redirect URIs, compared by exact string match at runtime.</param>
    public void SetNativeRedirectUris(IEnumerable<string>? redirectUris)
    {
        _nativeRedirectUris.Clear();

        if (redirectUris == null)
        {
            return;
        }

        foreach (var value in redirectUris)
        {
            var redirectUri = value?.Trim();
            if (string.IsNullOrEmpty(redirectUri))
            {
                continue;
            }

            if (!NativeRedirectUri.IsValid(redirectUri, out var reason))
            {
                throw new NotSupportedException("GNC-B-7c1e2a9d0f44: " +
                                                "Cannot initialize OidcProxy.Net. " +
                                                $"Invalid native redirect uri \"{redirectUri}\". {reason}");
            }

            if (!_nativeRedirectUris.Contains(redirectUri, StringComparer.Ordinal))
            {
                _nativeRedirectUris.Add(redirectUri);
            }
        }
    }

    /// <summary>
    /// Set the query parameters a login may pass to the identity provider, and the callback parameters that are
    /// passed back to the page or app the login returns to. Each parameter lists the exact values allowed.
    /// OAuth/OIDC protocol parameters (client_id, redirect_uri, scope, state, ...) and the proxy's own parameters
    /// cannot be forwarded.
    /// </summary>
    /// <param name="authorizeParameters">Login query parameter name → allowed values.</param>
    /// <param name="callbackParameters">Callback query parameter name → allowed values. Requires at least one authorize parameter.</param>
    public void SetForwardedParameters(IEnumerable<KeyValuePair<string, string[]>>? authorizeParameters,
        IEnumerable<KeyValuePair<string, string[]>>? callbackParameters)
    {
        ForwardedParameters = ForwardedParameters.Create(authorizeParameters, callbackParameters);
    }

    /// <summary>
    /// Set the URI the identity provider redirects to after a native sign-out. The same forms as for
    /// SetNativeRedirectUris are allowed: a claimed https URI or a reverse-domain private-use scheme.
    /// </summary>
    /// <param name="postLogoutRedirectUri">The URI, or null/empty to keep the browser-flow post-logout redirect.</param>
    public void SetNativePostLogoutRedirectUri(string? postLogoutRedirectUri)
    {
        var value = postLogoutRedirectUri?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            NativePostLogoutRedirectUri = null;
            return;
        }

        if (!NativeRedirectUri.IsValid(value, out var reason))
        {
            throw new NotSupportedException("GNC-B-3f9a6d2b8e51: " +
                                            "Cannot initialize OidcProxy.Net. " +
                                            $"Invalid native post-logout redirect uri \"{value}\". {reason}");
        }

        NativePostLogoutRedirectUri = value;
    }

    /// <summary>
    /// The OidcProxy typically derives the redirect URL from the request context as a default behavior. However, in cases where the hosting of an image with the OidcProxy involves proxies or different configurations, the automatically inferred redirect URL may be incorrect. To address this issue, you can utilize the following method to override the default value of the redirect URL.
    /// </summary>
    /// <param name="hostname"></param>
    /// <exception cref="NotSupportedException"></exception>
    public void SetCustomHostName(Uri hostname)
    {
        if (!string.IsNullOrEmpty(hostname.Query))
        {
            throw new NotSupportedException("GCN-B-322cf6ab8a70: " +
                                            "Cannot initialize OidcProxy.Net. " +
                                            "Error configuring custom hostname. " +
                                            $"{hostname} is not a valid hostname. " +
                                            "A custom hostname may not have a querystring.");
        }

        CustomHostName = hostname;
    }

    [Obsolete("Will retire soon. Use `IServiceCollection.UseOidcProxy<TIdentityProvider, TAppSettings>(appSettings)` instead.")]
    public void RegisterIdentityProvider<TIdentityProvider, TIdentityProviderConfig>(TIdentityProviderConfig config, string endpointName = "oauth2")
        where TIdentityProvider : class, IIdentityProvider
        where TIdentityProviderConfig : class
    {
        if (_oidcProxyBootstrap != null)
        {
            throw new NotSupportedException("Unable to bootstrap OidcProxy.Net. " +
                                            "Configuring multiple IdentityProviders is not supported.");
        }

        EndpointName = endpointName;
        _oidcProxyBootstrap = new OidcProxyBootstrap<TIdentityProvider, TIdentityProviderConfig>(config);
    }

    internal void RegisterIdentityProvider<TIdentityProvider, TIdentityProviderConfig>(TIdentityProviderConfig config)
        where TIdentityProvider : class, IIdentityProvider
        where TIdentityProviderConfig : class
    {
        if (_oidcProxyBootstrap != null)
        {
            throw new NotSupportedException("Unable to bootstrap OidcProxy.Net. " +
                                            "Configuring multiple IdentityProviders is not supported.");
        }

        _oidcProxyBootstrap = new OidcProxyBootstrap<TIdentityProvider, TIdentityProviderConfig>(config);
    }
    
    /// <summary>
    /// Adds middleware into the YARP processing pipeline. Middleware runs in registration order, after token renewal.
    /// </summary>
    /// <typeparam name="THandler">The type implementing the middleware.</typeparam>
    public void AddYarpMiddleware<THandler>() where THandler : IYarpMiddleware
    {
        _customYarpMiddleware.Add(typeof(THandler));
    }

    /// <summary>
    /// By default, the /{0}/me endpoint displays the payload of the ID token, including all the claims. However, there may be situations where it is necessary to display fewer claims or additional claims are required. To customize the claims shown in the /{0}/me endpoint, you can create a custom implementation of the IClaimsTransformation interface and register it using this method. This allows you to control the transformation and selection of claims for the endpoint. 
    /// </summary>
    /// <typeparam name="TClaimsTransformation">The class that augments the output of the /{0}/me endpoint</typeparam>
    public void AddClaimsTransformation<TClaimsTransformation>()
        where TClaimsTransformation : class, IClaimsTransformation
    {
        _configureClaimsTransformation = oidcProxyBootstrap =>
            oidcProxyBootstrap.WithClaimsTransformation<TClaimsTransformation>();
    }

    /// <summary>
    /// Configure a class that converts the token received from the identity-provider to an instance of JwtPayload.
    /// </summary>
    /// <typeparam name="TTokenParser">The type of the class to use to convert the jwt to a JwtPayload.</typeparam>
    public void AddTokenParser<TTokenParser>() where TTokenParser : class, ITokenParser
    {
        _authorizationBootstrap.WithTokenParser<TTokenParser>();
    }

    /// <summary>
    /// Provide the encryption key that is used to decrypt the JWE
    /// </summary>
    /// <param name="key">An implementation of the ITokenEncryptionKey class.</param>
    public void UseEncryptionKey(IEncryptionKey key)
    {
        _authorizationBootstrap.WithEncryptionKey(key);
    }

    /// <summary>
    /// 
    /// </summary>
    /// <exception cref="NotImplementedException"></exception>
    public void UseSigningKey(SymmetricKey key)
    {
        _authorizationBootstrap.WithSigningKey(key);
    }

    /// <summary>
    /// Configure a class that redirects the user somewhere after authenticating.
    /// </summary>
    /// <typeparam name="TAuthenticationCallbackHandler">The type of the class.</typeparam>
    public void AddAuthenticationCallbackHandler<TAuthenticationCallbackHandler>()
        where TAuthenticationCallbackHandler : class, IAuthenticationCallbackHandler
    {
        _configureCallbackHandler = oidcProxyBootstrap =>
            oidcProxyBootstrap.WithCallbackHandler<TAuthenticationCallbackHandler>();
    }

    /// <summary>
    /// YARP is initially set up to forward traffic based on the predefined configuration. However, if you require additional configuration options, you can utilize this method to extend the configuration.
    /// </summary>
    public void ConfigureYarp(Action<IReverseProxyBuilder> configuration)
    {
        _configureYarpBootstrap = yarpBootstrap => yarpBootstrap.ConfigureProxyBuilder(configuration);
    }

    public void ConfigureYarp(IReadOnlyList<RouteConfig> routes, IReadOnlyList<ClusterConfig> clusters)
    {
        if (!routes.Any())
        {
            throw new ArgumentException("Failed to initialise OidcProxy.Net. " +
                                        $"Invoke `builder.Services.AddOidcProxy(..)` " +
                                        $"and provide a value for config.ReverseProxy.Routes");
        }

        if (!clusters.Any())
        {            
            throw new ArgumentException("Failed to initialise OidcProxy.Net. " +
                                         $"Invoke `builder.Services.AddOidcProxy(..)` " +
                                         $"and provide a value for config.ReverseProxy.Clusters");
        }
        
        _configureYarpBootstrap = yarpBootstrap => yarpBootstrap
            .ConfigureProxyBuilder(b => b.LoadFromMemory(routes, clusters));
    }

    /// <summary>
    /// Register a class that validates the access token signature
    /// </summary>
    /// <typeparam name="TJwtSignatureValidator">The type to register</typeparam>
    /// <exception cref="NotImplementedException"></exception>
    public void RegisterSignatureValidator<TJwtSignatureValidator>()
        where TJwtSignatureValidator : class, IJwtSignatureValidator
    {
        _authorizationBootstrap.WithSignatureValidator<TJwtSignatureValidator>();
    }

    /// <summary>
    /// Configure a Redis backbone. This is required to run this module in distributed mode.
    /// </summary>
    /// <param name="connectionMultiplexer"></param>
    /// <param name="httpSessionKey"></param>
    /// <param name="redisInstanceName"></param>
    public void ConfigureRedisBackBone(ConnectionMultiplexer connectionMultiplexer)
    {
        _sessionBootstrap.WithRedis(connectionMultiplexer);
    }

    /// <summary>
    /// Apply the options to the service collection
    /// </summary>
    [Obsolete("Do not use. Will be removed soon.")]
    public void Apply(IServiceCollection serviceCollection)
    {
        if (_oidcProxyBootstrap == null)
        {
            throw new NotSupportedException("Unable to bootstrap OidcProxy.Net. " +
                                            "You must register an IdentityProvider.");
        }

        var configuration = GetConfiguration();
        foreach (var bootstrap in configuration)
        {
            bootstrap.Configure(this, serviceCollection);
        }
    }
}