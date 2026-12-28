using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Session;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using OidcProxy.Net.IdentityProviders;
using OidcProxy.Net.Locking.InMemory;
using OidcProxy.Net.OpenIdConnect;
using OidcProxy.Net.Tests.ComponentIntegrationTests.Locking;

namespace OidcProxy.Net.Tests.UnitTests;

/// <summary>
/// Each request has its own copy of the session, as in production. The copy can be old when the request gets the lock.
/// </summary>
public class StaleSessionTokenRenewalTests
{
    private const string SessionKey = "session-key";

    private readonly IDistributedCache _cache =
        new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private readonly ReloadableSessionStore _store;

    private readonly IIdentityProvider _identityProvider = Substitute.For<IIdentityProvider>();

    public StaleSessionTokenRenewalTests()
    {
        _store = new ReloadableSessionStore(new DistributedSessionStore(_cache, NullLoggerFactory.Instance));
        _identityProvider.RefreshTokenAsync(Arg.Any<string>(), Arg.Any<string>())
            .Returns(new TokenResponse("access-2", null, "refresh-2", DateTime.UtcNow.AddMinutes(10)));
    }

    [Fact]
    public async Task WhenAnotherRequestRenewedTheToken_ShouldUseItsTokens()
    {
        await SignInAsync();
        var first = await OpenRequestAsync();
        var second = await OpenRequestAsync();

        await RenewAsync(first);
        await RenewAsync(second);

        await _identityProvider.Received(1).RefreshTokenAsync(Arg.Any<string>(), Arg.Any<string>());
        second.Session.GetAccessToken().Should().Be("access-2");
    }

    [Fact]
    public async Task WhenTheSessionEnded_ShouldFailWithoutATokenRequest()
    {
        await SignInAsync();
        var request = await OpenRequestAsync();
        await _cache.RemoveAsync(SessionKey);

        var act = () => RenewAsync(request);

        await act.Should().ThrowAsync<TokenRenewalFailedException>();
        await _identityProvider.DidNotReceive().RefreshTokenAsync(Arg.Any<string>(), Arg.Any<string>());
    }

    [Fact]
    public async Task WhenTheRequestEnds_ShouldNotOverwriteALaterRenewal()
    {
        await SignInAsync();
        var first = await OpenRequestAsync();
        var second = await OpenRequestAsync();
        await RenewAsync(first);
        await RenewAsync(second);
        var later = await OpenRequestAsync();
        later.Session.SetString("later", "value");
        await later.Session.CommitAsync();

        // The session middleware commits the session of each request at its end.
        await second.Session.CommitAsync();

        (await OpenRequestAsync()).Session.GetString("later").Should().Be("value");
    }

    private async Task SignInAsync()
    {
        var request = await OpenRequestAsync();
        await CreateAuthSession(request).SaveAsync(
            new TokenResponse("access-1", "id-1", "refresh-1", DateTime.UtcNow.AddSeconds(-1)));
    }

    private async Task<HttpContext> OpenRequestAsync()
    {
        var session = _store.Create(SessionKey, TimeSpan.FromMinutes(20), TimeSpan.FromSeconds(10), () => true, false);
        await session.LoadAsync();
        return new DefaultHttpContext { Session = session };
    }

    private Task RenewAsync(HttpContext request)
        => new TokenFactory(CreateAuthSession(request), new DummyJwtSignatureValidator(), _identityProvider,
            new InMemoryConcurrentContext(), _store).RenewAccessTokenIfExpiredAsync("trace");

    private static AuthSession CreateAuthSession(HttpContext request)
        => new(new HttpContextAccessor { HttpContext = request }, Substitute.For<IRedirectUriFactory>(),
            Substitute.For<IIdentityProvider>(), new EndpointName("oauth2"));
}
