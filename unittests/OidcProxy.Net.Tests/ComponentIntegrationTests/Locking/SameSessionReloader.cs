using Microsoft.AspNetCore.Http;

namespace OidcProxy.Net.Tests.ComponentIntegrationTests.Locking;

/// <summary>
/// For tests in which all requests share one session object. That object is always current.
/// </summary>
internal class SameSessionReloader : ISessionReloader
{
    public Task<ISession> ReloadAsync(ISession session) => Task.FromResult(session);
}
