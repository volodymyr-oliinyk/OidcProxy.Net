using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Session;

namespace OidcProxy.Net;

internal interface ISessionReloader
{
    /// <summary>
    /// Reads a session from the store again.
    /// </summary>
    /// <param name="session">A session of the current request.</param>
    /// <returns>Another session object with the same key and the current values. It has no uncommitted changes.</returns>
    Task<ISession> ReloadAsync(ISession session);
}

/// <summary>
/// ASP.NET Core reads a session once per request: a second LoadAsync on the same object does nothing. This store
/// remembers how it created each session, so that the same session can be opened again.
/// </summary>
internal sealed class ReloadableSessionStore(ISessionStore inner) : ISessionStore, ISessionReloader
{
    private readonly ConditionalWeakTable<ISession, Func<ISession>> _reopen = new();

    public ISession Create(string sessionKey, TimeSpan idleTimeout, TimeSpan ioTimeout,
        Func<bool> tryEstablishSession, bool isNewSessionKey)
    {
        var session = inner.Create(sessionKey, idleTimeout, ioTimeout, tryEstablishSession, isNewSessionKey);
        _reopen.Add(session, () => Create(sessionKey, idleTimeout, ioTimeout, tryEstablishSession, isNewSessionKey: false));
        return session;
    }

    public async Task<ISession> ReloadAsync(ISession session)
    {
        if (!_reopen.TryGetValue(session, out var reopen))
        {
            throw new NotSupportedException("The session was not created by the session store of the proxy.");
        }

        var current = reopen();
        await current.LoadAsync();
        return current;
    }
}
