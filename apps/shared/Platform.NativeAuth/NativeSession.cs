using System.Security.Cryptography;
using System.Text;

namespace Platform.NativeAuth;

// Construct only from a cryptographically verified OIDC access token and its
// corresponding token response. No unsigned JWT parsing, roles or authorization
// decisions in this client-side session coordinator. Secrets are process-local.
public sealed class VerifiedNativeTokens(string issuer, string clientId, string subject, string sessionId,
    string? assurance, DateTimeOffset authenticatedAt, DateTimeOffset issuedAt, DateTimeOffset expiresAt,
    string accessToken, string refreshToken)
{
    public string Issuer { get; } = issuer;
    public string ClientId { get; } = clientId;
    public string Subject { get; } = subject;
    public string SessionId { get; } = sessionId;
    public string? Assurance { get; } = assurance;
    public DateTimeOffset AuthenticatedAt { get; } = authenticatedAt;
    public DateTimeOffset IssuedAt { get; } = issuedAt;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;
    public string AccessToken { get; } = accessToken;
    public string RefreshToken { get; } = refreshToken;
    public override string ToString() => "[REDACTED]";
}

// A detached logout snapshot never restores a session or appears in logs.
internal sealed class NativeLogoutMaterial(string issuer,string clientId,string? accessToken,string? refreshToken)
{
    internal string Issuer { get; }=issuer;
    internal string ClientId { get; }=clientId;
    internal string? AccessToken { get; }=accessToken;
    internal string? RefreshToken { get; }=refreshToken;
    public override string ToString()=>"[REDACTED]";
}

public interface INativeRefreshExchange
{
    // One exchange only. The adapter verifies the returned access token with
    // trusted discovery/JWKS and returns null for invalid/uncertain results.
    Task<VerifiedNativeTokens?> RefreshAsync(string refreshToken, CancellationToken cancellationToken);
}

public sealed class NativeAccess
{
    internal NativeAccess(string token, DateTimeOffset absoluteDeadline)
    { Token = token; AbsoluteDeadline = absoluteDeadline; }
    public string Token { get; }
    public DateTimeOffset AbsoluteDeadline { get; }
    public override string ToString() => "[REDACTED]";
}

// DEC-028: no inactivity clock. Serialize rotating refresh, preserve exact
// original authentication and identity, never replay a potentially used token.
// Cancellation after dispatch or uncertain response invalidates the session.
// A native shell must perform interactive authorization-code/PKCE sign-in
// again, without automatically closing any financial/employee shift.
public sealed class NativeSession
{
    private static readonly TimeSpan MaximumSession = TimeSpan.FromHours(12);
    private static readonly TimeSpan MaximumToken = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan RefreshMargin = TimeSpan.FromSeconds(30);
    private readonly string issuer;
    private readonly string clientId;
    private readonly string? mandatoryAssurance;
    private readonly INativeRefreshExchange exchange;
    private readonly TimeProvider clock;
    private readonly SemaphoreSlim refreshGate = new(1, 1);
    private readonly object sync = new();
    private readonly HashSet<string> seenRefreshes = new(StringComparer.Ordinal);
    private VerifiedNativeTokens? current;
    private long generation;

    public NativeSession(string issuer, string clientId, string? mandatoryAssurance,
        INativeRefreshExchange exchange, TimeProvider? clock = null)
    {
        if (string.IsNullOrWhiteSpace(issuer) || string.IsNullOrWhiteSpace(clientId))
            throw new ArgumentException("Expected provider issuer and client are required.");
        this.issuer = issuer;
        this.clientId = clientId;
        this.mandatoryAssurance = mandatoryAssurance;
        this.exchange = exchange ?? throw new ArgumentNullException(nameof(exchange));
        this.clock = clock ?? TimeProvider.System;
    }

    public bool Start(VerifiedNativeTokens verified)
    {
        lock (sync)
        {
            ClearLocked();
            if (!Valid(verified, clock.GetUtcNow())) return false;
            current = verified;
            seenRefreshes.Add(Digest(verified.RefreshToken));
            return true;
        }
    }

    // A one-shot interactive exchange must not revive a session invalidated
    // while the external browser or token exchange was in flight.
    internal long BeginInteractiveSignIn()
    {
        lock(sync) { ClearLocked(); return generation; }
    }

    internal bool CompleteInteractiveSignIn(long expectedGeneration, VerifiedNativeTokens verified)
    {
        lock(sync)
        {
            if(generation!=expectedGeneration || current is not null || !Valid(verified,clock.GetUtcNow())) return false;
            current=verified;
            seenRefreshes.Add(Digest(verified.RefreshToken));
            generation++;
            return true;
        }
    }

    // Logout, account switch or server revocation must call this immediately.
    // An in-flight exchange can never restore the invalidated generation.
    public void Invalidate() { lock (sync) ClearLocked(); }

    internal NativeLogoutMaterial? DetachForLogout()
    {
        lock(sync)
        {
            var before=current;
            // Do not dispatch a refresh token that may already be consumed
            // by an in-flight rotating exchange. Exact signed access-token
            // logout can still commit the server denial in that case.
            var canUseRefresh=refreshGate.CurrentCount==1;
            ClearLocked();
            var now=clock.GetUtcNow();
            if(before is null || !WithinSession(before,now)) return null;
            return new(before.Issuer,before.ClientId,before.ExpiresAt>now?before.AccessToken:null,
                canUseRefresh?before.RefreshToken:null);
        }
    }

    public async Task<NativeAccess?> GetAccessAsync(CancellationToken cancellationToken = default)
    {
        await refreshGate.WaitAsync(cancellationToken);
        try
        {
            VerifiedNativeTokens before;
            long captured;
            lock (sync)
            {
                if (current is not { } value) return null;
                var now = clock.GetUtcNow();
                if (!WithinSession(value, now)) { ClearLocked(); return null; }
                if (value.ExpiresAt > now && value.ExpiresAt - now > RefreshMargin)
                    return Access(value);
                before = value;
                captured = generation;
            }
            VerifiedNativeTokens? after;
            try { after = await exchange.RefreshAsync(before.RefreshToken, cancellationToken); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or TimeoutException)
            { after = null; }
            lock (sync)
            {
                if (captured != generation) return null;
                if (cancellationToken.IsCancellationRequested || after is null ||
                    !Valid(after, clock.GetUtcNow()) || after.Issuer != before.Issuer ||
                    after.ClientId != before.ClientId || after.Subject != before.Subject ||
                    after.SessionId != before.SessionId || after.Assurance != before.Assurance ||
                    after.AuthenticatedAt != before.AuthenticatedAt || after.IssuedAt < before.IssuedAt ||
                    !seenRefreshes.Add(Digest(after.RefreshToken)))
                {
                    ClearLocked();
                    return null;
                }
                current = after;
                return Access(after);
            }
        }
        finally { refreshGate.Release(); }
    }

    private bool Valid(VerifiedNativeTokens value, DateTimeOffset now) =>
        value.Issuer == issuer && value.ClientId == clientId &&
        !string.IsNullOrWhiteSpace(value.Subject) && value.Subject.Length <= 512 &&
        !string.IsNullOrWhiteSpace(value.SessionId) && value.SessionId.Length <= 512 &&
        (mandatoryAssurance is null || value.Assurance == mandatoryAssurance) &&
        WithinSession(value, now) && value.AuthenticatedAt <= value.IssuedAt &&
        value.IssuedAt <= now && value.ExpiresAt > now && value.ExpiresAt > value.IssuedAt &&
        value.ExpiresAt - value.IssuedAt <= MaximumToken &&
        !string.IsNullOrWhiteSpace(value.AccessToken) && value.AccessToken.Length <= 16384 &&
        !string.IsNullOrWhiteSpace(value.RefreshToken) && value.RefreshToken.Length <= 16384;

    private static bool WithinSession(VerifiedNativeTokens value, DateTimeOffset now) =>
        value.AuthenticatedAt > DateTimeOffset.UnixEpoch && value.AuthenticatedAt <= now &&
        now - value.AuthenticatedAt < MaximumSession;
    private static NativeAccess Access(VerifiedNativeTokens value) =>
        new(value.AccessToken, value.AuthenticatedAt + MaximumSession);
    private static string Digest(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private void ClearLocked()
    {
        generation++;
        current = null;
        seenRefreshes.Clear();
    }
}
