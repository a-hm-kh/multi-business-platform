using System.Globalization;
using System.Security.Claims;

namespace Platform.Api.Modules.Authentication;

// A normalized, signed provider authentication instant. Refresh is not authentication.
public static class CustomerAuthenticationWindow
{
    public static readonly TimeSpan MaximumToken = TimeSpan.FromMinutes(5);
    // DEC-028: same absolute window for all account classes; no idle clock.
    public static readonly TimeSpan MaximumSession = TimeSpan.FromHours(12);

    public static bool AllowsSession(DateTimeOffset authenticatedAt, DateTimeOffset now) =>
        authenticatedAt > DateTimeOffset.UnixEpoch && authenticatedAt <= now && now - authenticatedAt < MaximumSession;

    internal static bool TryReadInstant(ClaimsPrincipal principal, string name, out DateTimeOffset instant)
    {
        instant = default;
        var claims = principal.FindAll(name).ToArray();
        if (claims.Length != 1 ||
            !long.TryParse(claims[0].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ||
            seconds <= 0 || seconds > 253402300799L) return false;
        instant = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }

    public static bool AllowsToken(DateTimeOffset authenticatedAt, DateTimeOffset issuedAt,
        DateTimeOffset expiresAt, DateTimeOffset now)
        => AllowsSession(authenticatedAt, now) && authenticatedAt <= issuedAt &&
           issuedAt <= now && expiresAt > now && expiresAt > issuedAt &&
           expiresAt - issuedAt <= MaximumToken;
}
