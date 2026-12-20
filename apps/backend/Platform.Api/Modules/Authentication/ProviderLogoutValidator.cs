using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Platform.Api.Modules.Authentication;

// A revocation signal only, never an authenticated customer principal.
// Internal callers must supply signing keys from trusted provider discovery.
internal sealed record VerifiedProviderLogout(string Issuer, string Subject, string ProviderSessionId, string EventId);

internal static class ProviderLogoutValidator
{
    internal const string EventName = "http://schemas.openid.net/event/backchannel-logout";

    internal static Task<VerifiedProviderLogout?> ValidateAsync(
        string? token, string trustedIssuer, IEnumerable<SecurityKey> trustedKeys, TimeProvider clock)
        => ValidateCoreAsync(token, trustedIssuer, trustedKeys, clock, false);

    internal static Task<VerifiedProviderLogout?> ValidateAdministratorAsync(
        string? token, string trustedIssuer, IEnumerable<SecurityKey> trustedKeys, TimeProvider clock)
        => ValidateCoreAsync(token, trustedIssuer, trustedKeys, clock, true);

    private static async Task<VerifiedProviderLogout?> ValidateCoreAsync(
        string? token, string trustedIssuer, IEnumerable<SecurityKey> trustedKeys, TimeProvider clock, bool administrator)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 16384 ||
            !Uri.TryCreate(trustedIssuer, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttp || !uri.IsLoopback ||
            uri.AbsolutePath != (administrator ? "/realms/platform-admin" : "/realms/business") || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 || trustedIssuer.EndsWith('/'))
            return null;

        var handler = new JsonWebTokenHandler { MaximumTokenSizeInBytes = 16384, MapInboundClaims = false };
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = trustedIssuer,
            IssuerValidator = (issuer, _, _) =>
                string.Equals(issuer, trustedIssuer, StringComparison.Ordinal)
                    ? issuer : throw new SecurityTokenInvalidIssuerException("Unexpected issuer."),
            ValidateAudience = true,
            RequireAudience = true,
            ValidAudience = administrator ? PlatformAdministratorAuthentication.NativeClient : CustomerBearerAuthentication.NativeClient,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = trustedKeys,
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            ValidTypes = new[] { "JWT", "logout+jwt" },
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero,
            LifetimeValidator = (notBefore, expires, _, _) =>
                expires.HasValue && expires.Value > clock.GetUtcNow().UtcDateTime &&
                (!notBefore.HasValue || notBefore.Value <= clock.GetUtcNow().UtcDateTime)
        };
        var result = await handler.ValidateTokenAsync(token, parameters);
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
            return null;

        try
        {
            // Inspect the exact, signature-verified JSON; reject duplicates and
            // type coercion. No data from unverified JWTs reaches the lifecycle layer.
            using var document = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(jwt.EncodedPayload));
            var payload = document.RootElement;
            if (payload.ValueKind != JsonValueKind.Object ||
                payload.EnumerateObject().GroupBy(p => p.Name, StringComparer.Ordinal).Any(g => g.Count() != 1) ||
                payload.TryGetProperty("nonce", out _) ||
                !ReadString(payload, "iss", out var issuer) || issuer != trustedIssuer ||
                !ReadString(payload, "sub", out var subject) ||
                !ReadString(payload, "sid", out var sid) ||
                !ReadString(payload, "jti", out var jti) ||
                !payload.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Object ||
                events.EnumerateObject().Count() != 1 ||
                !events.TryGetProperty(EventName, out var logoutEvent) || logoutEvent.ValueKind != JsonValueKind.Object ||
                logoutEvent.EnumerateObject().Any() ||
                !ReadTime(payload, "iat", out var issued) || !ReadTime(payload, "exp", out var expires))
                return null;

            // Narrow, per-session profile. No subject-wide logout or access-token substitution.
            if (payload.TryGetProperty("typ", out var type) &&
                (type.ValueKind != JsonValueKind.String || type.GetString() != "Logout"))
                return null;
            var now = clock.GetUtcNow();
            if (issued > now || now - issued >= TimeSpan.FromMinutes(5) ||
                expires <= now || expires <= issued)
                return null;
            return new(issuer, subject, sid, jti);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool ReadString(JsonElement payload, string key, out string value)
    {
        value = "";
        if (!payload.TryGetProperty(key, out var claim) || claim.ValueKind != JsonValueKind.String)
            return false;
        value = claim.GetString()!;
        return !string.IsNullOrWhiteSpace(value) && value.Length <= 512;
    }

    private static bool ReadTime(JsonElement payload, string key, out DateTimeOffset value)
    {
        value = default;
        if (!payload.TryGetProperty(key, out var claim) || claim.ValueKind != JsonValueKind.Number ||
            !claim.TryGetInt64(out var seconds) || seconds <= 0 || seconds > 253402300799L)
            return false;
        value = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }
}
