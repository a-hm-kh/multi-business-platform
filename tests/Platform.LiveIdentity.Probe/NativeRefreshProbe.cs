using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Platform.Api.Modules.Authentication;
using Platform.NativeAuth;

namespace Platform.LiveIdentity.Probe;

// Uses actual provider discovery keys and token endpoint; the only simulation
// is advancing the coordinator clock into its refresh margin. Output is a
// private pipe captured by the parent fixture, never emitted to CI logs.
internal static class NativeRefreshProbe
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
    private sealed class Verifier(string issuer, string client, string audience, IEnumerable<SecurityKey> keys)
        : INativeTokenVerifier
    {
        internal VerifiedNativeTokens? Last { get; private set; }
        public Task<VerifiedNativeTokens?> VerifyAsync(string access, string refresh, CancellationToken ct)
        {
            try
            {
                var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
                var principal = handler.ValidateToken(access, new TokenValidationParameters
                {
                    ValidateIssuer = true, ValidIssuer = issuer, ValidateAudience = true, ValidAudience = audience,
                    RequireSignedTokens = true, ValidateIssuerSigningKey = true, IssuerSigningKeys = keys,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ValidateLifetime = true,
                    RequireExpirationTime = true, ClockSkew = TimeSpan.Zero
                }, out _);
                string? Read(string key)
                {
                    var all = principal.FindAll(key).ToArray();
                    return all.Length == 1 ? all[0].Value : null;
                }
                if (Read("iss") != issuer || Read("azp") != client || Read("typ") != "Bearer" ||
                    Read("sub") is not { } subject || Read("sid") is not { } sid ||
                    !CustomerAuthenticationWindow.TryReadInstant(principal, "auth_time", out var auth) ||
                    !CustomerAuthenticationWindow.TryReadInstant(principal, "iat", out var iat) ||
                    !CustomerAuthenticationWindow.TryReadInstant(principal, "exp", out var exp) ||
                    !CustomerAuthenticationWindow.AllowsToken(auth, iat, exp, DateTimeOffset.UtcNow))
                    return Task.FromResult<VerifiedNativeTokens?>(null);
                Last = new(issuer, client, subject, sid, Read("acr"), auth, iat, exp, access, refresh);
                return Task.FromResult<VerifiedNativeTokens?>(Last);
            }
            catch (Exception ex) when (ex is SecurityTokenException or ArgumentException)
            { return Task.FromResult<VerifiedNativeTokens?>(null); }
        }
    }
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing native fixture input.");
        var authority = Required("PROBE_AUTHORITY");
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" ||
            uri.Host != "127.0.0.1" || uri.AbsolutePath != "/realms/business")
            throw new InvalidOperationException("Unexpected native fixture issuer.");
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false });
        var manager = new ConfigurationManager<OpenIdConnectConfiguration>(
            authority + "/.well-known/openid-configuration", new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(http) { RequireHttps = false });
        var config = await manager.GetConfigurationAsync(CancellationToken.None);
        if (config.Issuer != authority || config.TokenEndpoint != authority + "/protocol/openid-connect/token")
            throw new InvalidOperationException("Unexpected native discovery.");
        var verifier = new Verifier(authority, "business-native", "platform-business-api", config.SigningKeys);
        var initial = await verifier.VerifyAsync(Required("PROBE_NATIVE_ACCESS"), Required("PROBE_NATIVE_REFRESH"), CancellationToken.None)
            ?? throw new InvalidOperationException("Initial native token verification failed.");
        using var exchange = new OidcRefreshExchange(authority, "business-native", verifier, allowDisposableLoopback: true);
        var clock = new Clock(initial.ExpiresAt.AddSeconds(-20));
        var session = new NativeSession(authority, "business-native", "enrollment-mfa", exchange, clock);
        if (!session.Start(initial)) throw new InvalidOperationException("Initial native session rejected.");
        var access = await session.GetAccessAsync() ?? throw new InvalidOperationException("Native refresh rejected.");
        var after = verifier.Last ?? throw new InvalidOperationException("No verified rotation.");
        if (after.RefreshToken == initial.RefreshToken || after.AuthenticatedAt != initial.AuthenticatedAt ||
            after.Subject != initial.Subject || after.SessionId != initial.SessionId ||
            access.Token != after.AccessToken || access.AbsoluteDeadline != initial.AuthenticatedAt.AddHours(12))
            throw new InvalidOperationException("Native refresh binding mismatch.");
        // Parent fixture captures this pipe and checks the actual new tokens.
        Console.Write(JsonSerializer.Serialize(new { access_token = after.AccessToken, refresh_token = after.RefreshToken }));
    }
}
