using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Platform.Api.Modules.Authentication;

internal sealed record VerifiedPlatformAdministratorIdentity(string Issuer, string Subject, string ProviderSessionId, DateTimeOffset AuthenticatedAt);

// Separate issuer, audience, scheme and normalized identity. This proves an
// MFA-authenticated external identity, NOT platform administrator authorization.
// Never register a production route until local grants and lifecycle are verified.
internal static class PlatformAdministratorAuthentication
{
    internal const string Scheme = "PlatformAdministratorBearer";
    internal const string Audience = "platform-admin-api";
    internal const string NativeClient = "platform-admin-native";
    internal const string IdentityOnlyPolicy = "VerifiedPlatformAdministratorIdentityOnly";
    internal const string MfaAcr = "enrollment-mfa";

    internal static void AddPlatformAdministratorAuthentication(this IServiceCollection services, string authority)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttp || !uri.IsLoopback ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            uri.AbsolutePath != "/realms/platform-admin" || authority.EndsWith('/'))
            throw new InvalidOperationException("Only a local development administration issuer is supported.");

        // Do not change the default customer authentication scheme or policies.
        services.AddAuthentication().AddJwtBearer(Scheme, options =>
        {
            options.Authority = authority;
            options.RequireHttpsMetadata = false;
            options.MapInboundClaims = false;
            options.SaveToken = false;
            options.IncludeErrorDetails = false;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = authority,
                IssuerValidator = (issuer, _, _) =>
                    string.Equals(issuer, authority, StringComparison.Ordinal)
                        ? issuer : throw new SecurityTokenInvalidIssuerException("Unexpected issuer."),
                ValidateAudience = true, RequireAudience = true, ValidAudience = Audience,
                IgnoreTrailingSlashWhenValidatingAudience = false,
                RequireSignedTokens = true, ValidateIssuerSigningKey = true,
                ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                ValidateLifetime = true, RequireExpirationTime = true, ClockSkew = TimeSpan.Zero
            };
            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = context =>
                {
                    var p = context.Principal;
                    if (p is null || !Read(p, "iss", out var issuer) || issuer != authority ||
                        !Read(p, "sub", out var subject) || !Read(p, "sid", out var sid) ||
                        !Read(p, "typ", out var type) || type != "Bearer" ||
                        !Read(p, "azp", out var client) || client != NativeClient ||
                        !Read(p, "acr", out var acr) || acr != MfaAcr ||
                        !CustomerAuthenticationWindow.TryReadInstant(p, "auth_time", out var auth) ||
                        !CustomerAuthenticationWindow.TryReadInstant(p, "iat", out var issued) ||
                        !CustomerAuthenticationWindow.TryReadInstant(p, "exp", out var expiry) ||
                        !CustomerAuthenticationWindow.AllowsToken(auth, issued, expiry, DateTimeOffset.UtcNow))
                    {
                        context.Fail("Invalid administrative access token.");
                        return Task.CompletedTask;
                    }
                    context.Principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
                    {
                        new Claim("iss", issuer), new Claim("sub", subject), new Claim("sid", sid),
                        new Claim("acr", MfaAcr),
                        new Claim("auth_time", auth.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), ClaimValueTypes.Integer64)
                    }, Scheme));
                    return Task.CompletedTask;
                }
            };
        });
        services.AddAuthorizationBuilder().AddPolicy(IdentityOnlyPolicy, policy =>
            policy.AddAuthenticationSchemes(Scheme).RequireAuthenticatedUser()
                .RequireAssertion(context => GetVerifiedIdentity(context.User) is not null));
    }

    internal static VerifiedPlatformAdministratorIdentity? GetVerifiedIdentity(ClaimsPrincipal p)
    {
        if (p.Identity?.IsAuthenticated != true || p.Identity.AuthenticationType != Scheme ||
            !Read(p, "iss", out var issuer) || !Read(p, "sub", out var subject) ||
            !Read(p, "sid", out var sid) || !Read(p, "acr", out var acr) || acr != MfaAcr ||
            !CustomerAuthenticationWindow.TryReadInstant(p, "auth_time", out var auth)) return null;
        return new(issuer, subject, sid, auth);
    }

    private static bool Read(ClaimsPrincipal p, string name, out string value)
    {
        var claims = p.FindAll(name).ToArray();
        value = claims.Length == 1 ? claims[0].Value : "";
        return !string.IsNullOrWhiteSpace(value) && value.Length <= 512;
    }
}
