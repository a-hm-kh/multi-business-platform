using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace Platform.Api.Modules.Authentication;

// Only verified provider identity; never a grant of organization/branch/business access.
public sealed record VerifiedExternalIdentity(string Issuer, string Subject, string ProviderSessionId, DateTimeOffset AuthenticatedAt);

public static class CustomerBearerAuthentication
{
    public const string Scheme = "CustomerBearer";
    public const string Audience = "platform-business-api";
    public const string NativeClient = "business-native";
    public const string IdentityOnlyPolicy = "VerifiedExternalIdentityOnly";
    internal const string EnrollmentMfaAcr = "enrollment-mfa";

    public static void AddCustomerBearerAuthentication(this IServiceCollection services, string? authority)
    {
        if (authority is not null &&
            (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) ||
             uri.Scheme != Uri.UriSchemeHttp || !uri.IsLoopback ||
             uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
             uri.AbsolutePath != "/realms/business" || authority.EndsWith('/')))
            throw new InvalidOperationException("Only a local development business issuer is supported.");

        services.AddAuthentication(Scheme).AddJwtBearer(Scheme, options =>
        {
            options.Authority = authority;
            // Program rejects all non-Development startup. HTTP is for a loopback probe only.
            options.RequireHttpsMetadata = false;
            options.MapInboundClaims = false;
            options.SaveToken = false;
            options.IncludeErrorDetails = false;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = authority,
                IssuerValidator = (issuer, _, _) =>
                    authority is not null && string.Equals(issuer, authority, StringComparison.Ordinal)
                        ? issuer : throw new SecurityTokenInvalidIssuerException("Unexpected issuer."),
                ValidateAudience = true,
                RequireAudience = true,
                ValidAudience = Audience,
                IgnoreTrailingSlashWhenValidatingAudience = false,
                RequireSignedTokens = true,
                ValidateIssuerSigningKey = true,
                ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
                ValidateLifetime = true,
                RequireExpirationTime = true,
                ClockSkew = TimeSpan.Zero
            };
            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = context =>
                {
                    if (authority is null || context.Principal is null ||
                        !TryRead(context.Principal, "iss", out var issuer) ||
                        !TryRead(context.Principal, "sub", out var subject) ||
                        !TryRead(context.Principal, "sid", out var session) ||
                        !TryRead(context.Principal, "typ", out var type) || type != "Bearer" ||
                        !TryRead(context.Principal, "azp", out var client) || client != NativeClient ||
                        !string.Equals(issuer, authority, StringComparison.Ordinal) ||
                        !CustomerAuthenticationWindow.TryReadInstant(context.Principal, "auth_time", out var authenticatedAt) ||
                        !CustomerAuthenticationWindow.TryReadInstant(context.Principal, "iat", out var issuedAt) ||
                        !CustomerAuthenticationWindow.TryReadInstant(context.Principal, "exp", out var expiresAt) ||
                        !CustomerAuthenticationWindow.AllowsToken(authenticatedAt, issuedAt, expiresAt, DateTimeOffset.UtcNow))
                    {
                        context.Fail("Invalid customer access token.");
                        return Task.CompletedTask;
                    }

                    // Discard roles and tenant hints. Preserve only the exact signed
                    // assurance value emitted by the configured password+OTP flow.
                    var normalized = new ClaimsIdentity(new[]
                    {
                        new Claim("iss", issuer), new Claim("sub", subject), new Claim("sid", session),
                        new Claim("auth_time", authenticatedAt.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), ClaimValueTypes.Integer64)
                    }, Scheme);
                    if (TryRead(context.Principal, "acr", out var acr) &&
                        string.Equals(acr, EnrollmentMfaAcr, StringComparison.Ordinal))
                        normalized.AddClaim(new Claim("acr", EnrollmentMfaAcr));
                    context.Principal = new ClaimsPrincipal(normalized);
                    return Task.CompletedTask;
                }
            };
        });
        // A verified external identity is insufficient for business authorization.
        // Undeclared routes and bare RequireAuthorization() remain closed until the
        // internal account/session/membership/branch/permission chain exists.
        var deny = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder(Scheme)
            .RequireAuthenticatedUser().RequireAssertion(_ => false).Build();
        services.AddAuthorizationBuilder()
            .SetDefaultPolicy(deny).SetFallbackPolicy(deny)
            .AddPolicy(IdentityOnlyPolicy, policy => policy.AddAuthenticationSchemes(Scheme)
                .RequireAuthenticatedUser());
    }

    public static VerifiedExternalIdentity? GetVerifiedIdentity(ClaimsPrincipal principal)
    {
        if (principal.Identity?.IsAuthenticated != true ||
            principal.Identity.AuthenticationType != Scheme ||
            !TryRead(principal, "iss", out var issuer) ||
            !TryRead(principal, "sub", out var subject) ||
            !TryRead(principal, "sid", out var session) ||
            !CustomerAuthenticationWindow.TryReadInstant(principal, "auth_time", out var authenticatedAt))
            return null;
        return new(issuer, subject, session, authenticatedAt);
    }

    // Mandatory owner sign-in assurance lasts only within the original
    // authentication window. Recent enrollment step-up remains separate.
    internal static bool HasOwnerMfa(ClaimsPrincipal principal, DateTimeOffset now)
    {
        var identity = GetVerifiedIdentity(principal);
        return identity is not null &&
            TryRead(principal, "acr", out var acr) &&
            string.Equals(acr, EnrollmentMfaAcr, StringComparison.Ordinal) &&
            CustomerAuthenticationWindow.AllowsSession(identity.AuthenticatedAt, now);
    }

    // A signed assurance claim is not an organization grant. This development
    // gate also bounds the age of the original authentication, not token refresh.
    internal static bool HasEnrollmentMfa(ClaimsPrincipal principal, DateTimeOffset now)
    {
        var identity = GetVerifiedIdentity(principal);
        return identity is not null &&
            TryRead(principal, "acr", out var acr) &&
            string.Equals(acr, EnrollmentMfaAcr, StringComparison.Ordinal) &&
            identity.AuthenticatedAt <= now &&
            now - identity.AuthenticatedAt < TimeSpan.FromMinutes(5);
    }

    private static bool TryRead(ClaimsPrincipal principal, string name, out string value)
    {
        var claims = principal.FindAll(name).ToArray();
        value = claims.Length == 1 ? claims[0].Value : "";
        return !string.IsNullOrWhiteSpace(value) && value.Length <= 512;
    }
}
