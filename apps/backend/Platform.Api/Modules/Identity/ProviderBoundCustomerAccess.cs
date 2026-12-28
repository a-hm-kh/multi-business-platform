using System.Net.Http.Headers;
using System.Security.Claims;
using Npgsql;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal sealed record CustomerEligibility(CredentialSetupOutcome Outcome, ResolvedCustomerSession? Session = null);

// One reusable identity/session eligibility boundary for customer operations.
// It does not grant branch, role, permission or entitlement authorization.
// Current local state is re-read after the provider check, without cached
// positive evidence. Subsequent business writes still need their own
// transactional authorization; a point-in-time check is not a lock.
internal static class ProviderBoundCustomerAccess
{
    internal static Task<CustomerEligibility> ResolveAsync(HttpContext context, Guid organization,
        CustomerSessionResolver resolver, ProviderTokenIntrospection provider, CancellationToken ct) =>
        ResolveAsync(context, organization, resolver.ResolveAsync, provider, ct);

    internal static async Task<CustomerEligibility> ResolveAsync(HttpContext context, Guid organization,
        Func<ClaimsPrincipal,Guid,CancellationToken,Task<ResolvedCustomerSession?>> resolve,
        ProviderTokenIntrospection provider, CancellationToken ct)
    {
        var identity=CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (organization==Guid.Empty || identity is null ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(),out var header) ||
            !string.Equals(header.Scheme,"Bearer",StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return new(CredentialSetupOutcome.Denied);
        try
        {
            var first=await resolve(context.User,organization,ct);
            if (first is null || first.OrganizationId!=organization) return new(CredentialSetupOutcome.Denied);
            // Require the exact signed original authentication for both
            // account classes, and current high assurance for owners.
            var state=first.OwnerMfaRequired
                ? await provider.CheckOwnerAsync(header.Parameter,identity,ct)
                : await provider.CheckRecoveryAsync(header.Parameter,identity,false,ct);
            if (state!=ProviderTokenState.Active)
                return new(state==ProviderTokenState.Inactive?CredentialSetupOutcome.Denied:CredentialSetupOutcome.Unavailable);
            var final=await resolve(context.User,organization,ct);
            return final==first?new(CredentialSetupOutcome.Claimed,final):new(CredentialSetupOutcome.Denied);
        }
        catch (Exception ex) when (ex is NpgsqlException or TimeoutException)
        { return new(CredentialSetupOutcome.Unavailable); }
    }
}
