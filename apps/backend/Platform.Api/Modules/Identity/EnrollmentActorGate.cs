using System.Net.Http.Headers;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// The verified actor belongs to this request. A positive provider check is
// point-in-time evidence, never cached or a substitute for local authorization.
internal static class EnrollmentActorGate
{
    internal static async Task<(EnrollmentApprovalOutcome Outcome, VerifiedExternalIdentity? Actor)> CheckAsync(
        HttpContext context, ProviderTokenIntrospection provider, CancellationToken cancellationToken)
    {
        var actor = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (actor is null || !CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow) ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(header.Parameter))
            return (EnrollmentApprovalOutcome.Denied, null);
        var state = await provider.CheckOwnerAsync(header.Parameter, actor, cancellationToken);
        if (state != ProviderTokenState.Active)
            return (state == ProviderTokenState.Inactive ? EnrollmentApprovalOutcome.Denied
                : EnrollmentApprovalOutcome.ProviderUnavailable, null);
        return CustomerBearerAuthentication.HasEnrollmentMfa(context.User, DateTimeOffset.UtcNow)
            ? (EnrollmentApprovalOutcome.Approved, actor) : (EnrollmentApprovalOutcome.Denied, null);
    }
}
