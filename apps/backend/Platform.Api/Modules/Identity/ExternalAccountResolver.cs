using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Platform.Api.Infrastructure;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Internal prerequisite only. This result cannot authorize an organization,
// session, branch or operation. Never bind a principal from request data.
internal sealed class ExternalAccountResolver(ControlDbContext db)
{
    internal async Task<Guid?> ResolveAsync(ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        var identity = CustomerBearerAuthentication.GetVerifiedIdentity(principal);
        if (identity is null) return null;

        // Exact issuer/subject from verified middleware; no email fallback,
        // automatic linking, client-supplied account ID or cached active state.
        return await (from link in db.ExternalIdentities
                      join account in db.IdentityAccounts on link.AccountId equals account.Id
                      where link.Issuer == identity.Issuer && link.Subject == identity.Subject &&
                            link.IsActive && account.IsActive && account.OrganizationId != null
                      select (Guid?)account.Id).SingleOrDefaultAsync(cancellationToken);
    }
}
