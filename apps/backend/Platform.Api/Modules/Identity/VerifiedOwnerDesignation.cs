using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

internal enum OwnerDesignationOutcome { Denied, Unavailable, LocalDesignationRecorded, ProviderPolicyObserved }

// Only a separately scoped central administrator may designate the mandatory
// authentication policy. The operation never grants business permissions.
internal sealed class VerifiedOwnerDesignation
{
    private readonly string connection, targetIssuer;
    private readonly ProviderTokenIntrospection administrator;
    private readonly OwnerProviderMfaProvisioner ownerPolicy;

    internal VerifiedOwnerDesignation(string configuration,string targetIssuer,
        ProviderTokenIntrospection administrator,OwnerProviderMfaProvisioner ownerPolicy)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_owner_designation_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password) ||
           !Uri.TryCreate(targetIssuer,UriKind.Absolute,out var uri) || uri.Scheme!="http" ||
           uri.Host!="127.0.0.1" || uri.AbsolutePath!="/realms/business" ||
           uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 ||
           targetIssuer.EndsWith('/') || ownerPolicy.Authority!=targetIssuer)
            throw new InvalidOperationException("Dedicated owner designation configuration required.");
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=5;settings.CommandTimeout=15;connection=settings.ConnectionString;
        this.targetIssuer=targetIssuer;this.administrator=administrator;this.ownerPolicy=ownerPolicy;
    }

    internal async Task<OwnerDesignationOutcome> DesignateAsync(HttpContext context,Guid request,Guid organization,Guid account,CancellationToken ct)
    {
        var actor=PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
        var now=DateTimeOffset.UtcNow;
        if(request==Guid.Empty || organization==Guid.Empty || account==Guid.Empty || actor is null ||
           actor.AuthenticatedAt>now || now-actor.AuthenticatedAt>=TimeSpan.FromMinutes(5) ||
           !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(),out var header) ||
           !string.Equals(header.Scheme,"Bearer",StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
            return OwnerDesignationOutcome.Denied;
        try
        {
            var state=await administrator.CheckAdministratorAsync(header.Parameter,actor,ct);
            if(state!=ProviderTokenState.Active)
                return state==ProviderTokenState.Unavailable?OwnerDesignationOutcome.Unavailable:OwnerDesignationOutcome.Denied;
            // DB commits designation and immediate denial before any provider mutation.
            await using(var db=new NpgsqlConnection(connection))
            {
                await db.OpenAsync(ct);
                await using var cmd=new NpgsqlCommand("SELECT control.designate_owner_authentication(@request,@org,@account,@target,@iss,@sub,@sid,@auth)",db);
                cmd.Parameters.AddWithValue("request",NpgsqlDbType.Uuid,request);
                cmd.Parameters.AddWithValue("org",NpgsqlDbType.Uuid,organization);
                cmd.Parameters.AddWithValue("account",NpgsqlDbType.Uuid,account);
                cmd.Parameters.AddWithValue("target",NpgsqlDbType.Text,targetIssuer);
                cmd.Parameters.AddWithValue("iss",NpgsqlDbType.Text,actor.Issuer);
                cmd.Parameters.AddWithValue("sub",NpgsqlDbType.Text,actor.Subject);
                cmd.Parameters.AddWithValue("sid",NpgsqlDbType.Text,actor.ProviderSessionId);
                cmd.Parameters.AddWithValue("auth",NpgsqlDbType.TimestampTz,actor.AuthenticatedAt.ToUniversalTime());
                if(await cmd.ExecuteScalarAsync(ct) is not true) return OwnerDesignationOutcome.Denied;
            }
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {return OwnerDesignationOutcome.Unavailable;}
        // The committed local designation is itself a durable denial boundary.
        // On failed or uncertain provider enforcement it stays designated but
        // ineligible; a dedicated maintenance process can safely reconcile it.
        if(ct.IsCancellationRequested) return OwnerDesignationOutcome.LocalDesignationRecorded;
        // Exact replay should not invalidate a previously observed live policy.
        if(await ownerPolicy.AuditAsync(organization,account,ct))
            return OwnerDesignationOutcome.ProviderPolicyObserved;
        return await ownerPolicy.EnforceAsync(organization,account,ct)
            ?OwnerDesignationOutcome.ProviderPolicyObserved:OwnerDesignationOutcome.LocalDesignationRecorded;
    }
}
