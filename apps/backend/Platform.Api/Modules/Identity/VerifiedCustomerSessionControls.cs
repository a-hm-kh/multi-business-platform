using System.Net.Http.Headers;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Own-session controls for designated owners and an immediate local logout
// for every customer account. This capability never manages another account.
internal sealed class VerifiedCustomerSessionControls
{
    private readonly string connection;
    private readonly ProviderTokenIntrospection provider;
    internal VerifiedCustomerSessionControls(string configuration,ProviderTokenIntrospection provider)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_customer_session_controls_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated customer session controls configuration required.");
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=5;settings.CommandTimeout=15;connection=settings.ConnectionString;this.provider=provider;
    }

    internal Task<SessionManagementResult> IssueScopedOperatorAsync(HttpContext context,Guid organization,CancellationToken ct)=>
        ExecuteAsync(context,organization,null,false,"SELECT control.issue_scoped_operator_customer_session(@org,@iss,@sub,@sid,@auth)",ct);

    internal Task<SessionManagementResult> ListOwnerAsync(HttpContext context,Guid organization,CancellationToken ct)=>
        ExecuteAsync(context,organization,null,false,"SELECT control.list_owner_sessions(@org,@iss,@sub,@sid,@auth)",ct);
    internal Task<SessionManagementResult> RevokeOwnerAsync(HttpContext context,Guid organization,Guid session,CancellationToken ct)=>
        ExecuteAsync(context,organization,session,false,"SELECT control.revoke_owner_session(@org,@iss,@sub,@sid,@auth,@target)",ct);
    internal Task<SessionManagementResult> LogoutAsync(HttpContext context,Guid organization,CancellationToken ct)=>
        ExecuteAsync(context,organization,null,true,"SELECT control.logout_own_customer_session(@iss,@sub,@sid,@org,@auth)",ct);

    private async Task<SessionManagementResult> ExecuteAsync(HttpContext context,Guid org,Guid? target,bool logout,string sql,CancellationToken ct)
    {
        var actor=CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if(org==Guid.Empty || target==Guid.Empty || actor is null ||
           !CustomerAuthenticationWindow.AllowsSession(actor.AuthenticatedAt,DateTimeOffset.UtcNow))
            return new(CredentialSetupOutcome.Denied);
        try
        {
            if(!logout)
            {
                if(!CustomerBearerAuthentication.HasOwnerMfa(context.User,DateTimeOffset.UtcNow) ||
                   !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(),out var header) ||
                   !string.Equals(header.Scheme,"Bearer",StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(header.Parameter))
                    return new(CredentialSetupOutcome.Denied);
                var state=await provider.CheckOwnerAsync(header.Parameter,actor,ct);
                if(state!=ProviderTokenState.Active)
                    return new(state==ProviderTokenState.Unavailable?CredentialSetupOutcome.Unavailable:CredentialSetupOutcome.Denied);
            }
            await using var db=new NpgsqlConnection(connection);
            await db.OpenAsync(ct);
            await using var cmd=new NpgsqlCommand(sql,db);
            cmd.Parameters.AddWithValue("org",NpgsqlDbType.Uuid,org);
            cmd.Parameters.AddWithValue("iss",NpgsqlDbType.Text,actor.Issuer);
            cmd.Parameters.AddWithValue("sub",NpgsqlDbType.Text,actor.Subject);
            cmd.Parameters.AddWithValue("sid",NpgsqlDbType.Text,actor.ProviderSessionId);
            cmd.Parameters.AddWithValue("auth",NpgsqlDbType.TimestampTz,actor.AuthenticatedAt.ToUniversalTime());
            if(target is Guid id) cmd.Parameters.AddWithValue("target",NpgsqlDbType.Uuid,id);
            var result=await cmd.ExecuteScalarAsync(ct);
            if(result is bool accepted) return new(accepted?CredentialSetupOutcome.Claimed:CredentialSetupOutcome.Denied);
            if(result is Guid session && session!=Guid.Empty) return new(CredentialSetupOutcome.Claimed,SessionId:session);
            if(result is string json)
            {
                using var doc=JsonDocument.Parse(json);
                if(doc.RootElement.ValueKind==JsonValueKind.Array) return new(CredentialSetupOutcome.Claimed,doc.RootElement.Clone());
            }
            return new(CredentialSetupOutcome.Denied);
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or JsonException)
        {return new(CredentialSetupOutcome.Unavailable);}
    }
}
