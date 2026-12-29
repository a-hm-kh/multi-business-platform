using System.Net.Mail;
using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Internal application boundary for independently approved recipient delivery.
// No raw ticket is returned by IssueAsync, and no caller can choose a
// destination at send time. Approval is supervised human evidence, not
// inferred from a provider email claim or SMTP success.
internal sealed class VerifiedBoundRecipientHandoff
{
    private readonly string connection;
    private readonly ProviderTokenIntrospection provider;
    private readonly ProviderEnrollmentProvisioner provisioner;
    private readonly SecurityMailTransport mail;

    internal VerifiedBoundRecipientHandoff(string configuration,ProviderTokenIntrospection provider,
        ProviderEnrollmentProvisioner provisioner,SecurityMailTransport mail)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_bound_handoff_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated bound handoff runtime required.");
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=5;settings.CommandTimeout=15;connection=settings.ConnectionString;
        this.provider=provider;this.provisioner=provisioner;this.mail=mail;
    }

    internal async Task<CredentialSetupOutcome> ApproveAsync(HttpContext context,Guid request,Guid organization,
        string independentlyApprovedEmail,Guid independentEvidence,CancellationToken ct)
    {
        if(request==Guid.Empty || organization==Guid.Empty || independentEvidence==Guid.Empty ||
           !ValidEmail(independentlyApprovedEmail)) return CredentialSetupOutcome.Denied;
        try
        {
            var (gate,actor)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(actor is null) return Map(gate);
            if(actor.Issuer!=provisioner.Authority) return CredentialSetupOutcome.Denied;
            var result=await Query("SELECT control.approve_enrollment_recipient_channel(@request,@org,@iss,@sub,@sid,@auth,@email,@evidence)",
                request,organization,actor,ct,email:independentlyApprovedEmail,evidence:independentEvidence);
            return result is true?CredentialSetupOutcome.Claimed:CredentialSetupOutcome.Denied;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {return CredentialSetupOutcome.Unavailable;}
    }

    internal async Task<CredentialSetupOutcome> IssueAsync(HttpContext context,Guid request,Guid organization,CancellationToken ct)
    {
        if(request==Guid.Empty || organization==Guid.Empty) return CredentialSetupOutcome.Denied;
        using var code=new CredentialSetupTicket(RandomNumberGenerator.GetBytes(32));
        return await ExecuteAsync(context,request,organization,code,true,ct);
    }

    internal Task<CredentialSetupOutcome> ConfirmAsync(HttpContext context,Guid request,Guid organization,
        CredentialSetupTicket returned,CancellationToken ct)=>
        ExecuteAsync(context,request,organization,returned,false,ct);

    private async Task<CredentialSetupOutcome> ExecuteAsync(HttpContext context,Guid request,Guid organization,
        CredentialSetupTicket code,bool issue,CancellationToken ct)
    {
        if(request==Guid.Empty || organization==Guid.Empty || code.Bytes.Length!=32) return CredentialSetupOutcome.Denied;
        var digest=SHA256.HashData(code.Bytes);
        try
        {
            var (gate,actor)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(actor is null) return Map(gate);
            if(actor.Issuer!=provisioner.Authority) return CredentialSetupOutcome.Denied;
            var lookup=await Query("SELECT control.resolve_recipient_handoff_nonce(@request,@org,@iss,@sub,@sid)",request,organization,actor,ct);
            if(lookup is not Guid nonce || nonce==Guid.Empty) return CredentialSetupOutcome.Denied;
            var observed=await provisioner.InspectInitialPasswordAsync(new(organization,request,nonce),ct);
            if(observed.State==ProviderProvisioningState.Unavailable) return CredentialSetupOutcome.Unavailable;
            if(observed.State!=ProviderProvisioningState.InitialPasswordObserved ||
               !Guid.TryParseExact(observed.Subject,"D",out var target) || target==Guid.Empty ||
               observed.CredentialId is not Guid credential || credential==Guid.Empty) return CredentialSetupOutcome.Conflict;
            var (finalGate,finalActor)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(finalActor is null) return Map(finalGate);
            if(finalActor!=actor) return CredentialSetupOutcome.Denied;
            if(!issue)
                return await Query("SELECT control.confirm_bound_recipient_handoff(@request,@org,@iss,@sub,@sid,@auth,@nonce,@target,@credential,@digest)",
                    request,organization,actor,ct,nonce,target,credential,digest) is true
                    ?CredentialSetupOutcome.Claimed:CredentialSetupOutcome.Denied;
            var result=await Query("SELECT control.issue_bound_recipient_handoff(@request,@org,@iss,@sub,@sid,@auth,@nonce,@target,@credential,@digest)",
                request,organization,actor,ct,nonce,target,credential,digest);
            if(result is not string destination || !ValidEmail(destination)) return CredentialSetupOutcome.Denied;
            // Committed one-shot challenge precedes external delivery. An
            // uncertain send stays unconfirmed; never issue another code.
            if(!await mail.SendHandoffAsync(destination,code,ct)) return CredentialSetupOutcome.Unavailable;
            var (ackGate,ackActor)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(ackActor is null) return Map(ackGate);
            if(ackActor!=actor) return CredentialSetupOutcome.Denied;
            return await Query("SELECT control.ack_bound_recipient_handoff(@request,@org,@iss,@sub,@sid,@auth,@digest)",
                request,organization,actor,ct,digest:digest) is true?CredentialSetupOutcome.Issued:CredentialSetupOutcome.Denied;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {return CredentialSetupOutcome.Unavailable;}
        finally{CryptographicOperations.ZeroMemory(digest);}
    }

    private async Task<object?> Query(string sql,Guid request,Guid org,VerifiedExternalIdentity actor,CancellationToken ct,
        Guid? nonce=null,Guid? target=null,Guid? credential=null,byte[]? digest=null,string? email=null,Guid? evidence=null)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var cmd=new NpgsqlCommand(sql,db);
        cmd.Parameters.AddWithValue("request",NpgsqlDbType.Uuid,request);
        cmd.Parameters.AddWithValue("org",NpgsqlDbType.Uuid,org);
        cmd.Parameters.AddWithValue("iss",NpgsqlDbType.Text,actor.Issuer);
        cmd.Parameters.AddWithValue("sub",NpgsqlDbType.Text,actor.Subject);
        cmd.Parameters.AddWithValue("sid",NpgsqlDbType.Text,actor.ProviderSessionId);
        cmd.Parameters.AddWithValue("auth",NpgsqlDbType.TimestampTz,actor.AuthenticatedAt.ToUniversalTime());
        if(nonce is Guid n) cmd.Parameters.AddWithValue("nonce",NpgsqlDbType.Uuid,n);
        if(target is Guid t) cmd.Parameters.AddWithValue("target",NpgsqlDbType.Uuid,t);
        if(credential is Guid c) cmd.Parameters.AddWithValue("credential",NpgsqlDbType.Uuid,c);
        if(digest is not null) cmd.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,digest);
        if(email is not null) cmd.Parameters.AddWithValue("email",NpgsqlDbType.Text,email);
        if(evidence is Guid e) cmd.Parameters.AddWithValue("evidence",NpgsqlDbType.Uuid,e);
        return await cmd.ExecuteScalarAsync(ct);
    }
    private static bool ValidEmail(string email)=>!string.IsNullOrWhiteSpace(email)&&email.Length<=254 &&
        !email.Any(c=>char.IsControl(c)||char.IsWhiteSpace(c)) &&
        MailAddress.TryCreate(email,out var parsed)&&parsed.Address==email&&parsed.DisplayName.Length==0;
    private static CredentialSetupOutcome Map(EnrollmentApprovalOutcome outcome)=>
        outcome==EnrollmentApprovalOutcome.ProviderUnavailable?CredentialSetupOutcome.Unavailable:CredentialSetupOutcome.Denied;
}
