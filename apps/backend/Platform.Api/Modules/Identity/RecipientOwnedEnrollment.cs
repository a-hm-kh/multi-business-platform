using System.Security.Claims;
using System.Security.Cryptography;
using System.Net.Http.Headers;
using Npgsql;
using NpgsqlTypes;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Disposable single-process coordinator. Captured bearer evidence is never
// accepted from a request body, serialized, logged or written to PostgreSQL.
// Restart/expiry discards it and requires supervised cancellation of the
// existing one-shot workflow, not a second password write or mailbox send.
internal sealed class RecipientOwnedEnrollment : IDisposable
{
    private sealed record Key(Guid Organization,Guid Request);
    private sealed class CapturedActor(HttpContext context,VerifiedExternalIdentity identity,string bearer)
    {
        internal VerifiedExternalIdentity Identity {get;}=identity;
        private readonly Claim[] claims=context.User.Claims.Select(c=>new Claim(c.Type,c.Value,c.ValueType,c.Issuer)).ToArray();
        internal HttpContext NewRequest()
        {
            var result=new DefaultHttpContext{User=new ClaimsPrincipal(new ClaimsIdentity(claims,CustomerBearerAuthentication.Scheme))};
            result.Request.Headers.Authorization=bearer;
            return result;
        }
        public override string ToString()=>"[REDACTED]";
    }
    private sealed class Pending(CapturedActor verifier,byte[]? digest,DateTimeOffset expires)
    {
        internal CapturedActor Verifier {get;}=verifier;
        internal byte[]? Digest {get;}=digest;
        internal DateTimeOffset Expires {get;}=expires;
        internal void Clear(){if(Digest is not null) CryptographicOperations.ZeroMemory(Digest);}
        public override string ToString()=>"[REDACTED]";
    }
    private readonly Dictionary<Key,Pending> entries=new();
    private readonly object sync=new();
    private readonly Timer timer;
    private readonly string connection;
    private readonly ProviderTokenIntrospection provider;
    private readonly VerifiedCredentialSetup credentials;
    private readonly VerifiedLocalActivation activation;
    private readonly SecurityMailTransport mail;
    private bool disposed;

    internal RecipientOwnedEnrollment(string configuration,ProviderTokenIntrospection provider,VerifiedCredentialSetup credentials,
        VerifiedLocalActivation activation,SecurityMailTransport mail)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_recipient_owned_setup_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("Dedicated recipient-owned setup runtime required.");
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=5;settings.CommandTimeout=15;connection=settings.ConnectionString;
        this.provider=provider;this.credentials=credentials;this.activation=activation;this.mail=mail;
        timer=new Timer(_=>{lock(sync) Prune();},null,TimeSpan.FromSeconds(5),TimeSpan.FromSeconds(5));
    }

    private void Prune()
    {
        var now=DateTimeOffset.UtcNow;
        foreach(var key in entries.Where(p=>p.Value.Expires<=now).Select(p=>p.Key).ToArray())
        {
            entries[key].Clear();
            entries.Remove(key);
        }
    }

    private bool Store(Key key,Pending pending)
    {
        lock(sync)
        {
            Prune();
            if(disposed || pending.Expires<=DateTimeOffset.UtcNow || entries.Count>=128 || entries.ContainsKey(key))
            {pending.Clear();return false;}
            entries.Add(key,pending);
            return true;
        }
    }

    private Pending? TakePassword(Key key,byte[] digest)
    {
        lock(sync)
        {
            Prune();
            if(!entries.TryGetValue(key,out var entry) || entry.Digest is not { } expected ||
               !CryptographicOperations.FixedTimeEquals(expected,digest)) return null;
            entries.Remove(key);
            entry.Clear();
            return entry;
        }
    }

    internal async Task<CredentialSetupOutcome> IssueAsync(HttpContext context,Guid request,Guid organization,CancellationToken ct)
    {
        if(request==Guid.Empty || organization==Guid.Empty) return CredentialSetupOutcome.Denied;
        using var code=new CredentialSetupTicket(RandomNumberGenerator.GetBytes(32));
        var digest=SHA256.HashData(code.Bytes);
        try
        {
            var (gate,actor)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(actor is null) return Map(gate);
            var captured=new CapturedActor(context,actor,context.Request.Headers.Authorization.ToString());
            var attested=await credentials.AttestHandoffAsync(context,request,organization,ct);
            if(attested!=CredentialSetupOutcome.Claimed) return attested;
            var expires=DateTimeOffset.UtcNow.AddMinutes(2);
            if(expires>actor.AuthenticatedAt.AddMinutes(5)) expires=actor.AuthenticatedAt.AddMinutes(5);
            if(await Query("issue_recipient_owned_setup",request,organization,actor,digest,ct) is not string destination)
                return CredentialSetupOutcome.Denied;
            // A fresh challenge goes only to the same independently approved
            // recipient address. The first handoff code is not sufficient.
            if(!await mail.SendRecipientSetupAsync(destination,organization,request,code,ct))
                return CredentialSetupOutcome.Unavailable;
            var (after,verified)=await EnrollmentActorGate.CheckAsync(context,provider,ct);
            if(verified is null) return Map(after);
            if(verified!=actor || await Query("ack_recipient_owned_setup",request,organization,actor,digest,ct) is not true)
                return CredentialSetupOutcome.Denied;
            return Store(new(organization,request),new(captured,digest.ToArray(),expires))
                ?CredentialSetupOutcome.Issued:CredentialSetupOutcome.Unavailable;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {return CredentialSetupOutcome.Unavailable;}
        finally{CryptographicOperations.ZeroMemory(digest);}
    }

    // Only the recipient presents this second code and chooses a new secret.
    // The independently verified actor's original request remains separate.
    internal async Task<CredentialSetupOutcome> RedeemAsync(Guid request,Guid organization,CredentialSetupTicket code,
        CredentialSetupTicket recipientSecret,CancellationToken ct)
    {
        if(request==Guid.Empty || organization==Guid.Empty || code.Bytes.Length!=32 || recipientSecret.Bytes.Length!=32 ||
           CryptographicOperations.FixedTimeEquals(code.Bytes,recipientSecret.Bytes)) return CredentialSetupOutcome.Denied;
        var digest=SHA256.HashData(code.Bytes);
        try
        {
            var key=new Key(organization,request);
            var pending=TakePassword(key,digest);
            if(pending is null) return CredentialSetupOutcome.Denied;
            var actorContext=pending.Verifier.NewRequest();
            var (gate,actor)=await EnrollmentActorGate.CheckAsync(actorContext,provider,ct);
            if(actor is null) return Map(gate);
            if(actor!=pending.Verifier.Identity ||
               await Query("claim_recipient_owned_setup",request,organization,actor,digest,ct) is not true)
                return CredentialSetupOutcome.Denied;
            var written=await credentials.SetRecipientPasswordAsync(actorContext,request,organization,recipientSecret,ct);
            if(written!=CredentialSetupOutcome.PasswordObserved) return written;
            var enabled=await credentials.EnableRecipientAsync(actorContext,request,organization,ct);
            if(enabled!=CredentialSetupOutcome.Claimed) return enabled;
            // Only the already-attesting verifier can authorize activation;
            // the target must subsequently prove its own fresh signed login.
            return Store(key,new(pending.Verifier,null,actor.AuthenticatedAt.AddMinutes(5)))
                ?CredentialSetupOutcome.Claimed:CredentialSetupOutcome.Unavailable;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException)
        {return CredentialSetupOutcome.Unavailable;}
        finally{CryptographicOperations.ZeroMemory(digest);}
    }

    internal async Task<CredentialSetupOutcome> ActivateAsync(HttpContext target,Guid request,Guid organization,CancellationToken ct)
    {
        var key=new Key(organization,request);
        Pending? pending;
        lock(sync)
        {
            Prune();
            if(!entries.TryGetValue(key,out pending) || pending.Digest is not null)
                return CredentialSetupOutcome.Denied;
        }
        // A wrong target token must not consume the independently approved
        // activation entry. Existing SQL resolves the exact provider subject.
        var recorded=await credentials.RecordTargetLoginAsync(target,request,organization,ct);
        if(recorded!=CredentialSetupOutcome.Claimed) return recorded;
        lock(sync)
        {
            Prune();
            if(!entries.TryGetValue(key,out var current) || !ReferenceEquals(current,pending))
                return CredentialSetupOutcome.Denied;
            entries.Remove(key);
        }
        var verifierContext=pending.Verifier.NewRequest();
        var actor=ActivationActorEvidence.Capture(verifierContext);
        return await activation.ActivateAsync(target,actor,request,organization,ct);
    }

    private async Task<object?> Query(string function,Guid request,Guid org,VerifiedExternalIdentity actor,byte[] digest,CancellationToken ct)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var cmd=new NpgsqlCommand("SELECT control."+function+"(@request,@org,@iss,@sub,@sid,@auth,@digest)",db);
        cmd.Parameters.AddWithValue("request",NpgsqlDbType.Uuid,request);
        cmd.Parameters.AddWithValue("org",NpgsqlDbType.Uuid,org);
        cmd.Parameters.AddWithValue("iss",NpgsqlDbType.Text,actor.Issuer);
        cmd.Parameters.AddWithValue("sub",NpgsqlDbType.Text,actor.Subject);
        cmd.Parameters.AddWithValue("sid",NpgsqlDbType.Text,actor.ProviderSessionId);
        cmd.Parameters.AddWithValue("auth",NpgsqlDbType.TimestampTz,actor.AuthenticatedAt.ToUniversalTime());
        cmd.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,digest);
        return await cmd.ExecuteScalarAsync(ct);
    }
    private static CredentialSetupOutcome Map(EnrollmentApprovalOutcome outcome)=>
        outcome==EnrollmentApprovalOutcome.ProviderUnavailable?CredentialSetupOutcome.Unavailable:CredentialSetupOutcome.Denied;
    public void Dispose()
    {
        lock(sync)
        {
            disposed=true;
            foreach(var value in entries.Values) value.Clear();
            entries.Clear();
        }
        timer.Dispose();
    }
}
