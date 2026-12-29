using Npgsql;
using NpgsqlTypes;
using System.Security.Cryptography;

namespace Platform.Api.Modules.Identity;

// Explicit offline operator command, never an HTTP endpoint. The separately
// supplied review file digest is a reference to external reviewed evidence,
// not cryptographic proof that a human performed the review correctly.
// It cannot authorize release of lost or unverifiable history.
internal static class JournalReviewCommand
{
    internal static async Task<int> RunAsync(string kind,string configuration,string source,string access,string issuer,string witnessConnection,
        Func<string,string> required,CancellationToken ct)
    {
        var reader=new ProviderSecurityJournal(source,access,issuer,witnessConnection,readOnly:true);
        var head=await reader.ReadLiveHeadAsync(ct);
        if(head is null) return 1;
        var witness=new IndependentSecurityWitness(witnessConnection,issuer,"platform_witness_reader");
        var retained=await witness.ReadAsync(ct);
        if(retained is null || retained.Fenced || retained.Epoch!=head.Epoch || retained.Head>head.Head) return 1;
        string role=kind switch
        {
            "journal-register"=>"platform_journal_bootstrap_runtime",
            "journal-propose-release"=>"platform_journal_review_runtime",
            "journal-release"=>"platform_journal_release_runtime",
            _=>throw new InvalidOperationException("Unsupported journal review operation.")
        };
        var connection=ProviderSecurityJournal.Validate(configuration,"platform_control",role);
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        if(kind=="journal-register")
        {
            if(retained.Head!=0 || retained.Anchor!=Guid.Empty) return 1;
            // Start the mirror immediately after this explicit registration;
            // it does not clear the bootstrap quarantine.
            await using var register=new NpgsqlCommand("SELECT control.register_provider_journal(@iss,@epoch)",db);
            register.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
            register.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
            return await register.ExecuteScalarAsync(ct) is true?0:1;
        }
        if(!retained.Matches(head)) return 1;
        if(!Guid.TryParseExact(required("REVIEW_ID"),"D",out var review) || review==Guid.Empty) return 2;
        byte[]? digest=null;
        try
        {
            digest=Convert.FromHexString(required("REVIEW_EVIDENCE_SHA256"));
            if(digest.Length!=32 || digest.All(b=>b==0)) return 2;
            Guid incident;
            await using(var query=new NpgsqlCommand("SELECT incident_id,reviewable,epoch,head,anchor FROM control.read_journal_review_state(@iss)",db))
            {
                query.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
                await using var row=await query.ExecuteReaderAsync(ct);
                if(!await row.ReadAsync(ct) || !row.GetBoolean(1) || row.GetGuid(2)!=head.Epoch ||
                   row.GetInt64(3)!=head.Head || row.GetGuid(4)!=head.Anchor) return 1;
                incident=row.GetGuid(0);
                if(await row.ReadAsync(ct)) return 1;
            }
            if(!Guid.TryParseExact(required("INCIDENT_ID"),"D",out var expectedIncident) || expectedIncident!=incident)
                return 1;
            // Re-read the live provider just before submitting the review.
            // A concurrent mutation after this point is still blocked by
            // the host's per-request live source and checkpoint comparison.
            if(await reader.ReadLiveHeadAsync(ct)!=head || await witness.ReadAsync(ct) is not { } current || !current.Matches(head)) return 1;
            await using var cmd=new NpgsqlCommand(kind=="journal-propose-release"
                ?"SELECT control.propose_provider_journal_release(@review,@incident,@iss,@epoch,@head,@anchor,@digest)"
                :"SELECT control.release_reviewed_provider_journal(@review,@iss,@epoch,@head,@anchor,@digest)",db);
            cmd.Parameters.AddWithValue("review",NpgsqlDbType.Uuid,review);
            if(kind=="journal-propose-release") cmd.Parameters.AddWithValue("incident",NpgsqlDbType.Uuid,incident);
            cmd.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
            cmd.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
            cmd.Parameters.AddWithValue("head",NpgsqlDbType.Bigint,head.Head);
            cmd.Parameters.AddWithValue("anchor",NpgsqlDbType.Uuid,head.Anchor);
            cmd.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,digest);
            return await cmd.ExecuteScalarAsync(ct) is true?0:1;
        }
        finally{if(digest is not null) CryptographicOperations.ZeroMemory(digest);}
    }
}
