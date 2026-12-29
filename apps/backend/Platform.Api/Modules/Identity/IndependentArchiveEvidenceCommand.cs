using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Explicit offline operator command. Only a pinned version-2 archive with
// two independently verified signatures and two complete logical-state
// readbacks can enter the exact PLANNED restore release procedure.
// Genuinely missing/unverified history never uses this procedure.
internal static class IndependentArchiveEvidenceCommand
{
    internal static async Task<bool> RunAsync(string kind,string connection,Func<string,string> required,CancellationToken ct)
    {
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(10));ct=timeout.Token;
            var bytes=await IndependentBackupManifestVerifier.ReadBoundedAsync(required("ARCHIVE_MANIFEST_PATH"),
                IndependentBackupManifestVerifier.MaximumManifestBytes,ct);
            var first=await IndependentBackupManifestVerifier.ReadBoundedAsync(required("ARCHIVE_SIGNATURE_ONE_PATH"),128,ct);
            var second=await IndependentBackupManifestVerifier.ReadBoundedAsync(required("ARCHIVE_SIGNATURE_TWO_PATH"),128,ct);
            var keyOne=Convert.FromBase64String(required("ARCHIVE_SIGNER_ONE_PUBLIC_KEY"));
            var keyTwo=Convert.FromBase64String(required("ARCHIVE_SIGNER_TWO_PUBLIC_KEY"));
            var verified=IndependentBackupManifestVerifier.Verify(bytes,first,second,keyOne,keyTwo,DateTimeOffset.UtcNow);
            if(verified is null) return false;
            var m=verified.Manifest;
            var controlPath=Path.GetFullPath(required("CONTROL_ARCHIVE_PATH"));
            var providerPath=Path.GetFullPath(required("PROVIDER_ARCHIVE_PATH"));
            if(string.Equals(controlPath,providerPath,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal) ||
               !await IndependentBackupManifestVerifier.VerifyArtifactAsync(controlPath,m.ControlDigest,ct) ||
               !await IndependentBackupManifestVerifier.VerifyArtifactAsync(providerPath,m.ProviderDigest,ct)) return false;
            bool pin=kind=="witness-pin-archive";
            bool propose=kind=="witness-review-exact-restore",release=kind=="witness-release-exact-restore";
            bool full=m.ControlStateDigest is not null && m.ProviderStateDigest is not null;
            bool requireState=propose || release || kind=="witness-verify-restored-state" || (pin && full);
            if(requireState && !full) return false;
            // Do not fingerprint a different database from the actual
            // journal/restore-barrier connection. No pooled offline sessions.
            string? controlReader=null,providerReader=null;
            if(requireState || pin || kind=="witness-verify-restored-heads")
            {
                controlReader=Unpooled(required("JOURNAL_ACCESS_CONNECTION"));
                providerReader=Unpooled(required("JOURNAL_SOURCE_CONNECTION"));
            }
            if(requireState)
            {
                // Both the signed full-state baseline and the independent
                // local revision must agree. A planned fence does not bypass
                // continuity checking or bless an older local-only state.
                var local=new ControlSecurityRevisionGuard(controlReader!,Required("JOURNAL_WITNESS_CONNECTION"));
                if(!await local.AccessReadyAsync(ct,allowFenced:true)) return false;
                var controlOffline=required("CONTROL_OFFLINE_CONNECTION");
                var providerOffline=required("PROVIDER_OFFLINE_CONNECTION");
                if(!SameDatabase(controlOffline,controlReader!) || !SameDatabase(providerOffline,providerReader!)) return false;
                var controlState=await OfflineDatabaseFingerprint.ComputeAsync(controlOffline,"platform_control",ct);
                var providerState=await OfflineDatabaseFingerprint.ComputeAsync(providerOffline,"platform_identity",ct);
                if(!CryptographicOperations.FixedTimeEquals(controlState,m.ControlStateDigest!) ||
                   !CryptographicOperations.FixedTimeEquals(providerState,m.ProviderStateDigest!)) return false;
            }
            if(controlReader is not null && providerReader is not null)
            {
                foreach(var tuple in new[]{m.Business,m.Administrator})
                {
                    var journal=new ProviderSecurityJournal(providerReader,controlReader,
                        tuple.Issuer,required("JOURNAL_WITNESS_CONNECTION"),readOnly:true);
                    if(!tuple.Matches(await journal.ReadLiveHeadAsync(ct)) ||
                       !tuple.Matches(await journal.ReadControlHeadAsync(ct))) return false;
                }
            }
            string role=pin?"platform_witness_archive":propose?"platform_witness_restore_reviewer":
                release?"platform_witness_restore_release":"platform_witness_reader";
            await using var db=new NpgsqlConnection(ProviderSecurityJournal.Validate(connection,"platform_security_witness",role));
            await db.OpenAsync(ct);
            string sql=pin
                ?full?"SELECT witness.pin_full_state_archive(@incident,@archive,@digest,@one,@two,@control,@provider,@created,@biss,@bepoch,@bhead,@banchor,@aiss,@aepoch,@ahead,@aanchor,@cstate,@pstate)"
                     :"SELECT witness.pin_archive_manifest(@incident,@archive,@digest,@one,@two,@control,@provider,@created,@biss,@bepoch,@bhead,@banchor,@aiss,@aepoch,@ahead,@aanchor)"
                :full?"SELECT witness.matches_full_state_archive(@incident,@archive,@digest,@one,@two,@cstate,@pstate)"
                     :"SELECT witness.matches_archive_manifest(@incident,@archive,@digest,@one,@two)";
            await using(var q=new NpgsqlCommand(sql,db))
            {
                BindManifest(q,verified);
                q.Parameters.AddWithValue("one",NpgsqlDbType.Bytea,verified.SignerOne);
                q.Parameters.AddWithValue("two",NpgsqlDbType.Bytea,verified.SignerTwo);
                if(full)
                {
                    q.Parameters.AddWithValue("cstate",NpgsqlDbType.Bytea,m.ControlStateDigest!);
                    q.Parameters.AddWithValue("pstate",NpgsqlDbType.Bytea,m.ProviderStateDigest!);
                }
                if(pin)
                {
                    q.Parameters.AddWithValue("control",NpgsqlDbType.Bytea,m.ControlDigest);
                    q.Parameters.AddWithValue("provider",NpgsqlDbType.Bytea,m.ProviderDigest);
                    q.Parameters.AddWithValue("created",NpgsqlDbType.TimestampTz,m.CreatedAt.ToUniversalTime());
                    BindTuple(q,"b",m.Business);BindTuple(q,"a",m.Administrator);
                }
                if(await q.ExecuteScalarAsync(ct) is not true) return false;
            }
            if(!propose && !release) return true;
            if(!Guid.TryParseExact(required("RESTORE_RELEASE_ID"),"D",out var releaseId) || releaseId==Guid.Empty) return false;
            async Task<bool> ReviewOperation(string function)
            {
                // All function names below are fixed internal literals.
                await using var q=new NpgsqlCommand("SELECT witness."+function+"(@release,@incident,@archive,@digest)",db);
                BindManifest(q,verified);
                q.Parameters.AddWithValue("release",NpgsqlDbType.Uuid,releaseId);
                return await q.ExecuteScalarAsync(ct) is true;
            }
            if(propose) return await ReviewOperation("propose_exact_restore_release");
            if(!await ReviewOperation("exact_restore_approval_ready")) return false;
            // A second independent process reverified the actual full state.
            // Keep the witness fence in place until the control DB cutoff and
            // revocation barrier commits. No old local session is restored.
            var barrierConnection=required("CONTROL_RESTORE_BARRIER_CONNECTION");
            if(!SameDatabase(barrierConnection,controlReader!)) return false;
            Guid? previous;
            await using(var q=new NpgsqlCommand("SELECT witness.read_exact_restore_release_marker()",db))
                previous=await q.ExecuteScalarAsync(ct) is Guid id?id:null;
            await using(var control=new NpgsqlConnection(ProviderSecurityJournal.Validate(Unpooled(barrierConnection),
                "platform_control","platform_exact_restore_barrier_runtime")))
            {
                await control.OpenAsync(ct);
                await using(var barrier=new NpgsqlCommand("SELECT control.prepare_exact_restore_release(@release,@incident,@digest,@previous,@biss,@bepoch,@bhead,@banchor,@aiss,@aepoch,@ahead,@aanchor)",control))
                {
                    barrier.CommandTimeout=120;
                    barrier.Parameters.AddWithValue("release",NpgsqlDbType.Uuid,releaseId);
                    barrier.Parameters.AddWithValue("incident",NpgsqlDbType.Uuid,m.IncidentId);
                    barrier.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,verified.ManifestDigest);
                    barrier.Parameters.AddWithValue("previous",NpgsqlDbType.Uuid,(object?)previous??DBNull.Value);
                    BindTuple(barrier,"b",m.Business);BindTuple(barrier,"a",m.Administrator);
                    if(await barrier.ExecuteScalarAsync(ct) is not true) return false;
                }
                await using var readback=new NpgsqlCommand("SELECT control.read_exact_restore_release_marker()",control);
                if(await readback.ExecuteScalarAsync(ct) is not Guid prepared || prepared!=releaseId) return false;
            }
            // If interrupted before this independent commit, the fence stays
            // active. If the control database is later restored to an earlier
            // marker, the protected host and monitor fail closed.
            return await ReviewOperation("complete_exact_restore_release");
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or FormatException or NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception)
        {return false;}
    }
    private static string Unpooled(string value)=>new NpgsqlConnectionStringBuilder(value){Pooling=false,Enlist=false}.ConnectionString;
    private static bool SameDatabase(string a,string b)
    {
        var x=new NpgsqlConnectionStringBuilder(a);var y=new NpgsqlConnectionStringBuilder(b);
        return x.Host=="127.0.0.1" && y.Host==x.Host && x.Port==y.Port && x.Database==y.Database;
    }
    private static void BindManifest(NpgsqlCommand q,AuthenticatedBackupManifest verified)
    {
        q.Parameters.AddWithValue("incident",NpgsqlDbType.Uuid,verified.Manifest.IncidentId);
        q.Parameters.AddWithValue("archive",NpgsqlDbType.Uuid,verified.Manifest.ArchiveId);
        q.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,verified.ManifestDigest);
    }
    private static void BindTuple(NpgsqlCommand q,string prefix,ArchivedJournalTuple tuple)
    {
        q.Parameters.AddWithValue(prefix+"iss",NpgsqlDbType.Text,tuple.Issuer);
        q.Parameters.AddWithValue(prefix+"epoch",NpgsqlDbType.Uuid,tuple.Epoch);
        q.Parameters.AddWithValue(prefix+"head",NpgsqlDbType.Bigint,tuple.Head);
        q.Parameters.AddWithValue(prefix+"anchor",NpgsqlDbType.Uuid,tuple.Anchor);
    }
}
