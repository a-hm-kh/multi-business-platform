using System.Security.Cryptography;
using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Explicit offline operator command. It verifies authenticated archive bytes
// and the independently retained pin; it never restores a database, asserts
// full live state equivalence or releases any quarantine/fence.
internal static class IndependentArchiveEvidenceCommand
{
    internal static async Task<bool> RunAsync(string kind,string connection,Func<string,string> required,CancellationToken ct)
    {
        try
        {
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
            if(pin || kind is "witness-verify-restored-heads" or "witness-verify-restored-state")
            {
                // Both actual readbacks must match the signed tuple before
                // pinning a planned, disconnected snapshot or checking a restore.
                // This is NOT a complete database content comparison.
                foreach(var tuple in new[]{m.Business,m.Administrator})
                {
                    var journal=new ProviderSecurityJournal(required("JOURNAL_SOURCE_CONNECTION"),required("JOURNAL_ACCESS_CONNECTION"),
                        tuple.Issuer,required("JOURNAL_WITNESS_CONNECTION"),readOnly:true);
                    if(!tuple.Matches(await journal.ReadLiveHeadAsync(ct)) ||
                       !tuple.Matches(await journal.ReadControlHeadAsync(ct))) return false;
                }
            }
            if(kind=="witness-verify-restored-state" || (pin && m.ControlStateDigest is not null))
            {
                if(m.ControlStateDigest is null || m.ProviderStateDigest is null) return false;
                var controlState=await OfflineDatabaseFingerprint.ComputeAsync(required("CONTROL_OFFLINE_CONNECTION"),"platform_control",ct);
                var providerState=await OfflineDatabaseFingerprint.ComputeAsync(required("PROVIDER_OFFLINE_CONNECTION"),"platform_identity",ct);
                if(!CryptographicOperations.FixedTimeEquals(controlState,m.ControlStateDigest) ||
                   !CryptographicOperations.FixedTimeEquals(providerState,m.ProviderStateDigest)) return false;
            }
            await using var db=new NpgsqlConnection(ProviderSecurityJournal.Validate(connection,"platform_security_witness",
                pin?"platform_witness_archive":"platform_witness_reader"));
            await db.OpenAsync(ct);
            await using var q=new NpgsqlCommand(pin
                ?"SELECT witness.pin_archive_manifest(@incident,@archive,@digest,@one,@two,@control,@provider,@created,@biss,@bepoch,@bhead,@banchor,@aiss,@aepoch,@ahead,@aanchor)"
                :"SELECT witness.matches_archive_manifest(@incident,@archive,@digest,@one,@two)",db);
            q.Parameters.AddWithValue("incident",NpgsqlDbType.Uuid,m.IncidentId);
            q.Parameters.AddWithValue("archive",NpgsqlDbType.Uuid,m.ArchiveId);
            q.Parameters.AddWithValue("digest",NpgsqlDbType.Bytea,verified.ManifestDigest);
            q.Parameters.AddWithValue("one",NpgsqlDbType.Bytea,verified.SignerOne);
            q.Parameters.AddWithValue("two",NpgsqlDbType.Bytea,verified.SignerTwo);
            if(pin)
            {
                q.Parameters.AddWithValue("control",NpgsqlDbType.Bytea,m.ControlDigest);
                q.Parameters.AddWithValue("provider",NpgsqlDbType.Bytea,m.ProviderDigest);
                q.Parameters.AddWithValue("created",NpgsqlDbType.TimestampTz,m.CreatedAt.ToUniversalTime());
                BindTuple(q,"b",m.Business);BindTuple(q,"a",m.Administrator);
            }
            return await q.ExecuteScalarAsync(ct) is true;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or FormatException or NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception)
        {return false;}
    }
    private static void BindTuple(NpgsqlCommand q,string prefix,ArchivedJournalTuple tuple)
    {
        q.Parameters.AddWithValue(prefix+"iss",NpgsqlDbType.Text,tuple.Issuer);
        q.Parameters.AddWithValue(prefix+"epoch",NpgsqlDbType.Uuid,tuple.Epoch);
        q.Parameters.AddWithValue(prefix+"head",NpgsqlDbType.Bigint,tuple.Head);
        q.Parameters.AddWithValue(prefix+"anchor",NpgsqlDbType.Uuid,tuple.Anchor);
    }
}
