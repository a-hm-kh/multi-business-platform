using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal sealed record JournalHead(Guid Epoch,long Head,Guid Anchor,bool Healthy);
internal sealed record JournalEntry(long Sequence,Guid Id,Guid Prior,string? Subject,string Kind,DateTimeOffset Occurred);
internal enum JournalCycle { Current, Backlog, Quarantined, Unavailable }
internal enum WitnessPrefixResult { Denied, Backlog, RetainedPrefixReconciled }

// Actual provider-side transaction journal is read by an independent,
// read-only login. Control DB stores the separately retained high-water mark
// and every minimal entry. No event API empty-page success can advance it.
internal sealed class ProviderSecurityJournal
{
    private readonly string source,control,issuer,realm;
    private readonly IndependentSecurityWitness witness;
    internal ProviderSecurityJournal(string sourceConnection,string controlConnection,string authority,string witnessConnection,bool readOnly=false)
    {
        if(!Uri.TryCreate(authority,UriKind.Absolute,out var uri) || uri.Scheme!="http" || uri.Host!="127.0.0.1" ||
           uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
           uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 || authority.EndsWith('/'))
            throw new InvalidOperationException("Expected exact disposable provider issuer.");
        issuer=authority;realm=uri.AbsolutePath.Split('/')[2];
        source=Validate(sourceConnection,"platform_identity","platform_identity_journal_reader");
        control=Validate(controlConnection,"platform_control",readOnly?"platform_journal_access_runtime":"platform_journal_mirror_runtime");
        witness=new IndependentSecurityWitness(witnessConnection,issuer,readOnly?"platform_witness_reader":"platform_witness_mirror");
    }

    internal static string Validate(string value,string database,string user)
    {
        var b=new NpgsqlConnectionStringBuilder(value);
        if(b.Database!=database || b.Username!=user || string.IsNullOrWhiteSpace(b.Host) || string.IsNullOrWhiteSpace(b.Password))
            throw new InvalidOperationException("Dedicated security journal credential required.");
        b.Enlist=false;b.IncludeErrorDetail=false;b.PersistSecurityInfo=false;b.Timeout=5;b.CommandTimeout=10;
        return b.ConnectionString;
    }

    internal async Task<JournalHead?> ReadLiveHeadAsync(CancellationToken ct)
    {
        try
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(timeout.Token,ct);
            await using var db=new NpgsqlConnection(source);
            await db.OpenAsync(limit.Token);
            await using var tx=await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,limit.Token);
            var head=await ReadHeadAsync(db,tx,limit.Token);
            await tx.CommitAsync(limit.Token);
            return head is {Healthy:true}?head:null;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return null;}
    }

    private async Task<JournalHead?> ReadHeadAsync(NpgsqlConnection db,NpgsqlTransaction tx,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT epoch,head,anchor,healthy FROM shift_security_journal.read_head(@realm)",db,tx);
        q.Parameters.AddWithValue("realm",NpgsqlDbType.Text,realm);
        await using var rows=await q.ExecuteReaderAsync(ct);
        if(!await rows.ReadAsync(ct)) return null;
        var result=new JournalHead(rows.GetGuid(0),rows.GetInt64(1),rows.GetGuid(2),rows.GetBoolean(3));
        if(await rows.ReadAsync(ct) || result.Epoch==Guid.Empty || result.Head<0 || (result.Head==0)!=(result.Anchor==Guid.Empty)) return null;
        return result;
    }

    private async Task<JournalHead?> CheckpointAsync(NpgsqlConnection db,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT epoch,head,anchor FROM control.read_provider_journal_checkpoint(@iss)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        await using var rows=await q.ExecuteReaderAsync(ct);
        if(!await rows.ReadAsync(ct)) return null;
        var result=new JournalHead(rows.GetGuid(0),rows.GetInt64(1),rows.GetGuid(2),true);
        return await rows.ReadAsync(ct)?null:result;
    }

    private static async Task<Guid?> ReleaseMarkerAsync(NpgsqlConnection db,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT control.read_exact_restore_release_marker()",db);
        return await q.ExecuteScalarAsync(ct) is Guid marker?marker:null;
    }

    private async Task<Guid?> AnchorAsync(NpgsqlConnection db,NpgsqlTransaction tx,long seq,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT shift_security_journal.read_anchor(@realm,@seq)",db,tx);
        q.Parameters.AddWithValue("realm",NpgsqlDbType.Text,realm);
        q.Parameters.AddWithValue("seq",NpgsqlDbType.Bigint,seq);
        return await q.ExecuteScalarAsync(ct) is Guid id?id:null;
    }

    private async Task<List<JournalEntry>> EntriesAsync(NpgsqlConnection db,NpgsqlTransaction tx,long after,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT seq,entry_id,prior_anchor,subject,kind,occurred_at FROM shift_security_journal.read_entries(@realm,@after)",db,tx);
        q.Parameters.AddWithValue("realm",NpgsqlDbType.Text,realm);
        q.Parameters.AddWithValue("after",NpgsqlDbType.Bigint,after);
        var list=new List<JournalEntry>(128);
        await using var rows=await q.ExecuteReaderAsync(ct);
        while(await rows.ReadAsync(ct))
        {
            if(list.Count>=128) throw new InvalidOperationException("Journal batch limit exceeded.");
            list.Add(new(rows.GetInt64(0),rows.GetGuid(1),rows.GetGuid(2),rows.IsDBNull(3)?null:rows.GetString(3),
                rows.GetString(4),rows.GetFieldValue<DateTimeOffset>(5)));
        }
        return list;
    }

    private async Task<bool> WriteAsync(NpgsqlConnection db,JournalHead head,JournalEntry entry,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand("SELECT control.mirror_provider_journal_entry(@iss,@epoch,@seq,@id,@prior,@subject,@kind,@time)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
        q.Parameters.AddWithValue("seq",NpgsqlDbType.Bigint,entry.Sequence);
        q.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,entry.Id);
        q.Parameters.AddWithValue("prior",NpgsqlDbType.Uuid,entry.Prior);
        q.Parameters.AddWithValue("subject",NpgsqlDbType.Text,(object?)entry.Subject??DBNull.Value);
        q.Parameters.AddWithValue("kind",NpgsqlDbType.Text,entry.Kind);
        q.Parameters.AddWithValue("time",NpgsqlDbType.TimestampTz,entry.Occurred.ToUniversalTime());
        return await q.ExecuteScalarAsync(ct) is true;
    }

    private async Task<bool> MatchAsync(NpgsqlConnection db,JournalHead head,bool observe,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand(observe?"SELECT control.observe_provider_journal_head(@iss,@epoch,@head,@anchor)":
            "SELECT control.provider_journal_access_ready(@iss,@epoch,@head,@anchor)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
        q.Parameters.AddWithValue("head",NpgsqlDbType.Bigint,head.Head);
        q.Parameters.AddWithValue("anchor",NpgsqlDbType.Uuid,head.Anchor);
        return await q.ExecuteScalarAsync(ct) is true;
    }

    // Only the monitor role can record a fault; an unavailable DB does not
    // imply that a durable denial exists. Host access separately fails shut.
    private async Task<JournalCycle> FaultAsync()
    {
        try
        {
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using var db=new NpgsqlConnection(control);
            await db.OpenAsync(timeout.Token);
            await using var q=new NpgsqlCommand("SELECT control.record_journal_continuity_fault(@iss)",db);
            q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
            return await q.ExecuteScalarAsync(timeout.Token) is true?JournalCycle.Quarantined:JournalCycle.Unavailable;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return JournalCycle.Unavailable;}
    }

    internal async Task<JournalCycle> RunOnceAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            await using var dest=new NpgsqlConnection(control);
            await dest.OpenAsync(limit.Token);
            var prior=await CheckpointAsync(dest,limit.Token);
            var retained=await witness.ReadAsync(limit.Token);
            // A mismatch may be an interrupted cross-database commit or a
            // restore. Never assume which: durable quarantine is required.
            if(prior is null || retained is null || !retained.Matches(prior) || retained.ReleaseMarker!=await ReleaseMarkerAsync(dest,limit.Token))
                return await FaultAsync();
            await using var db=new NpgsqlConnection(source);
            await db.OpenAsync(limit.Token);
            await using var tx=await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,limit.Token);
            var head=await ReadHeadAsync(db,tx,limit.Token);
            if(prior is null || head is null || !head.Healthy || head.Epoch!=prior.Epoch || head.Head<prior.Head ||
               await AnchorAsync(db,tx,prior.Head,limit.Token)!=prior.Anchor)
                return await FaultAsync();
            var entries=await EntriesAsync(db,tx,prior.Head,limit.Token);
            var seq=prior.Head;var anchor=prior.Anchor;
            // Validate the entire bounded snapshot before applying any row.
            foreach(var e in entries)
            {
                if(e.Sequence!=seq+1 || e.Sequence>head.Head || e.Prior!=anchor || e.Id==Guid.Empty)
                    return await FaultAsync();
                seq=e.Sequence;anchor=e.Id;
            }
            if((seq<head.Head && entries.Count!=128) || (seq==head.Head && anchor!=head.Anchor))
                return await FaultAsync();
            await tx.CommitAsync(limit.Token);
            foreach(var e in entries)
            {
                if(!await witness.RetainAsync(head.Epoch,e,limit.Token)) return await FaultAsync();
                if(!await WriteAsync(dest,head,e,limit.Token)) return await FaultAsync();
            }
            if(seq<head.Head) return JournalCycle.Backlog;
            if(await witness.ReadAsync(limit.Token) is not { } current || !current.Matches(head) || current.ReleaseMarker!=await ReleaseMarkerAsync(dest,limit.Token))
                return await FaultAsync();
            return await MatchAsync(dest,head,true,limit.Token)?JournalCycle.Current:JournalCycle.Backlog;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return await FaultAsync();}
    }

    // Offline readback only, used by signed archive verification. No positive
    // eligibility is inferred from this tuple or from an archive signature.
    internal async Task<JournalHead?> ReadControlHeadAsync(CancellationToken ct)
    {
        try
        {
            await using var db=new NpgsqlConnection(control);
            await db.OpenAsync(ct);
            return await CheckpointAsync(db,ct);
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return null;}
    }

    // Explicit recovery of the exact independently retained journal prefix.
    // The full source must still contain the same rows; event IDs alone
    // cannot reconstruct credentials, grants or other control-side state.
    // Quarantine is committed BEFORE any replay and never released here.
    internal async Task<WitnessPrefixResult> ReconcileWitnessPrefixAsync(CancellationToken ct)
    {
        if(await FaultAsync()!=JournalCycle.Quarantined) return WitnessPrefixResult.Denied;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(60));
        try
        {
            await using var dest=new NpgsqlConnection(control);
            await dest.OpenAsync(limit.Token);
            var prior=await CheckpointAsync(dest,limit.Token);
            var retained=await witness.ReadAsync(limit.Token);
            if(prior is null || retained is null || prior.Epoch!=retained.Epoch || prior.Head>retained.Head)
                return WitnessPrefixResult.Denied;
            await using var db=new NpgsqlConnection(source);
            await db.OpenAsync(limit.Token);
            await using var tx=await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,limit.Token);
            var head=await ReadHeadAsync(db,tx,limit.Token);
            if(head is not {Healthy:true} || head.Epoch!=retained.Epoch || head.Head<retained.Head ||
               await AnchorAsync(db,tx,prior.Head,limit.Token)!=prior.Anchor ||
               await AnchorAsync(db,tx,retained.Head,limit.Token)!=retained.Anchor)
                return WitnessPrefixResult.Denied;
            var entries=(await EntriesAsync(db,tx,prior.Head,limit.Token)).Where(e=>e.Sequence<=retained.Head).ToArray();
            var seq=prior.Head;var anchor=prior.Anchor;
            foreach(var e in entries)
            {
                if(e.Sequence!=seq+1 || e.Prior!=anchor || e.Id==Guid.Empty) return WitnessPrefixResult.Denied;
                seq=e.Sequence;anchor=e.Id;
                // Exact duplicate comparison in the independent witness;
                // sequence is bounded by the previously retained head.
                if(!await witness.RetainAsync(head.Epoch,e,limit.Token)) return WitnessPrefixResult.Denied;
            }
            if((seq<retained.Head && entries.Length!=128) || (seq==retained.Head && anchor!=retained.Anchor))
                return WitnessPrefixResult.Denied;
            await tx.CommitAsync(limit.Token);
            foreach(var e in entries)
                if(!await WriteAsync(dest,head,e,limit.Token)) return WitnessPrefixResult.Denied;
            if(seq<retained.Head) return WitnessPrefixResult.Backlog;
            var final=await CheckpointAsync(dest,limit.Token);
            return final is not null && final.Epoch==retained.Epoch && final.Head==retained.Head && final.Anchor==retained.Anchor
                ?WitnessPrefixResult.RetainedPrefixReconciled:WitnessPrefixResult.Denied;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return WitnessPrefixResult.Denied;}
    }

    // No positive result cached. The live source tuple must still match the
    // independently processed control tuple. A legitimate backlog is a
    // temporary security denial; it is not itself a claimed history gap.
    internal async Task<bool> AccessReadyAsync(CancellationToken ct)
    {
        try
        {
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromSeconds(15));
            await using var db=new NpgsqlConnection(source);
            await db.OpenAsync(limit.Token);
            await using var tx=await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,limit.Token);
            var head=await ReadHeadAsync(db,tx,limit.Token);
            if(head is null || !head.Healthy) return false;
            await tx.CommitAsync(limit.Token);
            await using var dest=new NpgsqlConnection(control);
            await dest.OpenAsync(limit.Token);
            if(await witness.ReadAsync(limit.Token) is not { } retained || !retained.Matches(head) || retained.ReleaseMarker!=await ReleaseMarkerAsync(dest,limit.Token)) return false;
            if(!await MatchAsync(dest,head,false,limit.Token)) return false;
            // Recheck the independent fence after the local eligibility read.
            return await witness.ReadAsync(limit.Token) is { } final && final.Matches(head) && final.ReleaseMarker==retained.ReleaseMarker && final.ReleaseMarker==await ReleaseMarkerAsync(dest,limit.Token);
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return false;}
    }
}
