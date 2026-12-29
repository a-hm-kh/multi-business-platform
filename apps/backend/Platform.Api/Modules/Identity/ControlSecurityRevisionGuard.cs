using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal sealed record ControlRevisionHead(Guid Epoch,long Head,Guid Anchor,bool Healthy,bool Fenced=false)
{
    internal bool Same(ControlRevisionHead other)=>Healthy&&other.Healthy&&Epoch==other.Epoch&&Head==other.Head&&Anchor==other.Anchor;
}
internal sealed record ControlRevisionEntry(long Sequence,Guid Id,Guid Prior,DateTimeOffset Occurred);
internal enum ControlRevisionCycle { Current, Backlog, Fenced, Unavailable }

// Detects loss of already independently retained local mutations even if
// both provider journal heads are unchanged. No row contents/credentials
// are exported. The independently retained prefix cannot be reset by runtime.
internal sealed class ControlSecurityRevisionGuard
{
    private readonly string control,witness;
    internal ControlSecurityRevisionGuard(string controlConnection,string witnessConnection,string witnessRole="platform_witness_reader")
    {
        control=ProviderSecurityJournal.Validate(controlConnection,"platform_control","platform_journal_access_runtime");
        witness=ProviderSecurityJournal.Validate(witnessConnection,"platform_security_witness",witnessRole);
    }
    private static async Task<ControlRevisionHead?> HeadAsync(NpgsqlConnection db,NpgsqlTransaction? tx,bool independent,CancellationToken ct)
    {
        await using var q=new NpgsqlCommand(independent
            ?"SELECT epoch,head,anchor,healthy,fenced FROM witness.read_control_revision_head()"
            :"SELECT epoch,head,anchor,healthy,false FROM control.read_security_revision_head()",db,tx);
        await using var r=await q.ExecuteReaderAsync(ct);
        if(!await r.ReadAsync(ct)) return null;
        var h=new ControlRevisionHead(r.GetGuid(0),r.GetInt64(1),r.GetGuid(2),r.GetBoolean(3),r.GetBoolean(4));
        return await r.ReadAsync(ct) || h.Epoch==Guid.Empty || h.Head<0 || (h.Head==0)!=(h.Anchor==Guid.Empty)?null:h;
    }
    internal async Task<bool> RegisterAsync(CancellationToken ct)
    {
        await using var source=new NpgsqlConnection(control);
        await source.OpenAsync(ct);
        var head=await HeadAsync(source,null,false,ct);
        if(head is not {Healthy:true}) return false;
        // Only the explicit bootstrap credential can create the independent
        // epoch. Existing epoch/head is never replaced or reset.
        await using var dest=new NpgsqlConnection(witness);
        await dest.OpenAsync(ct);
        await using var q=new NpgsqlCommand("SELECT witness.register_control_revision(@epoch)",dest);
        q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
        return await q.ExecuteScalarAsync(ct) is true;
    }
    internal async Task<bool> AccessReadyAsync(CancellationToken ct,bool allowFenced=false)
    {
        try
        {
            using var timeout=CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            await using var source=new NpgsqlConnection(control);
            await source.OpenAsync(timeout.Token);
            var prior=await HeadAsync(source,null,false,timeout.Token);
            await using var dest=new NpgsqlConnection(witness);
            await dest.OpenAsync(timeout.Token);
            var retained=await HeadAsync(dest,null,true,timeout.Token);
            if(prior is null || retained is null || (!allowFenced&&retained.Fenced) || !prior.Same(retained)) return false;
            var final=await HeadAsync(source,null,false,timeout.Token);
            if(final is null || !final.Same(retained)) return false;
            var finalWitness=await HeadAsync(dest,null,true,timeout.Token);
            return finalWitness is not null && (allowFenced||!finalWitness.Fenced) && final.Same(finalWitness);
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return false;}
    }
    // A positive HTTP acknowledgement cannot outrun the committed local
    // mutation's independent continuity evidence. No automatic replay.
    internal async Task<bool> AwaitCurrentAsync(CancellationToken ct)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            do
            {
                if(await AccessReadyAsync(limit.Token)) return true;
                await Task.Delay(TimeSpan.FromMilliseconds(250),limit.Token);
            }while(!limit.IsCancellationRequested);
        }
        catch(OperationCanceledException){}
        return false;
    }
    internal async Task<ControlRevisionCycle> RunOnceAsync(string incidentConnection,string authority,CancellationToken ct)
    {
        // A misconfigured incident credential must not report a fence
        // committed in a different witness cluster as local protection.
        var expected=new NpgsqlConnectionStringBuilder(witness);
        var incidentConfig=new NpgsqlConnectionStringBuilder(
            ProviderSecurityJournal.Validate(incidentConnection,"platform_security_witness","platform_witness_incident"));
        if(!string.Equals(expected.Host,incidentConfig.Host,StringComparison.OrdinalIgnoreCase) || expected.Port!=incidentConfig.Port ||
           expected.Host.Contains(',') || incidentConfig.Host.Contains(','))
            return ControlRevisionCycle.Unavailable;
        async Task<ControlRevisionCycle> FaultAsync()
        {
            try
            {
                using var independentTimeout=new CancellationTokenSource(TimeSpan.FromSeconds(15));
                var incident=new IndependentSecurityWitness(incidentConnection,authority,"platform_witness_incident");
                return await incident.FenceAsync(Guid.NewGuid(),"history_mismatch",independentTimeout.Token)
                    ?ControlRevisionCycle.Fenced:ControlRevisionCycle.Unavailable;
            }
            catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
            {return ControlRevisionCycle.Unavailable;}
        }
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            await using var dest=new NpgsqlConnection(witness);
            await dest.OpenAsync(limit.Token);
            var retained=await HeadAsync(dest,null,true,limit.Token);
            if(retained is {Fenced:true}) return ControlRevisionCycle.Fenced;
            if(retained is not {Healthy:true}) return await FaultAsync();
            await using var source=new NpgsqlConnection(control);
            await source.OpenAsync(limit.Token);
            await using var tx=await source.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,limit.Token);
            var head=await HeadAsync(source,tx,false,limit.Token);
            if(head is not {Healthy:true} || head.Epoch!=retained.Epoch || head.Head<retained.Head) return await FaultAsync();
            await using(var anchor=new NpgsqlCommand("SELECT control.read_security_revision_anchor(@seq)",source,tx))
            {
                anchor.Parameters.AddWithValue("seq",NpgsqlDbType.Bigint,retained.Head);
                if(await anchor.ExecuteScalarAsync(limit.Token) is not Guid actual || actual!=retained.Anchor) return await FaultAsync();
            }
            var entries=new List<ControlRevisionEntry>(128);
            await using(var q=new NpgsqlCommand("SELECT seq,entry_id,prior_anchor,occurred_at FROM control.read_security_revisions(@after)",source,tx))
            {
                q.Parameters.AddWithValue("after",NpgsqlDbType.Bigint,retained.Head);
                await using var r=await q.ExecuteReaderAsync(limit.Token);
                while(await r.ReadAsync(limit.Token))
                {
                    if(entries.Count==128) return await FaultAsync();
                    entries.Add(new(r.GetInt64(0),r.GetGuid(1),r.GetGuid(2),r.GetFieldValue<DateTimeOffset>(3)));
                }
            }
            long seq=retained.Head;var prior=retained.Anchor;
            foreach(var e in entries)
            {
                if(e.Sequence!=seq+1 || e.Sequence>head.Head || e.Id==Guid.Empty || e.Prior!=prior) return await FaultAsync();
                seq=e.Sequence;prior=e.Id;
            }
            if((seq<head.Head&&entries.Count!=128)||(seq==head.Head&&prior!=head.Anchor)) return await FaultAsync();
            await tx.CommitAsync(limit.Token);
            foreach(var e in entries)
            {
                await using var q=new NpgsqlCommand("SELECT witness.retain_control_revision(@epoch,@seq,@id,@prior,@time)",dest);
                q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,head.Epoch);
                q.Parameters.AddWithValue("seq",NpgsqlDbType.Bigint,e.Sequence);
                q.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,e.Id);
                q.Parameters.AddWithValue("prior",NpgsqlDbType.Uuid,e.Prior);
                q.Parameters.AddWithValue("time",NpgsqlDbType.TimestampTz,e.Occurred.ToUniversalTime());
                if(await q.ExecuteScalarAsync(limit.Token) is not true)
                {
                    if(await HeadAsync(dest,null,true,limit.Token) is {Fenced:true}) return ControlRevisionCycle.Fenced;
                    return await FaultAsync();
                }
            }
            var final=await HeadAsync(dest,null,true,limit.Token);
            if(final is {Fenced:true}) return ControlRevisionCycle.Fenced;
            if(seq<head.Head) return ControlRevisionCycle.Backlog;
            return final is not null&&head.Same(final)?ControlRevisionCycle.Current:ControlRevisionCycle.Backlog;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {
            // Transient unavailability is a denial, not proof of lost history.
            return ControlRevisionCycle.Unavailable;
        }
    }
}
