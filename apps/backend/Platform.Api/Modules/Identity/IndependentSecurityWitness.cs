using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

internal sealed record WitnessHead(Guid Epoch,long Head,Guid Anchor,bool Fenced,Guid? ReleaseMarker=null)
{
    internal bool Matches(JournalHead h)=>!Fenced && h.Healthy && Epoch==h.Epoch && Head==h.Head && Anchor==h.Anchor;
}

// Separate database, separate credentials, independently retained storage.
// No positive cache, no registration by the application, no release API.
// A missing witness or fenced stream is a security denial.
internal sealed class IndependentSecurityWitness
{
    private readonly string connection,issuer;
    internal IndependentSecurityWitness(string configuration,string authority,string role)
    {
        connection=ProviderSecurityJournal.Validate(configuration,"platform_security_witness",role);
        issuer=authority;
    }
    internal async Task<WitnessHead?> ReadAsync(CancellationToken ct)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var q=new NpgsqlCommand("SELECT epoch,head,anchor,fenced,release_marker FROM witness.read_head(@iss)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        await using var r=await q.ExecuteReaderAsync(ct);
        if(!await r.ReadAsync(ct)) return null;
        var h=new WitnessHead(r.GetGuid(0),r.GetInt64(1),r.GetGuid(2),r.GetBoolean(3),r.IsDBNull(4)?null:r.GetGuid(4));
        if(await r.ReadAsync(ct) || h.Epoch==Guid.Empty || h.Head<0 || (h.Head==0)!=(h.Anchor==Guid.Empty)) return null;
        return h;
    }
    internal async Task<bool> RegisterAsync(Guid epoch,CancellationToken ct)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var q=new NpgsqlCommand("SELECT witness.register_stream(@iss,@epoch)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,epoch);
        return await q.ExecuteScalarAsync(ct) is true;
    }
    internal async Task<bool> RetainAsync(Guid epoch,JournalEntry entry,CancellationToken ct)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var q=new NpgsqlCommand("SELECT witness.retain_entry(@iss,@epoch,@seq,@id,@prior,@subject,@kind,@time)",db);
        q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,issuer);
        q.Parameters.AddWithValue("epoch",NpgsqlDbType.Uuid,epoch);
        q.Parameters.AddWithValue("seq",NpgsqlDbType.Bigint,entry.Sequence);
        q.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,entry.Id);
        q.Parameters.AddWithValue("prior",NpgsqlDbType.Uuid,entry.Prior);
        q.Parameters.AddWithValue("subject",NpgsqlDbType.Text,(object?)entry.Subject??DBNull.Value);
        q.Parameters.AddWithValue("kind",NpgsqlDbType.Text,entry.Kind);
        q.Parameters.AddWithValue("time",NpgsqlDbType.TimestampTz,entry.Occurred.ToUniversalTime());
        return await q.ExecuteScalarAsync(ct) is true;
    }
    internal async Task<bool> FenceAsync(Guid incident,string reason,CancellationToken ct)
    {
        await using var db=new NpgsqlConnection(connection);
        await db.OpenAsync(ct);
        await using var q=new NpgsqlCommand("SELECT witness.open_restore_fence(@id,@reason)",db);
        q.Parameters.AddWithValue("id",NpgsqlDbType.Uuid,incident);
        q.Parameters.AddWithValue("reason",NpgsqlDbType.Text,reason);
        return await q.ExecuteScalarAsync(ct) is true;
    }
}
