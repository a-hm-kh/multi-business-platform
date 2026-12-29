using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Npgsql;

namespace Platform.Api.Modules.Identity;

// Offline disposable database verification, never registered in the API.
// Read all ordinary table rows, sequence state and logical DDL, not just
// provider journal IDs. Only hashes leave the database for table rows.
// Exact byte comparison can conservatively reject equivalent logical dumps.
internal static class OfflineDatabaseFingerprint
{
    internal static async Task<byte[]> ComputeAsync(string configuration,string database,CancellationToken ct)
    {
        if(database is not ("platform_control" or "platform_identity")) throw new InvalidOperationException("Unsupported restore database.");
        var b=new NpgsqlConnectionStringBuilder(configuration);
        if(b.Database!=database || b.Host!="127.0.0.1" || string.IsNullOrEmpty(b.Username) ||
           string.IsNullOrEmpty(b.Password) || b.Port is <=0 or >65535)
            throw new InvalidOperationException("Expected explicit isolated loopback restore database.");
        b.Pooling=false;b.Enlist=false;b.IncludeErrorDetail=false;b.PersistSecurityInfo=false;b.Timeout=5;b.CommandTimeout=120;
        await using var db=new NpgsqlConnection(b.ConnectionString);
        await db.OpenAsync(ct);
        await using var tx=await db.BeginTransactionAsync(System.Data.IsolationLevel.RepeatableRead,ct);
        async Task<object?> Scalar(string sql)
        {
            await using var q=new NpgsqlCommand(sql,db,tx);
            return await q.ExecuteScalarAsync(ct);
        }
        await Scalar("SET TRANSACTION READ ONLY;");
        // The disposable writer/maintenance processes must be stopped before
        // fingerprinting. An offline DBA is trusted to maintain network
        // isolation; these checks do not replace the external fence.
        if(await Scalar("SELECT current_setting('server_version_num')='170012' AND EXISTS(SELECT 1 FROM pg_roles WHERE rolname=session_user AND rolsuper)") is not true)
            throw new InvalidOperationException("Pinned PostgreSQL and separate offline DBA required.");
        const string quiet="SELECT NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend') AND NOT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE database=current_database())";
        if(await Scalar(quiet) is not true) throw new InvalidOperationException("Restore database is not isolated.");
        await Scalar("SET LOCAL search_path=pg_catalog; SET LOCAL timezone='UTC'; SET LOCAL DateStyle='ISO, YMD'; SET LOCAL IntervalStyle='iso_8601'; SET LOCAL extra_float_digits=3; SET LOCAL bytea_output='hex'; SET LOCAL row_security=off;");
        // Do not silently omit unusual storage classes. Present implementation
        // covers the pinned local control and Keycloak ordinary tables.
        if(await Scalar("""
            SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_%'
             AND (c.relkind IN ('f','m','p') OR (c.relkind='r' AND c.relpersistence<>'p')))
             AND NOT EXISTS(SELECT 1 FROM pg_largeobject_metadata)
            """) is not true) throw new InvalidOperationException("Unsupported restore storage class.");
        var relations=new List<(string Name,string Kind)>();
        await using(var q=new NpgsqlCommand("""
            SELECT format('%I.%I',n.nspname,c.relname),c.relkind::text
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_%'
            AND c.relkind IN ('r','S') ORDER BY n.nspname COLLATE "C",c.relname COLLATE "C"
            """,db,tx))
        await using(var rows=await q.ExecuteReaderAsync(ct))
            while(await rows.ReadAsync(ct)) relations.Add((rows.GetString(0),rows.GetString(1)));
        if(relations.Count==0 || relations.Count>4096) throw new InvalidOperationException("Unexpected restore schema.");
        using var digest=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(ReadOnlySpan<byte> value)
        {
            Span<byte> length=stackalloc byte[8];BinaryPrimitives.WriteInt64BigEndian(length,value.Length);
            digest.AppendData(length);digest.AppendData(value);
        }
        void AddText(string value)=>Add(Encoding.UTF8.GetBytes(value));
        AddText("SHIFT-OFFLINE-DATABASE-FINGERPRINT-1");AddText(database);
        // Hash role attributes/memberships, excluding password verifiers.
        // Object ACL and ownership are also included by pg_dump schema-only.
        await using(var q=new NpgsqlCommand("""
            SELECT encode(sha256(convert_to(v,'UTF8')),'hex') FROM (
             SELECT row_to_json(r)::text AS v FROM (
              SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolconnlimit,rolvaliduntil,rolbypassrls,rolconfig
              FROM pg_roles ORDER BY rolname COLLATE "C"
             ) r
             UNION ALL
             SELECT row_to_json(m)::text FROM (
              SELECT parent.rolname AS parent,member.rolname AS member,grantor.rolname AS grantor,
              a.admin_option,a.inherit_option,a.set_option
              FROM pg_auth_members a JOIN pg_roles parent ON parent.oid=a.roleid
              JOIN pg_roles member ON member.oid=a.member JOIN pg_roles grantor ON grantor.oid=a.grantor
             ) m
            ) s ORDER BY encode(sha256(convert_to(v,'UTF8')),'hex') COLLATE "C"
            """,db,tx))
        await using(var rows=await q.ExecuteReaderAsync(ct))
            while(await rows.ReadAsync(ct)) AddText(rows.GetString(0));
        AddText("roles-end");
        var snapshot=(string?)await Scalar("SELECT pg_export_snapshot()")??throw new InvalidOperationException("Snapshot export failed.");
        Add(await SchemaDigestAsync(b,snapshot,ct));
        foreach(var relation in relations)
        {
            AddText(relation.Name);AddText(relation.Kind);
            // PostgreSQL format('%I') above supplies quoted identifiers, never
            // caller-provided SQL. Include duplicate row hashes and row count.
            string sql=relation.Kind=="S"
                ?$"SELECT encode(sha256(convert_to(row_to_json(t)::text,'UTF8')),'hex') FROM {relation.Name} t"
                :$"""SELECT encode(sha256(convert_to(row_to_json(t)::text,'UTF8')),'hex') FROM ONLY {relation.Name} t ORDER BY encode(sha256(convert_to(row_to_json(t)::text,'UTF8')),'hex') COLLATE "C" """;
            long count=0;
            await using var q=new NpgsqlCommand(sql,db,tx);
            await using var rows=await q.ExecuteReaderAsync(ct);
            while(await rows.ReadAsync(ct)){AddText(rows.GetString(0));count++;}
            AddText(count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        await Scalar("SELECT pg_stat_clear_snapshot()");
        if(await Scalar(quiet) is not true) throw new InvalidOperationException("Restore isolation changed.");
        await tx.CommitAsync(ct);
        return digest.GetHashAndReset();
    }

    private static async Task<byte[]> SchemaDigestAsync(NpgsqlConnectionStringBuilder b,string snapshot,CancellationToken ct)
    {
        // Never execute the dump. A fixed restrict key is intentionally used
        // solely for a deterministic hash of output, not for psql restore.
        var versionStart=new ProcessStartInfo("pg_dump"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};
        versionStart.ArgumentList.Add("--version");
        using(var version=Process.Start(versionStart)??throw new InvalidOperationException("pg_dump unavailable."))
        {
            var output=await version.StandardOutput.ReadToEndAsync(ct);
            await version.WaitForExitAsync(ct);
            if(version.ExitCode!=0 || !output.StartsWith("pg_dump (PostgreSQL) 17.12",StringComparison.Ordinal))
                throw new InvalidOperationException("Pinned pg_dump 17.12 required.");
        }
        var start=new ProcessStartInfo("pg_dump"){UseShellExecute=false,RedirectStandardOutput=true,RedirectStandardError=true,CreateNoWindow=true};
        foreach(var key in start.Environment.Keys.Where(k=>k.StartsWith("PG",StringComparison.Ordinal)).ToArray()) start.Environment.Remove(key);
        start.Environment["PGPASSWORD"]=b.Password;
        start.Environment["PGCLIENTENCODING"]="UTF8";
        foreach(var arg in new[]{"--host",b.Host,"--port",b.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "--username",b.Username,"--dbname",b.Database,"--no-password","--schema-only","--create","--format=plain",
            "--restrict-key=ShiftOfflineSchemaDigest1","--snapshot="+snapshot}) start.ArgumentList.Add(arg);
        using var process=Process.Start(start)??throw new InvalidOperationException("pg_dump unavailable.");
        using var stop=ct.Register(()=>{try{if(!process.HasExited)process.Kill(entireProcessTree:true);}catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}});
        // Drain stderr, never print its contents (schema or credentials).
        var errors=process.StandardError.BaseStream.CopyToAsync(Stream.Null,ct);
        var hash=await SHA256.HashDataAsync(process.StandardOutput.BaseStream,ct);
        await errors;await process.WaitForExitAsync(ct);
        if(process.ExitCode!=0) throw new InvalidOperationException("Schema fingerprint failed.");
        return hash;
    }
}
