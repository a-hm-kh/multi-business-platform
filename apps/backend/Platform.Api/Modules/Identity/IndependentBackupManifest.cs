using System.Security.Cryptography;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

internal sealed record ArchivedJournalTuple(string Issuer,Guid Epoch,long Head,Guid Anchor)
{
    internal bool Matches(JournalHead? h)=>h is {Healthy:true} && h.Epoch==Epoch && h.Head==Head && h.Anchor==Anchor;
}

internal sealed record IndependentBackupManifest(Guid IncidentId,Guid ArchiveId,DateTimeOffset CreatedAt,
    byte[] ControlDigest,byte[] ProviderDigest,ArchivedJournalTuple Business,ArchivedJournalTuple Administrator,byte[]? ControlStateDigest=null,byte[]? ProviderStateDigest=null);
internal sealed record AuthenticatedBackupManifest(IndependentBackupManifest Manifest,byte[] ManifestDigest,byte[] SignerOne,byte[] SignerTwo);

// Signatures cover the EXACT manifest bytes, not a reserialized document.
// Reject duplicate/unknown fields, noncanonical UUIDs and malformed bounds.
// Public verification keys are pinned by the independent operator, not read
// from the manifest. No secret key or dump contents are written to logs.
internal static class IndependentBackupManifestVerifier
{
    internal const int MaximumManifestBytes=16384;
    private static readonly string[] RootFields=["version","incidentId","archiveId","createdAtUnixSeconds","controlSha256","providerSha256","business","administrator"];
    private static readonly string[] FullStateFields=[..RootFields,"controlStateSha256","providerStateSha256"];
    private static readonly string[] TupleFields=["issuer","epoch","head","anchor"];

    private static bool Exact(JsonElement element,string[] names)
    {
        if(element.ValueKind!=JsonValueKind.Object) return false;
        var seen=new HashSet<string>(StringComparer.Ordinal);
        return element.EnumerateObject().All(p=>names.Contains(p.Name,StringComparer.Ordinal)&&seen.Add(p.Name)) &&
            seen.Count==names.Length;
    }
    private static Guid Uuid(JsonElement element,string name,bool allowEmpty=false)
    {
        var value=element.GetProperty(name).GetString();
        if(!Guid.TryParseExact(value,"D",out var id) || id.ToString("D")!=value || (!allowEmpty&&id==Guid.Empty))
            throw new FormatException("Invalid archive identifier.");
        return id;
    }
    private static byte[] Digest(JsonElement element,string name)
    {
        var value=element.GetProperty(name).GetString();
        if(value is null || value.Length!=64 || value.Any(c=>!char.IsAsciiHexDigit(c))) throw new FormatException("Invalid archive digest.");
        var digest=Convert.FromHexString(value);
        if(digest.All(b=>b==0)) throw new FormatException("Invalid archive digest.");
        return digest;
    }
    private static ArchivedJournalTuple Tuple(JsonElement value,string realm)
    {
        if(!Exact(value,TupleFields)) throw new FormatException("Invalid archive checkpoint.");
        var issuer=value.GetProperty("issuer").GetString();
        if(issuer is null || !Uri.TryCreate(issuer,UriKind.Absolute,out var uri) || uri.Scheme!="http" ||
           uri.Host!="127.0.0.1" || uri.AbsolutePath!="/realms/"+realm || uri.UserInfo.Length!=0 ||
           uri.Query.Length!=0 || uri.Fragment.Length!=0 || uri.GetLeftPart(UriPartial.Authority)+uri.AbsolutePath!=issuer)
            throw new FormatException("Invalid archive issuer.");
        var epoch=Uuid(value,"epoch");var anchor=Uuid(value,"anchor",true);
        var head=value.GetProperty("head").GetInt64();
        if(head<0 || (head==0)!=(anchor==Guid.Empty)) throw new FormatException("Invalid archive checkpoint.");
        return new(issuer,epoch,head,anchor);
    }

    private static IndependentBackupManifest Parse(byte[] bytes,DateTimeOffset now)
    {
        if(bytes.Length is 0 or >MaximumManifestBytes) throw new FormatException("Invalid archive manifest length.");
        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=5,AllowTrailingCommas=false});
        var r=doc.RootElement;
        var version=r.GetProperty("version").GetInt32();
        if(version is not (1 or 2) || !Exact(r,version==1?RootFields:FullStateFields)) throw new FormatException("Invalid archive manifest.");
        var created=DateTimeOffset.FromUnixTimeSeconds(r.GetProperty("createdAtUnixSeconds").GetInt64());
        if(created>now || created<=DateTimeOffset.UnixEpoch) throw new FormatException("Invalid archive time.");
        var control=Digest(r,"controlSha256");var provider=Digest(r,"providerSha256");
        if(CryptographicOperations.FixedTimeEquals(control,provider)) throw new FormatException("Independent artifacts required.");
        return new(Uuid(r,"incidentId"),Uuid(r,"archiveId"),created,control,provider,
            Tuple(r.GetProperty("business"),"business"),Tuple(r.GetProperty("administrator"),"platform-admin"),
            version==2?Digest(r,"controlStateSha256"):null,version==2?Digest(r,"providerStateSha256"):null);
    }

    internal static AuthenticatedBackupManifest? Verify(byte[] manifest,byte[] signatureOne,byte[] signatureTwo,
        byte[] keyOne,byte[] keyTwo,DateTimeOffset now)
    {
        if(manifest.Length is 0 or >MaximumManifestBytes || signatureOne.Length is 0 or >128 ||
           signatureTwo.Length is 0 or >128 || keyOne.Length is 0 or >512 || keyTwo.Length is 0 or >512) return null;
        try
        {
            using var one=ECDsa.Create();using var two=ECDsa.Create();
            one.ImportSubjectPublicKeyInfo(keyOne,out var readOne);
            two.ImportSubjectPublicKeyInfo(keyTwo,out var readTwo);
            if(readOne!=keyOne.Length || readTwo!=keyTwo.Length || one.KeySize!=256 || two.KeySize!=256 ||
               one.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7" ||
               two.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7") return null;
            // Compare canonical exported keys, not arbitrary supplied encodings.
            var oneId=SHA256.HashData(one.ExportSubjectPublicKeyInfo());
            var twoId=SHA256.HashData(two.ExportSubjectPublicKeyInfo());
            if(CryptographicOperations.FixedTimeEquals(oneId,twoId) ||
               !one.VerifyData(manifest,signatureOne,HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence) ||
               !two.VerifyData(manifest,signatureTwo,HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence)) return null;
            return new(Parse(manifest,now),SHA256.HashData(manifest),oneId,twoId);
        }
        catch(Exception ex) when(ex is CryptographicException or JsonException or FormatException or InvalidOperationException or ArgumentException or KeyNotFoundException)
        {return null;}
    }

    internal static async Task<byte[]> ReadBoundedAsync(string path,int maximum,CancellationToken ct)
    {
        await using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,4096,FileOptions.Asynchronous|FileOptions.SequentialScan);
        if(file.Length<=0 || file.Length>maximum) throw new IOException("Invalid archive evidence length.");
        var bytes=new byte[(int)file.Length];
        await file.ReadExactlyAsync(bytes,ct);
        if(file.ReadByte()!=-1) throw new IOException("Archive evidence changed.");
        return bytes;
    }

    internal static async Task<bool> VerifyArtifactAsync(string path,byte[] digest,CancellationToken ct)
    {
        if(digest.Length!=32) return false;
        await using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.Asynchronous|FileOptions.SequentialScan);
        if(file.Length<=0) return false;
        var length=file.Length;
        var actual=await SHA256.HashDataAsync(file,ct);
        return file.Position==length && file.Length==length && CryptographicOperations.FixedTimeEquals(actual,digest);
    }
}
