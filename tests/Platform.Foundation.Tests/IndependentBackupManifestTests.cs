using System.Security.Cryptography;
using System.Text.Json;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class IndependentBackupManifestTests
{
    private static readonly DateTimeOffset Now=new(2026,12,30,0,0,0,TimeSpan.Zero);
    private static byte[] Manifest(long head=0,Guid? anchor=null)=>JsonSerializer.SerializeToUtf8Bytes(new
    {
        version=1,incidentId=Guid.NewGuid(),archiveId=Guid.NewGuid(),createdAtUnixSeconds=Now.AddMinutes(-1).ToUnixTimeSeconds(),
        controlSha256=new string('A',64),providerSha256=new string('B',64),
        business=new{issuer="http://127.0.0.1:5081/realms/business",epoch=Guid.NewGuid(),head,anchor=anchor??Guid.Empty},
        administrator=new{issuer="http://127.0.0.1:5081/realms/platform-admin",epoch=Guid.NewGuid(),head=0,anchor=Guid.Empty}
    });
    private static byte[] Sign(ECDsa key,byte[] bytes)=>key.SignData(bytes,HashAlgorithmName.SHA256,DSASignatureFormat.Rfc3279DerSequence);

    [Fact]
    public void TwoIndependentSignaturesBindExactManifestBytes()
    {
        using var one=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var two=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var bytes=Manifest();var first=Sign(one,bytes);var second=Sign(two,bytes);
        var a=one.ExportSubjectPublicKeyInfo();var b=two.ExportSubjectPublicKeyInfo();
        Assert.NotNull(IndependentBackupManifestVerifier.Verify(bytes,first,second,a,b,Now));
        bytes[^2]^=1;
        Assert.Null(IndependentBackupManifestVerifier.Verify(bytes,first,second,a,b,Now));
    }

    [Fact]
    public void SameSignerDoesNotProvideIndependentApproval()
    {
        using var one=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var bytes=Manifest();var key=one.ExportSubjectPublicKeyInfo();
        Assert.Null(IndependentBackupManifestVerifier.Verify(bytes,Sign(one,bytes),Sign(one,bytes),key,key,Now));
    }

    [Fact]
    public void ValidSignaturesCannotAuthorizeInvalidCheckpointOrDuplicateProperty()
    {
        using var one=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var two=ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var bytes=Manifest(head:1);
        Assert.Null(IndependentBackupManifestVerifier.Verify(bytes,Sign(one,bytes),Sign(two,bytes),
            one.ExportSubjectPublicKeyInfo(),two.ExportSubjectPublicKeyInfo(),Now));
        var json=System.Text.Encoding.UTF8.GetString(Manifest());
        bytes=System.Text.Encoding.UTF8.GetBytes("{\"version\":1,"+json[1..]);
        Assert.Null(IndependentBackupManifestVerifier.Verify(bytes,Sign(one,bytes),Sign(two,bytes),
            one.ExportSubjectPublicKeyInfo(),two.ExportSubjectPublicKeyInfo(),Now));
    }

    [Fact]
    public async Task ArtifactVerificationChecksActualBytes()
    {
        var path=Path.GetTempFileName();
        try
        {
            var content=RandomNumberGenerator.GetBytes(256);
            await File.WriteAllBytesAsync(path,content);
            var digest=SHA256.HashData(content);
            Assert.True(await IndependentBackupManifestVerifier.VerifyArtifactAsync(path,digest,CancellationToken.None));
            content[0]^=1;
            await File.WriteAllBytesAsync(path,content);
            Assert.False(await IndependentBackupManifestVerifier.VerifyArtifactAsync(path,digest,CancellationToken.None));
        }
        finally{File.Delete(path);}
    }
}
