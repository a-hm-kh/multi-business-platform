using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Platform.NativeAuth;

// Uses the same maintained IdentityModel validation library as the API.
// Exact trusted discovery/JWKS endpoints; no redirect, arbitrary key URI,
// unsigned token acceptance, credential logging or cached positive result.
public sealed class NativeOidcTokenVerifier : INativeInteractiveTokenVerifier, IDisposable
{
    private readonly string issuer,clientId,audience;
    private readonly Uri discovery,jwks;
    private readonly HttpClient http;

    public NativeOidcTokenVerifier(string issuer,string clientId,string accessAudience,bool allowDisposableLoopback=false)
    {
        if(!Uri.TryCreate(issuer,UriKind.Absolute,out var uri) ||
           (uri.Scheme!="https" && !(allowDisposableLoopback && uri.Scheme=="http" && uri.Host=="127.0.0.1")) ||
           uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 || issuer.EndsWith('/') ||
           string.IsNullOrWhiteSpace(clientId) || clientId.Length>128 ||
           string.IsNullOrWhiteSpace(accessAudience) || accessAudience.Length>128 || clientId==accessAudience)
            throw new ArgumentException("Invalid trusted native token configuration.");
        this.issuer=issuer;this.clientId=clientId;audience=accessAudience;
        discovery=new(issuer+"/.well-known/openid-configuration");
        jwks=new(issuer+"/protocol/openid-connect/certs");
        http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false}) {Timeout=TimeSpan.FromSeconds(10)};
    }

    public Task<VerifiedNativeTokens?> VerifyAsync(string accessToken,string refreshToken,CancellationToken ct)=>
        VerifyCoreAsync(accessToken,refreshToken,null,null,ct);

    public Task<VerifiedNativeTokens?> VerifyInteractiveAsync(string accessToken,string refreshToken,string idToken,
        string expectedNonce,CancellationToken ct)=>
        string.IsNullOrWhiteSpace(idToken)||string.IsNullOrWhiteSpace(expectedNonce)||expectedNonce.Length>256
        ?Task.FromResult<VerifiedNativeTokens?>(null):VerifyCoreAsync(accessToken,refreshToken,idToken,expectedNonce,ct);

    private async Task<VerifiedNativeTokens?> VerifyCoreAsync(string access,string refresh,string? id,string? nonce,CancellationToken ct)
    {
        if(string.IsNullOrWhiteSpace(access)||access.Length>16384||string.IsNullOrWhiteSpace(refresh)||refresh.Length>16384 ||
           (id is not null && id.Length>16384)) return null;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            using var metadata=await ReadAsync(discovery,limit.Token);
            if(metadata is null || !Unique(metadata.RootElement) ||
               !Match(metadata.RootElement,"issuer",issuer) ||
               !Match(metadata.RootElement,"jwks_uri",jwks.AbsoluteUri) ||
               !Match(metadata.RootElement,"token_endpoint",issuer+"/protocol/openid-connect/token") ||
               !Match(metadata.RootElement,"authorization_endpoint",issuer+"/protocol/openid-connect/auth")) return null;
            using var keyDocument=await ReadAsync(jwks,limit.Token);
            if(keyDocument is null||!Unique(keyDocument.RootElement)||
               !keyDocument.RootElement.TryGetProperty("keys",out var keyRows)||keyRows.ValueKind!=JsonValueKind.Array||
               keyRows.GetArrayLength() is <1 or >64 || keyRows.EnumerateArray().Any(k=>!Unique(k))) return null;
            var keys=new JsonWebKeySet(keyDocument.RootElement.GetRawText()).Keys;
            using var signed=Validate(access,audience,keys);
            if(signed is null) return null;
            var token=signed.RootElement;
            if(!Match(token,"iss",issuer)||!Match(token,"azp",clientId)||!Match(token,"typ","Bearer")||
               !Text(token,"sub",out var subject)||subject.Length>512||
               !Text(token,"sid",out var sid)||sid.Length>512||
               !Instant(token,"auth_time",out var auth)||!Instant(token,"iat",out var issued)||!Instant(token,"exp",out var expires)) return null;
            var now=DateTimeOffset.UtcNow;
            if(auth<=DateTimeOffset.UnixEpoch||auth>issued||issued>now||auth>now||now-auth>=TimeSpan.FromHours(12)||
               expires<=now||expires<=issued||expires-issued>TimeSpan.FromMinutes(5)) return null;
            string? assurance=Text(token,"acr",out var acr)?acr:null;
            if(assurance is {Length:>128}) return null;
            if(id is not null)
            {
                using var identity=Validate(id,clientId,keys);
                if(identity is null) return null;
                var claims=identity.RootElement;
                if(!Match(claims,"iss",issuer)||!Match(claims,"azp",clientId)||!Match(claims,"typ","ID")||
                   !Match(claims,"sub",subject)||!Match(claims,"sid",sid)||
                   !Text(claims,"nonce",out var received)||nonce is null||!FixedEquals(received,nonce)||
                   !Instant(claims,"auth_time",out var identityAuth)||identityAuth!=auth||
                   !Instant(claims,"iat",out var identityIssued)||identityIssued<auth||identityIssued>now||
                   !Instant(claims,"exp",out var identityExpires)||identityExpires<=now||
                   (assurance is not null && !Match(claims,"acr",assurance))) return null;
                if(claims.TryGetProperty("at_hash",out var hash))
                {
                    var digest=SHA256.HashData(Encoding.ASCII.GetBytes(access));
                    var expected=Base64UrlEncoder.Encode(digest[..16]);
                    if(hash.ValueKind!=JsonValueKind.String||!FixedEquals(hash.GetString()??"",expected)) return null;
                }
            }
            limit.Token.ThrowIfCancellationRequested();
            return new(issuer,clientId,subject,sid,assurance,auth,issued,expires,access,refresh);
        }
        catch(Exception ex) when(ex is HttpRequestException or IOException or JsonException or SecurityTokenException or
            ArgumentException or InvalidOperationException or OperationCanceledException or CryptographicException or FormatException)
        {return null;}
    }

    private JsonDocument? Validate(string encoded,string expectedAudience,IList<JsonWebKey> keys)
    {
        var segments=encoded.Split('.');
        if(segments.Length!=3||segments.Any(s=>string.IsNullOrEmpty(s))) return null;
        using var header=JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(segments[0]));
        if(!Unique(header.RootElement)||!Match(header.RootElement,"alg","RS256")||
           !Text(header.RootElement,"kid",out var kid)||kid.Length>512||
           header.RootElement.TryGetProperty("crit",out _)||header.RootElement.TryGetProperty("jku",out _)||
           header.RootElement.TryGetProperty("jwk",out _)||header.RootElement.TryGetProperty("x5u",out _)) return null;
        var matching=keys.Where(k=>k.Kid==kid).ToArray();
        if(matching.Length!=1||matching[0].Kty!="RSA"||matching[0].Use!="sig"||
           matching[0].Alg!="RS256"||matching[0].KeySize<2048) return null;
        var claims=JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(segments[1]));
        try
        {
            if(!Unique(claims.RootElement)) {claims.Dispose();return null;}
            var handler=new JwtSecurityTokenHandler{MapInboundClaims=false,MaximumTokenSizeInBytes=16384};
            _=handler.ValidateToken(encoded,new TokenValidationParameters
            {
                ValidateIssuer=true,ValidIssuer=issuer,ValidateAudience=true,RequireAudience=true,
                ValidAudience=expectedAudience,IgnoreTrailingSlashWhenValidatingAudience=false,
                RequireSignedTokens=true,ValidateIssuerSigningKey=true,IssuerSigningKey=matching[0],
                TryAllIssuerSigningKeys=false,ValidAlgorithms=[SecurityAlgorithms.RsaSha256],
                ValidateLifetime=true,RequireExpirationTime=true,ClockSkew=TimeSpan.Zero
            },out _);
            return claims;
        }
        catch{claims.Dispose();throw;}
    }

    private async Task<JsonDocument?> ReadAsync(Uri endpoint,CancellationToken ct)
    {
        using var request=new HttpRequestMessage(HttpMethod.Get,endpoint);
        request.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        if(response.StatusCode!=HttpStatusCode.OK||response.Content.Headers.ContentType?.MediaType!="application/json"||
           response.Content.Headers.ContentLength is >131072) return null;
        await using var stream=await response.Content.ReadAsStreamAsync(ct);
        using var buffer=new MemoryStream();
        var chunk=new byte[4096];
        while(true)
        {
            var count=await stream.ReadAsync(chunk.AsMemory(),ct);
            if(count==0) break;
            if(buffer.Length+count>131072) return null;
            buffer.Write(chunk,0,count);
        }
        return JsonDocument.Parse(buffer.ToArray());
    }
    private static bool Unique(JsonElement obj)=>obj.ValueKind==JsonValueKind.Object&&
        obj.EnumerateObject().GroupBy(p=>p.Name,StringComparer.Ordinal).All(g=>g.Count()==1);
    private static bool Text(JsonElement obj,string name,out string value)
    {
        value=obj.TryGetProperty(name,out var item)&&item.ValueKind==JsonValueKind.String?item.GetString()??"":"";
        return !string.IsNullOrWhiteSpace(value)&&!value.Any(char.IsControl);
    }
    private static bool Match(JsonElement obj,string name,string expected)=>Text(obj,name,out var value)&&value==expected;
    private static bool Instant(JsonElement obj,string name,out DateTimeOffset value)
    {
        value=default;
        if(!obj.TryGetProperty(name,out var item)||item.ValueKind!=JsonValueKind.Number||!item.TryGetInt64(out var seconds)) return false;
        try{value=DateTimeOffset.FromUnixTimeSeconds(seconds);return true;}
        catch(ArgumentOutOfRangeException){return false;}
    }
    private static bool FixedEquals(string a,string b)=>CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a),Encoding.UTF8.GetBytes(b));
    public void Dispose()=>http.Dispose();
}
