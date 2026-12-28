using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Platform.Api.Modules.Authentication;

// Development-only fixed issuer discovery and signing-key source for the
// existing signed backchannel validator. Never fetch a token-supplied URL.
internal sealed class ProviderLogoutKeySource : IDisposable
{
    private readonly string issuer;
    private readonly Uri discovery,jwks;
    private readonly HttpClient http;
    internal ProviderLogoutKeySource(string authority)
    {
        if(!Uri.TryCreate(authority,UriKind.Absolute,out var uri) || uri.Scheme!="http" || uri.Host!="127.0.0.1" ||
           uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
           uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 || authority.EndsWith('/'))
            throw new InvalidOperationException("Invalid trusted logout issuer.");
        issuer=authority;
        discovery=new(authority+"/.well-known/openid-configuration");
        jwks=new(authority+"/protocol/openid-connect/certs");
        http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false})
        {Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=131072};
    }

    internal async Task<VerifiedProviderLogout?> ValidateAsync(string token,CancellationToken ct)
    {
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        using var metadata=await ReadAsync(discovery,limit.Token);
        if(!Unique(metadata.RootElement) || !EqualsText(metadata.RootElement,"issuer",issuer) ||
           !EqualsText(metadata.RootElement,"jwks_uri",jwks.AbsoluteUri))
            throw new InvalidOperationException("Trusted logout discovery unavailable.");
        using var document=await ReadAsync(jwks,limit.Token);
        if(!Unique(document.RootElement) || !document.RootElement.TryGetProperty("keys",out var rows) ||
           rows.ValueKind!=JsonValueKind.Array || rows.GetArrayLength() is <1 or >64 ||
           rows.EnumerateArray().Any(k=>!Unique(k)))
            throw new InvalidOperationException("Trusted logout keys unavailable.");
        var keys=new JsonWebKeySet(document.RootElement.GetRawText()).Keys
            .Where(k=>k.Kty=="RSA" && k.Use=="sig" && k.Alg=="RS256" &&
                !string.IsNullOrWhiteSpace(k.Kid) && k.Kid.Length<=512 && k.KeySize>=2048).ToArray();
        if(keys.Length==0 || keys.GroupBy(k=>k.Kid,StringComparer.Ordinal).Any(g=>g.Count()!=1))
            throw new InvalidOperationException("Trusted logout signing keys ambiguous.");
        return issuer.EndsWith("/realms/platform-admin",StringComparison.Ordinal)
            ?await ProviderLogoutValidator.ValidateAdministratorAsync(token,issuer,keys,TimeProvider.System)
            :await ProviderLogoutValidator.ValidateAsync(token,issuer,keys,TimeProvider.System);
    }

    private async Task<JsonDocument> ReadAsync(Uri endpoint,CancellationToken ct)
    {
        using var request=new HttpRequestMessage(HttpMethod.Get,endpoint);
        request.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
        using var response=await http.SendAsync(request,ct);
        if(response.StatusCode!=HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType!="application/json" ||
           response.Content.Headers.ContentLength is >131072)
            throw new InvalidOperationException("Trusted logout source unavailable.");
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
    }

    private static bool Unique(JsonElement obj)=>obj.ValueKind==JsonValueKind.Object &&
        obj.EnumerateObject().GroupBy(p=>p.Name,StringComparer.Ordinal).All(g=>g.Count()==1);
    private static bool EqualsText(JsonElement obj,string name,string expected)=>
        obj.TryGetProperty(name,out var item) && item.ValueKind==JsonValueKind.String && item.GetString()==expected;
    public void Dispose()=>http.Dispose();
}
