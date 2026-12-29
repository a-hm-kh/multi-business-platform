using System.Net;
using System.Net.Http.Headers;

namespace Platform.NativeAuth;

// Provider acknowledgement is not proof of durable upstream removal.
// ServerDenialRecorded means the server confirmed its own exact local
// revocation and reconciliation obligation; provider absence is independent.
public sealed record NativeSignOutResult(bool HadSession,bool ServerDenialRecorded,bool ProviderAccepted);

public sealed class NativeIdentityLogoutClient : IDisposable
{
    private readonly string issuer,clientId;
    private readonly Uri apiOrigin,providerLogout;
    private readonly bool administrator;
    private readonly HttpClient http;

    // Trusted application configuration only, not a URI supplied by an
    // untrusted request. No discovery redirect, arbitrary token destination
    // or retry of an uncertain logout request.
    public NativeIdentityLogoutClient(string issuer,NativeIdentityRealm realm,Uri trustedApiOrigin,bool allowDisposableLoopback=false)
    {
        if(!Enum.IsDefined(realm) || !Uri.TryCreate(issuer,UriKind.Absolute,out var authority) ||
           !Trusted(authority,allowDisposableLoopback) || issuer.EndsWith('/') ||
           authority.AbsolutePath!=(realm==NativeIdentityRealm.PlatformAdministrator?"/realms/platform-admin":"/realms/business") ||
           trustedApiOrigin is null || !trustedApiOrigin.IsAbsoluteUri || !Trusted(trustedApiOrigin,allowDisposableLoopback) ||
           trustedApiOrigin.AbsolutePath!="/")
            throw new ArgumentException("Expected trusted identity logout origins.");
        this.issuer=issuer;
        administrator=realm==NativeIdentityRealm.PlatformAdministrator;
        clientId=administrator?"platform-admin-native":"business-native";
        apiOrigin=trustedApiOrigin;
        providerLogout=new(issuer+"/protocol/openid-connect/logout");
        http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false})
        {Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=8192};
    }

    private static bool Trusted(Uri uri,bool allowDisposableLoopback)=>
        (uri.Scheme=="https" || (allowDisposableLoopback && uri.Scheme=="http" && uri.Host=="127.0.0.1")) &&
        uri.UserInfo.Length==0 && uri.Query.Length==0 && uri.Fragment.Length==0;

    internal async Task<NativeSignOutResult> SignOutAsync(NativeLogoutMaterial material,Guid? organization,CancellationToken ct)
    {
        if(material.Issuer!=issuer || material.ClientId!=clientId) return new(true,false,false);
        var recorded=false;
        var accepted=false;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(25));
        if(material.AccessToken is { } access &&
           (administrator?organization is null:organization is Guid org && org!=Guid.Empty))
        {
            var path=administrator?"/identity/platform-admin/sessions/logout":
                "/identity/business/"+organization!.Value.ToString("D")+"/sessions/logout";
            using var request=new HttpRequestMessage(HttpMethod.Post,new Uri(apiOrigin,path));
            request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",access);
            request.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
            // Existing host returns 200 only after exact local denial.
            recorded=await SendAsync(request,HttpStatusCode.OK,limit.Token);
        }
        // Direct provider end-session fallback uses only a detached refresh
        // token that cannot have been concurrently consumed by rotation.
        // Never retry an uncertain request; server queue remains independent.
        if(material.RefreshToken is { } refresh && !limit.IsCancellationRequested)
        {
            using var request=new HttpRequestMessage(HttpMethod.Post,providerLogout);
            request.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
            request.Content=new FormUrlEncodedContent(new Dictionary<string,string>
            {["client_id"]=clientId,["refresh_token"]=refresh});
            accepted=await SendAsync(request,HttpStatusCode.NoContent,limit.Token);
        }
        return new(true,recorded,accepted);
    }

    private async Task<bool> SendAsync(HttpRequestMessage request,HttpStatusCode expected,CancellationToken ct)
    {
        try
        {
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
            return response.StatusCode==expected;
        }
        catch(Exception ex) when(ex is HttpRequestException or IOException or OperationCanceledException or InvalidOperationException)
        {return false;}
    }
    public void Dispose()=>http.Dispose();
}
