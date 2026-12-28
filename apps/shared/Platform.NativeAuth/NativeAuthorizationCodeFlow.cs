using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Platform.NativeAuth;

// The platform OIDC verifier must validate BOTH signatures, issuer,
// audiences/authorized party, nonce, subject/session binding, original
// authentication and expiry from trusted discovery/JWKS. The code flow
// cannot interpret unsigned JWT contents as proof.
public interface INativeInteractiveTokenVerifier : INativeTokenVerifier
{
    Task<VerifiedNativeTokens?> VerifyInteractiveAsync(string accessToken,string refreshToken,
        string idToken,string expectedNonce,CancellationToken cancellationToken);
}

public sealed class NativeAuthorizationRequest
{
    internal NativeAuthorizationRequest(Uri uri) => BrowserUri=uri;
    public Uri BrowserUri { get; }
    public override string ToString()=>"[REDACTED]";
}

// System browser / registered redirect coordinator. The OS shell owns the
// actual browser launch and callback listener; it must not log redirect
// URLs, token responses, state or authorization codes. Tokens stay in memory.
// No embedded password form, client secret, offline_access or idle clock.
public sealed class NativeAuthorizationCodeFlow : IDisposable
{
    private sealed record Pending(string State,string Nonce,string Verifier,DateTimeOffset Started,long Generation);
    private readonly string issuer,clientId;
    private readonly string? mandatoryAssurance;
    private readonly Uri redirect,tokenEndpoint,authorizationEndpoint;
    private readonly NativeSession session;
    private readonly INativeInteractiveTokenVerifier verifier;
    private readonly TimeProvider clock;
    private readonly HttpClient http;
    private readonly object sync=new();
    private Pending? pending;
    private bool disposed;

    public NativeAuthorizationCodeFlow(string issuer,string clientId,Uri registeredRedirect,
        string? mandatoryAssurance,NativeSession session,INativeInteractiveTokenVerifier verifier,
        bool allowDisposableLoopback=false,TimeProvider? clock=null)
    {
        if(!Uri.TryCreate(issuer,UriKind.Absolute,out var authority) ||
           (authority.Scheme!="https" && !(allowDisposableLoopback && authority.Scheme=="http" && authority.Host=="127.0.0.1")) ||
           authority.UserInfo.Length!=0 || authority.Query.Length!=0 || authority.Fragment.Length!=0 || issuer.EndsWith('/') ||
           string.IsNullOrWhiteSpace(clientId) || clientId.Length>128 ||
           registeredRedirect is null || !registeredRedirect.IsAbsoluteUri ||
           registeredRedirect.UserInfo.Length!=0 || registeredRedirect.Query.Length!=0 || registeredRedirect.Fragment.Length!=0 ||
           registeredRedirect.Scheme is not ("http" or "https") ||
           (registeredRedirect.Scheme=="http" && registeredRedirect.Host!="127.0.0.1") ||
           (mandatoryAssurance is not null && (string.IsNullOrWhiteSpace(mandatoryAssurance)||mandatoryAssurance.Length>128)))
            throw new ArgumentException("Invalid trusted authorization configuration.");
        this.issuer=issuer;this.clientId=clientId;redirect=registeredRedirect;
        this.mandatoryAssurance=mandatoryAssurance;this.session=session??throw new ArgumentNullException(nameof(session));
        this.verifier=verifier??throw new ArgumentNullException(nameof(verifier));
        this.clock=clock??TimeProvider.System;
        tokenEndpoint=new(issuer+"/protocol/openid-connect/token");
        authorizationEndpoint=new(issuer+"/protocol/openid-connect/auth");
        http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false}) {Timeout=TimeSpan.FromSeconds(15)};
    }

    public NativeAuthorizationRequest Begin()
    {
        lock(sync)
        {
            ObjectDisposedException.ThrowIf(disposed,this);
            var value=new Pending(RandomUrl(32),RandomUrl(32),RandomUrl(48),clock.GetUtcNow(),session.BeginInteractiveSignIn());
            pending=value;
            var fields=new Dictionary<string,string>
            {
                ["client_id"]=clientId,["redirect_uri"]=redirect.AbsoluteUri,["response_type"]="code",
                ["response_mode"]="query",["scope"]="openid",["prompt"]="login",
                ["state"]=value.State,["nonce"]=value.Nonce,
                ["code_challenge"]=Url(SHA256.HashData(Encoding.ASCII.GetBytes(value.Verifier))),
                ["code_challenge_method"]="S256"
            };
            if(mandatoryAssurance is not null)
            {
                fields["acr_values"]=mandatoryAssurance;
                fields["claims"]=JsonSerializer.Serialize(new{ id_token=new{acr=new{essential=true,values=new[]{mandatoryAssurance}}}});
            }
            return new(new Uri(authorizationEndpoint.AbsoluteUri+"?"+string.Join("&",fields.Select(p=>
                Uri.EscapeDataString(p.Key)+"="+Uri.EscapeDataString(p.Value)))));
        }
    }

    // Cancellation/logoff also invalidates a token exchange in flight.
    public void Cancel()
    {
        lock(sync) { pending=null;session.Invalidate(); }
    }

    public async Task<bool> CompleteAsync(Uri callback,CancellationToken cancellationToken=default)
    {
        Pending? attempt;
        lock(sync)
        {
            if(disposed) return false;
            attempt=pending;pending=null;
        }
        // Every callback attempt consumes the state, including malformed,
        // expired or denied redirects. Never retry a code exchange.
        if(attempt is null || !Fresh(attempt) || !TryReadCallback(callback,attempt,out var code)) return false;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            using var request=new HttpRequestMessage(HttpMethod.Post,tokenEndpoint);
            request.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
            request.Content=new FormUrlEncodedContent(new Dictionary<string,string>
            {
                ["grant_type"]="authorization_code",["client_id"]=clientId,["redirect_uri"]=redirect.AbsoluteUri,
                ["code"]=code,["code_verifier"]=attempt.Verifier
            });
            using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,limit.Token);
            if(response.StatusCode!=HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType!="application/json" ||
               response.Content.Headers.ContentLength is >65536) return false;
            await using var stream=await response.Content.ReadAsStreamAsync(limit.Token);
            using var buffer=new MemoryStream();
            var chunk=new byte[4096];
            try
            {
                while(true)
                {
                    var count=await stream.ReadAsync(chunk.AsMemory(),limit.Token);
                    if(count==0) break;
                    if(buffer.Length+count>65536) return false;
                    buffer.Write(chunk,0,count);
                }
                using var doc=JsonDocument.Parse(buffer.GetBuffer().AsMemory(0,(int)buffer.Length));
                var obj=doc.RootElement;
                if(obj.ValueKind!=JsonValueKind.Object || obj.EnumerateObject().GroupBy(p=>p.Name,StringComparer.Ordinal).Any(g=>g.Count()!=1) ||
                   !Read(obj,"token_type",out var type)||type!="Bearer"||!Read(obj,"access_token",out var access)||
                   !Read(obj,"refresh_token",out var refresh)||!Read(obj,"id_token",out var id)) return false;
                var verified=await verifier.VerifyInteractiveAsync(access,refresh,id,attempt.Nonce,limit.Token);
                if(verified is null || verified.Issuer!=issuer || verified.ClientId!=clientId ||
                   verified.AccessToken!=access || verified.RefreshToken!=refresh ||
                   verified.AuthenticatedAt.ToUnixTimeSeconds()<attempt.Started.ToUnixTimeSeconds() ||
                   (mandatoryAssurance is not null && verified.Assurance!=mandatoryAssurance) ||
                   cancellationToken.IsCancellationRequested || !Fresh(attempt)) return false;
                lock(sync)
                {
                    if(disposed || limit.IsCancellationRequested) return false;
                    return session.CompleteInteractiveSignIn(attempt.Generation,verified);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(chunk);
                CryptographicOperations.ZeroMemory(buffer.GetBuffer().AsSpan(0,(int)buffer.Length));
            }
        }
        catch(Exception ex) when(ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException or ArgumentException)
        {return false;}
    }

    private bool Fresh(Pending value)
    {
        var now=clock.GetUtcNow();
        return value.Started<=now && now-value.Started<TimeSpan.FromMinutes(5);
    }
    private bool TryReadCallback(Uri callback,Pending attempt,out string code)
    {
        code="";
        if(callback is null || !callback.IsAbsoluteUri || callback.UserInfo.Length!=0 || callback.Fragment.Length!=0 ||
           callback.GetLeftPart(UriPartial.Path)!=redirect.GetLeftPart(UriPartial.Path) ||
           callback.Query.Length is <2 or >8192) return false;
        try
        {
            var fields=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach(var pair in callback.Query[1..].Split('&'))
            {
                var separator=pair.IndexOf('=');
                if(separator<=0) return false;
                string Decode(string text)=>Uri.UnescapeDataString(text.Replace('+',' '));
                var key=Decode(pair[..separator]);var value=Decode(pair[(separator+1)..]);
                if(key is not ("state" or "code" or "iss" or "session_state" or "error" or "error_description" or "error_uri") ||
                   value.Any(char.IsControl) || !fields.TryAdd(key,value)) return false;
            }
            if(fields.ContainsKey("error") || fields.ContainsKey("error_description") || fields.ContainsKey("error_uri") ||
               !fields.TryGetValue("state",out var state) || !FixedEquals(state,attempt.State) ||
               (fields.TryGetValue("iss",out var returnedIssuer)&&returnedIssuer!=issuer) ||
               !fields.TryGetValue("code",out var received) || string.IsNullOrWhiteSpace(received) || received.Length>4096 ||
               received.Any(char.IsWhiteSpace)) return false;
            code=received;return true;
        }
        catch(UriFormatException){return false;}
    }
    private static bool FixedEquals(string a,string b)=>CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a),Encoding.UTF8.GetBytes(b));
    private static bool Read(JsonElement obj,string name,out string value)
    {
        value=obj.TryGetProperty(name,out var item)&&item.ValueKind==JsonValueKind.String?item.GetString()??"":"";
        return !string.IsNullOrWhiteSpace(value)&&value.Length<=16384;
    }
    private static string RandomUrl(int length)=>Url(RandomNumberGenerator.GetBytes(length));
    private static string Url(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    public void Dispose()
    {
        lock(sync)
        {
            if(disposed) return;
            disposed=true;pending=null;session.Invalidate();
        }
        http.Dispose();
    }
}
