using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Platform.NativeAuth;

public enum NativeRecipientSetupOutcome { Accepted, Denied, Uncertain }

// Only the recipient's own process receives the private mailbox code and
// chooses the new secret. A verifier never receives either the secret or
// the password response. This adapter does not store or log credentials.
public sealed class NativeRecipientSetupClient : IDisposable
{
    private readonly Uri origin;
    private readonly HttpClient http;

    public NativeRecipientSetupClient(Uri trustedOrigin,bool allowDisposableLoopback=false)
    {
        if(trustedOrigin is null || !trustedOrigin.IsAbsoluteUri ||
           (trustedOrigin.Scheme!="https" && !(allowDisposableLoopback && trustedOrigin.Scheme=="http" && trustedOrigin.Host=="127.0.0.1")) ||
           trustedOrigin.AbsolutePath!="/" || trustedOrigin.UserInfo.Length!=0 || trustedOrigin.Query.Length!=0 || trustedOrigin.Fragment.Length!=0)
            throw new ArgumentException("Expected a trusted private credential setup origin.");
        origin=trustedOrigin;
        http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false})
        {Timeout=TimeSpan.FromSeconds(80),MaxResponseContentBufferSize=4096};
    }

    // The local shell owns the bytes and clears them after successful sign-in.
    // The password accepted by the provider is their uppercase hex encoding.
    public static byte[] CreateRecipientSecret()=>RandomNumberGenerator.GetBytes(32);

    public async Task<NativeRecipientSetupOutcome> SubmitAsync(Guid organization,Guid request,ReadOnlyMemory<byte> mailboxCode,
        ReadOnlyMemory<byte> recipientSecret,CancellationToken ct=default)
    {
        if(organization==Guid.Empty || request==Guid.Empty || mailboxCode.Length!=32 || recipientSecret.Length!=32 ||
           CryptographicOperations.FixedTimeEquals(mailboxCode.Span,recipientSecret.Span)) return NativeRecipientSetupOutcome.Denied;
        using var message=new HttpRequestMessage(HttpMethod.Post,new Uri(origin,
            "/identity/recipient/"+organization.ToString("D")+"/"+request.ToString("D")+"/private-setup"));
        message.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
        message.Content=new StringContent(JsonSerializer.Serialize(new{code=Convert.ToHexString(mailboxCode.Span),
            secret=Convert.ToHexString(recipientSecret.Span)}),Encoding.UTF8,"application/json");
        return await SendAsync(message,ct);
    }

    // After the recipient signs in interactively through native OIDC, the
    // target's own verified access token must authorize final activation.
    public Task<NativeRecipientSetupOutcome> ActivateAsync(Guid organization,Guid request,NativeAccess access,CancellationToken ct=default)
    {
        if(organization==Guid.Empty || request==Guid.Empty || access is null ||
           string.IsNullOrWhiteSpace(access.Token) || access.AbsoluteDeadline<=DateTimeOffset.UtcNow)
            return Task.FromResult(NativeRecipientSetupOutcome.Denied);
        return ActivateCoreAsync(organization,request,access,ct);
    }

    private async Task<NativeRecipientSetupOutcome> ActivateCoreAsync(Guid organization,Guid request,NativeAccess access,CancellationToken ct)
    {
        using var message=new HttpRequestMessage(HttpMethod.Post,new Uri(origin,
            "/identity/business/"+organization.ToString("D")+"/enrollments/"+request.ToString("D")+"/activate"));
        message.Headers.Authorization=new AuthenticationHeaderValue("Bearer",access.Token);
        message.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
        return await SendAsync(message,ct);
    }

    private async Task<NativeRecipientSetupOutcome> SendAsync(HttpRequestMessage message,CancellationToken ct)
    {
        try
        {
            using var response=await http.SendAsync(message,HttpCompletionOption.ResponseHeadersRead,ct);
            return response.StatusCode switch
            {
                HttpStatusCode.NoContent=>NativeRecipientSetupOutcome.Accepted,
                HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized or HttpStatusCode.BadRequest=>NativeRecipientSetupOutcome.Denied,
                _=>NativeRecipientSetupOutcome.Uncertain
            };
        }
        catch(Exception ex) when(ex is HttpRequestException or IOException or OperationCanceledException or InvalidOperationException)
        {return NativeRecipientSetupOutcome.Uncertain;}
    }
    public void Dispose()=>http.Dispose();
}
