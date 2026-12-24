using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace Platform.NativeAuth;

// Cryptographic verification is supplied by the OIDC adapter used for initial
// login. Do not treat JSON response metadata as verified token claims.
public interface INativeTokenVerifier
{
    Task<VerifiedNativeTokens?> VerifyAsync(string accessToken, string refreshToken, CancellationToken cancellationToken);
}

// Public-client refresh: no client secret, no redirect, bounded response,
// single request, no retries. HTTP is permitted only for an explicitly opted-in
// disposable loopback fixture. Production configuration must use HTTPS.
public sealed class OidcRefreshExchange : INativeRefreshExchange, IDisposable
{
    private readonly Uri endpoint;
    private readonly string clientId;
    private readonly INativeTokenVerifier verifier;
    private readonly HttpClient http;

    public OidcRefreshExchange(string issuer, string clientId, INativeTokenVerifier verifier,
        bool allowDisposableLoopback = false)
    {
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var authority) ||
            (authority.Scheme != "https" && !(allowDisposableLoopback && authority.Scheme == "http" && authority.Host == "127.0.0.1")) ||
            authority.UserInfo.Length != 0 || authority.Query.Length != 0 || authority.Fragment.Length != 0 ||
            issuer.EndsWith('/') || string.IsNullOrWhiteSpace(clientId) || clientId.Length > 128)
            throw new ArgumentException("Invalid trusted refresh configuration.");
        endpoint = new Uri(issuer + "/protocol/openid-connect/token");
        this.clientId = clientId;
        this.verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
        http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(15) };
    }

    public async Task<VerifiedNativeTokens?> RefreshAsync(string refreshToken, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(refreshToken) || refreshToken.Length > 16384) return null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
            request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
            request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token", ["client_id"] = clientId, ["refresh_token"] = refreshToken
            });
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK ||
                response.Content.Headers.ContentType?.MediaType != "application/json" ||
                response.Content.Headers.ContentLength is > 65536) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[4096];
            while (true)
            {
                var count = await stream.ReadAsync(chunk.AsMemory(), deadline.Token);
                if (count == 0) break;
                if (buffer.Length + count > 65536) return null;
                buffer.Write(chunk, 0, count);
            }
            using var doc = JsonDocument.Parse(buffer.ToArray());
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                root.EnumerateObject().GroupBy(p => p.Name, StringComparer.Ordinal).Any(g => g.Count() != 1) ||
                !Read("token_type", out var type) || type != "Bearer" ||
                !Read("access_token", out var access) || !Read("refresh_token", out var refresh))
                return null;
            return await verifier.VerifyAsync(access, refresh, deadline.Token);
            bool Read(string name, out string value)
            {
                value = root.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : "";
                return !string.IsNullOrWhiteSpace(value) && value.Length <= 16384;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException)
        { return null; }
    }
    public void Dispose() => http.Dispose();
}
