using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Authentication;

internal enum ProviderTokenState { Unavailable, Inactive, Active }

// Development-only resource-server check, not an authentication scheme.
// The raw access token must already have passed the bearer middleware and
// the normalized identity must be derived from that exact token. Do not cache
// positive results or log tokens, responses, or client credentials.
internal sealed class ProviderTokenIntrospection : IDisposable
{
    private readonly string issuer;
    private readonly Uri endpoint;
    private readonly HttpClient client;
    private readonly AuthenticationHeaderValue authorization;
    private readonly bool administrative;

    internal ProviderTokenIntrospection(string authority, string secret, HttpMessageHandler? testHandler = null)
        : this(authority, secret, false, testHandler) { }

    internal static ProviderTokenIntrospection ForAdministrator(string authority, string secret, HttpMessageHandler? testHandler = null)
        => new(authority, secret, true, testHandler);

    private ProviderTokenIntrospection(string authority, string secret, bool administrative, HttpMessageHandler? testHandler)
    {
        this.administrative = administrative;
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) ||
            uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != (administrative ? "/realms/platform-admin" : "/realms/business") || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 || authority.EndsWith('/') ||
            secret.Length is < 32 or > 512 ||
            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development introspection configuration.");
        issuer = authority;
        endpoint = new Uri(authority + "/protocol/openid-connect/token/introspect");
        authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
            Encoding.ASCII.GetBytes((administrative ? PlatformAdministratorAuthentication.Audience : CustomerBearerAuthentication.Audience) + ":" + secret)));
        client = new HttpClient(testHandler ?? new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false
        });
        client.Timeout = TimeSpan.FromSeconds(5);
    }

    internal Task<ProviderTokenState> CheckAsync(string token, VerifiedExternalIdentity identity,
        CancellationToken cancellationToken)
        => administrative ? Task.FromResult(ProviderTokenState.Inactive)
            : CheckCoreAsync(token, identity.Issuer, identity.Subject, identity.ProviderSessionId, null, cancellationToken);

    // Recovery requires the exact original authentication even for an
    // ordinary account; MFA assurance is checked separately when present.
    internal Task<ProviderTokenState> CheckRecoveryAsync(string token, VerifiedExternalIdentity identity, bool mfa,
        CancellationToken cancellationToken)
        => administrative ? Task.FromResult(ProviderTokenState.Inactive)
            : CheckCoreAsync(token, identity.Issuer, identity.Subject, identity.ProviderSessionId,
                identity.AuthenticatedAt, cancellationToken, requireMfa: mfa);

    internal Task<ProviderTokenState> CheckOwnerAsync(string token, VerifiedExternalIdentity identity,
        CancellationToken cancellationToken)
        => administrative ? Task.FromResult(ProviderTokenState.Inactive)
            : CheckCoreAsync(token, identity.Issuer, identity.Subject, identity.ProviderSessionId, identity.AuthenticatedAt, cancellationToken);

    internal Task<ProviderTokenState> CheckAdministratorAsync(string token, VerifiedPlatformAdministratorIdentity identity,
        CancellationToken cancellationToken)
        => !administrative ? Task.FromResult(ProviderTokenState.Inactive)
            : CheckCoreAsync(token, identity.Issuer, identity.Subject, identity.ProviderSessionId, identity.AuthenticatedAt, cancellationToken);

    private async Task<ProviderTokenState> CheckCoreAsync(string token, string expectedIssuer, string subject, string sid,
        DateTimeOffset? originalAuth, CancellationToken cancellationToken, bool requireMfa = true)
    {
        if (expectedIssuer != issuer || string.IsNullOrWhiteSpace(token) || token.Length > 16384)
            return ProviderTokenState.Inactive;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint);
            request.Headers.Authorization = authorization;
            request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
            request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["token"] = token, ["token_type_hint"] = "access_token"
            });
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK ||
                response.Content.Headers.ContentType?.MediaType != "application/json" ||
                response.Content.Headers.ContentLength is > 32768)
                return ProviderTokenState.Unavailable;

            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream();
            var bytes = new byte[4096];
            while (true)
            {
                var count = await stream.ReadAsync(bytes.AsMemory(), deadline.Token);
                if (count == 0) break;
                if (buffer.Length + count > 32768) return ProviderTokenState.Unavailable;
                buffer.Write(bytes, 0, count);
            }
            using var doc = JsonDocument.Parse(buffer.ToArray());
            var payload = doc.RootElement;
            if (payload.ValueKind != JsonValueKind.Object ||
                payload.EnumerateObject().GroupBy(p => p.Name, StringComparer.Ordinal).Any(g => g.Count() != 1) ||
                !payload.TryGetProperty("active", out var active))
                return ProviderTokenState.Unavailable;
            if (active.ValueKind == JsonValueKind.False) return ProviderTokenState.Inactive;
            if (active.ValueKind != JsonValueKind.True ||
                !Matches("iss", expectedIssuer) || !Matches("sub", subject) ||
                !Matches("sid", sid) ||
                (originalAuth is { } auth &&
                    (!payload.TryGetProperty("auth_time", out var instant) || instant.ValueKind != JsonValueKind.Number ||
                     !instant.TryGetInt64(out var seconds) || seconds != auth.ToUnixTimeSeconds() ||
                     (requireMfa && !Matches("acr", administrative ? PlatformAdministratorAuthentication.MfaAcr : CustomerBearerAuthentication.EnrollmentMfaAcr)))))
                return ProviderTokenState.Unavailable;
            return ProviderTokenState.Active;

            bool Matches(string name, string expected) =>
                payload.TryGetProperty(name, out var claim) && claim.ValueKind == JsonValueKind.String &&
                string.Equals(claim.GetString(), expected, StringComparison.Ordinal);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return ProviderTokenState.Unavailable;
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException)
        {
            return ProviderTokenState.Unavailable;
        }
    }

    public void Dispose() => client.Dispose();
}
