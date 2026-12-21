using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

// Local development adapter; dedicated confidential realm client. Production
// requires verified fine-grained provider privileges. No user-wide logout,
// profile mutation, session creation or fabricated receipt.
internal sealed class AdministratorProviderSessionTerminator : IDisposable
{
    internal const string ClientId = "platform-admin-reconciliation";
    private readonly HttpClient http;
    private readonly AuthenticationHeaderValue authorization;
    private readonly string adminPath;
    internal string Authority { get; }

    internal AdministratorProviderSessionTerminator(string authority, string secret, HttpMessageHandler? testHandler = null)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != "/realms/platform-admin" || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            authority.EndsWith('/') || secret.Length is < 32 or > 512 ||
            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development administrative reconciliation configuration.");
        Authority = authority;
        adminPath = uri.GetLeftPart(UriPartial.Authority) + "/admin/realms/platform-admin";
        authorization = new("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId + ":" + secret)));
        http = new HttpClient(testHandler ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 262144 };
    }

    internal async Task<bool> TerminateAsync(AdministratorRevocationTarget target, CancellationToken ct)
    {
        if (target.Issuer != Authority || !Guid.TryParseExact(target.Subject, "D", out var subject) || subject == Guid.Empty ||
            !Guid.TryParseExact(target.SessionId, "D", out var sid) || sid == Guid.Empty) return false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK) return false;
            using var token = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            if (!Read(token.RootElement, "access_token", out var bearer) || bearer.Length > 16384 ||
                !Read(token.RootElement, "token_type", out var type) || type != "Bearer") return false;
            HttpRequestMessage Request(HttpMethod method, string path)
            {
                var request = new HttpRequestMessage(method, adminPath + path);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
                return request;
            }
            // Require a successful complete subject session list and validate
            // every returned owner. A 404 or failed/malformed read is not proof.
            async Task<HashSet<string>?> Sessions()
            {
                using var request = Request(HttpMethod.Get, "/users/" + subject.ToString("D") + "/sessions");
                using var result = await http.SendAsync(request, timeout.Token);
                if (result.StatusCode != HttpStatusCode.OK) return null;
                using var doc = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(timeout.Token));
                if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
                var ids = new HashSet<string>(StringComparer.Ordinal);
                foreach (var row in doc.RootElement.EnumerateArray())
                {
                    if (!Read(row, "id", out var id) || !Guid.TryParseExact(id, "D", out _) ||
                        !Read(row, "userId", out var owner) || owner != target.Subject || !ids.Add(id))
                        return null;
                }
                return ids;
            }
            var before = await Sessions();
            if (before is null) return false;
            if (!before.Contains(target.SessionId)) return true;
            using var terminate = Request(HttpMethod.Delete, "/sessions/" + sid.ToString("D"));
            using var deleted = await http.SendAsync(terminate, timeout.Token);
            if (deleted.StatusCode is not (HttpStatusCode.NoContent or HttpStatusCode.NotFound)) return false;
            var after = await Sessions();
            return after is not null && !after.Contains(target.SessionId);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException)
        { return false; }
    }

    private static bool Read(JsonElement row, string key, out string value)
    {
        value = "";
        if (row.ValueKind != JsonValueKind.Object) return false;
        var found = row.EnumerateObject().Where(p => p.NameEquals(key)).ToArray();
        if (found.Length != 1 || found[0].Value.ValueKind != JsonValueKind.String) return false;
        value = found[0].Value.GetString() ?? "";
        return !string.IsNullOrWhiteSpace(value);
    }
    public void Dispose() => http.Dispose();
}
