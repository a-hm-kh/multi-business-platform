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
    internal const string CustomerClientId = "platform-customer-reconciliation";
    private readonly HttpClient http;
    private readonly AuthenticationHeaderValue authorization;
    private readonly string adminPath;
    // Fixed stage and numeric HTTP status only; never retain response bodies,
    // paths, subject identifiers or credentials in diagnostic output.
    internal string LastOutcome { get; private set; } = "not-started";
    internal string Authority { get; }

    internal AdministratorProviderSessionTerminator(string authority, string secret, HttpMessageHandler? testHandler = null)
        : this(authority,secret,false,testHandler) { }
    internal static AdministratorProviderSessionTerminator ForCustomer(string authority,string secret,HttpMessageHandler? testHandler=null)=>
        new(authority,secret,true,testHandler);

    private AdministratorProviderSessionTerminator(string authority,string secret,bool customer,HttpMessageHandler? testHandler)
    {
        var realm=customer?"business":"platform-admin";
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != "/realms/"+realm || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            authority.EndsWith('/') || secret.Length is < 32 or > 512 ||
            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development administrative reconciliation configuration.");
        Authority = authority;
        adminPath = uri.GetLeftPart(UriPartial.Authority) + "/admin/realms/"+realm;
        authorization = new("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes((customer?CustomerClientId:ClientId) + ":" + secret)));
        http = new HttpClient(testHandler ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 262144 };
    }

    internal async Task<bool> TerminateAsync(AdministratorRevocationTarget target, CancellationToken ct)
    {
        LastOutcome = "invalid-issuer";
        if (target.Issuer != Authority) return false;
        LastOutcome = "invalid-subject";
        if (!Guid.TryParseExact(target.Subject, "D", out var subject) || subject == Guid.Empty) return false;
        LastOutcome = "invalid-session-id";
        if (!SafeSessionId(target.SessionId)) return false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            LastOutcome = "token-request";
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            LastOutcome = "token-http-" + (int)response.StatusCode;
            if (response.StatusCode != HttpStatusCode.OK) return false;
            LastOutcome = "token-shape";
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
            async Task<HashSet<string>?> Sessions(string stage)
            {
                LastOutcome = stage + "-request";
                using var request = Request(HttpMethod.Get, "/users/" + subject.ToString("D") + "/sessions");
                using var result = await http.SendAsync(request, timeout.Token);
                LastOutcome = stage + "-http-" + (int)result.StatusCode;
                if (result.StatusCode != HttpStatusCode.OK) return null;
                LastOutcome = stage + "-shape";
                using var doc = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(timeout.Token));
                if (doc.RootElement.ValueKind != JsonValueKind.Array) return null;
                var ids = new HashSet<string>(StringComparer.Ordinal);
                foreach (var row in doc.RootElement.EnumerateArray())
                {
                    if (!Read(row, "id", out var id) || !SafeSessionId(id) ||
                        !Read(row, "userId", out var owner) || owner != target.Subject || !ids.Add(id))
                        return null;
                }
                return ids;
            }
            var before = await Sessions("before");
            if (before is null) return false;
            if (!before.Contains(target.SessionId)) { LastOutcome = "already-absent"; return true; }
            LastOutcome = "delete-request";
            using var terminate = Request(HttpMethod.Delete, "/sessions/" + Uri.EscapeDataString(target.SessionId));
            using var deleted = await http.SendAsync(terminate, timeout.Token);
            LastOutcome = "delete-http-" + (int)deleted.StatusCode;
            if (deleted.StatusCode is not (HttpStatusCode.NoContent or HttpStatusCode.NotFound)) return false;
            var after = await Sessions("after");
            if (after is null) return false;
            LastOutcome = after.Contains(target.SessionId) ? "still-live" : "absent-after-delete";
            return LastOutcome == "absent-after-delete";
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException)
        { return false; }
    }

    // OIDC sid is an opaque string, not a UUID. Keycloak may use compact
    // URL-safe session IDs. Preserve the exact case and value; prohibit
    // separators, percent escapes, control characters and dot segments.
    private static bool SafeSessionId(string value) =>
        value.Length is >= 1 and <= 512 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') &&
        (!Guid.TryParseExact(value, "D", out var uuid) || uuid != Guid.Empty);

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
