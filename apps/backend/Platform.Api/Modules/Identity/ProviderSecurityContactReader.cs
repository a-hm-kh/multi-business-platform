using System.Net;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

// Read-only confidential client. No password metadata, writes or recovery
// actions. Development loopback only pending real provider permission review.
internal sealed class ProviderSecurityContactReader : IDisposable
{
    internal const string ClientId = "platform-contact-reader";
    internal string Authority { get; }
    private readonly string users;
    private readonly HttpClient http;
    private readonly AuthenticationHeaderValue authorization;

    internal ProviderSecurityContactReader(string authority, string secret, HttpMessageHandler? testHandler = null)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 || authority.EndsWith('/') ||
            secret.Length is < 32 or > 512 || secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development contact reader configuration.");
        Authority = authority;
        users = uri.GetLeftPart(UriPartial.Authority) + "/admin" + uri.AbsolutePath + "/users/";
        authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId + ":" + secret)));
        http = new HttpClient(testHandler ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 65536 };
    }

    internal async Task<string?> ReadAsync(string issuer, string subject, CancellationToken ct)
    {
        if (issuer != Authority || !Guid.TryParseExact(subject, "D", out var id) || id == Guid.Empty) return null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json") return null;
            using var token = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            if (!Text(token.RootElement, "access_token", out var bearer) || bearer.Length > 16384 ||
                !Text(token.RootElement, "token_type", out var type) || type != "Bearer") return null;
            using var request = new HttpRequestMessage(HttpMethod.Get, users + id.ToString("D"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
            using var result = await http.SendAsync(request, timeout.Token);
            if (result.StatusCode != HttpStatusCode.OK || result.Content.Headers.ContentType?.MediaType != "application/json") return null;
            using var user = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(timeout.Token));
            var profile = user.RootElement;
            if (!Text(profile, "id", out var actual) || actual != subject ||
                !Single(profile, "enabled", out var enabled) || enabled.ValueKind != JsonValueKind.True ||
                !Single(profile, "emailVerified", out var verified) || verified.ValueKind != JsonValueKind.True ||
                !Text(profile, "email", out var email) || email.Length > 254 ||
                email.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
                !MailAddress.TryCreate(email, out var address) || address.Address != email || address.DisplayName.Length != 0)
                return null;
            return email;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException or FormatException)
        { return null; }
    }
    private static bool Single(JsonElement obj, string name, out JsonElement value)
    {
        value = default;
        if (obj.ValueKind != JsonValueKind.Object) return false;
        var found = obj.EnumerateObject().Where(p => p.NameEquals(name)).ToArray();
        if (found.Length != 1) return false;
        value = found[0].Value;
        return true;
    }
    private static bool Text(JsonElement obj, string name, out string value)
    {
        value = Single(obj, name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : "";
        return !string.IsNullOrWhiteSpace(value);
    }
    public void Dispose() => http.Dispose();
}
