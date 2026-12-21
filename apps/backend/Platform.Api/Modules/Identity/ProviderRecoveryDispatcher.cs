using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

internal enum RecoveryDispatchOutcome { Denied, Unavailable, Accepted }

internal sealed record RecoveryDispatchTarget(string Issuer, string Subject, string Email, Guid BaselineCredential);
internal sealed record RecoveryCredentialEvidence(string Email, Guid CredentialId, DateTimeOffset CreatedAt);

// Dedicated confidential recovery service, not the general enrollment client.
// Local development only until provider fine-grained permissions are accepted.
// No direct password reset, enablement, contact change or MFA modification.
internal sealed class ProviderRecoveryDispatcher : IDisposable
{
    internal const string ClientId = "platform-recovery-provider";
    private readonly string origin;
    private readonly string realm;
    private readonly string nativeClient;
    private readonly AuthenticationHeaderValue authorization;
    private readonly HttpClient http;
    internal string Authority { get; }

    internal ProviderRecoveryDispatcher(string authority, string secret, HttpMessageHandler? testHandler = null)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 || authority.EndsWith('/') ||
            secret.Length is < 32 or > 512 || secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development recovery provider configuration.");
        Authority = authority;
        origin = uri.GetLeftPart(UriPartial.Authority);
        realm = uri.AbsolutePath == "/realms/business" ? "business" : "platform-admin";
        nativeClient = realm == "business" ? "business-native" : "platform-admin-native";
        authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId + ":" + secret)));
        http = new HttpClient(testHandler ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 65536 };
    }

    internal async Task<RecoveryDispatchOutcome> DispatchAsync(RecoveryDispatchTarget target, CancellationToken ct)
    {
        if (target.Issuer != Authority || !Guid.TryParseExact(target.Subject, "D", out var subject) || subject == Guid.Empty ||
            target.BaselineCredential == Guid.Empty || string.IsNullOrWhiteSpace(target.Email) || target.Email.Length > 254)
            return RecoveryDispatchOutcome.Denied;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK) return RecoveryDispatchOutcome.Unavailable;
            using var token = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            if (!Read(token.RootElement, "access_token", out var bearer) || bearer.Length > 16384 ||
                !Read(token.RootElement, "token_type", out var type) || type != "Bearer")
                return RecoveryDispatchOutcome.Unavailable;

            var path = origin + "/admin/realms/" + realm + "/users/" + subject.ToString("D");
            HttpRequestMessage Request(HttpMethod method, string url)
            {
                var req = new HttpRequestMessage(method, url);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
                return req;
            }
            using var userRequest = Request(HttpMethod.Get, path);
            using var userResponse = await http.SendAsync(userRequest, timeout.Token);
            if (userResponse.StatusCode != HttpStatusCode.OK) return RecoveryDispatchOutcome.Unavailable;
            using var user = JsonDocument.Parse(await userResponse.Content.ReadAsByteArrayAsync(timeout.Token));
            var profile = user.RootElement;
            if (!Read(profile, "id", out var id) || id != target.Subject ||
                !Read(profile, "email", out var email) || email != target.Email ||
                !Single(profile, "emailVerified", out var verified) || verified.ValueKind != JsonValueKind.True ||
                !Single(profile, "enabled", out var enabled) || enabled.ValueKind != JsonValueKind.True)
                return RecoveryDispatchOutcome.Denied;

            using var credentialRequest = Request(HttpMethod.Get, path + "/credentials");
            using var credentialResponse = await http.SendAsync(credentialRequest, timeout.Token);
            if (credentialResponse.StatusCode != HttpStatusCode.OK) return RecoveryDispatchOutcome.Unavailable;
            using var credentials = JsonDocument.Parse(await credentialResponse.Content.ReadAsByteArrayAsync(timeout.Token));
            if (credentials.RootElement.ValueKind != JsonValueKind.Array) return RecoveryDispatchOutcome.Unavailable;
            var passwords = credentials.RootElement.EnumerateArray()
                .Where(row => Read(row, "type", out var kind) && kind == "password").ToArray();
            if (passwords.Length != 1 || !Read(passwords[0], "id", out var credential) ||
                !Guid.TryParseExact(credential, "D", out var actual) || actual != target.BaselineCredential)
                return RecoveryDispatchOutcome.Denied;

            // Provider issues its own short-lived action token to the already
            // verified address. No reset secret or link leaves the provider API.
            // One dispatch, never retry on timeout/ambiguous response.
            using var dispatch = Request(HttpMethod.Put, path + "/execute-actions-email?client_id=" + nativeClient + "&lifespan=900");
            dispatch.Content = new StringContent("[\"UPDATE_PASSWORD\"]", Encoding.UTF8, "application/json");
            using var sent = await http.SendAsync(dispatch, timeout.Token);
            return sent.StatusCode == HttpStatusCode.NoContent ? RecoveryDispatchOutcome.Accepted : RecoveryDispatchOutcome.Unavailable;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException)
        { return RecoveryDispatchOutcome.Unavailable; }
    }

    // Readback only. No mutation, password access or event assertion. The
    // database binds this observation to a previously committed recovery.
    internal async Task<RecoveryCredentialEvidence?> InspectCredentialAsync(string issuer, string subject, CancellationToken ct)
    {
        if (issuer != Authority || !Guid.TryParseExact(subject, "D", out var id) || id == Guid.Empty) return null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK) return null;
            using var token = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            if (!Read(token.RootElement, "access_token", out var bearer) || bearer.Length > 16384 ||
                !Read(token.RootElement, "token_type", out var type) || type != "Bearer") return null;
            var path = origin + "/admin/realms/" + realm + "/users/" + id.ToString("D");
            async Task<JsonDocument?> ReadDocument(string url)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
                using var result = await http.SendAsync(request, timeout.Token);
                return result.StatusCode == HttpStatusCode.OK
                    ? JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(timeout.Token)) : null;
            }
            using var user = await ReadDocument(path);
            if (user is null || !Read(user.RootElement, "id", out var actual) || actual != subject ||
                !Read(user.RootElement, "email", out var email) || email.Length > 254 ||
                !Single(user.RootElement, "emailVerified", out var verified) || verified.ValueKind != JsonValueKind.True ||
                !Single(user.RootElement, "enabled", out var enabled) || enabled.ValueKind != JsonValueKind.True ||
                !Single(user.RootElement, "requiredActions", out var actions) || actions.ValueKind != JsonValueKind.Array ||
                actions.EnumerateArray().Any(a => a.ValueKind != JsonValueKind.String || a.GetString() == "UPDATE_PASSWORD"))
                return null;
            using var credentials = await ReadDocument(path + "/credentials");
            if (credentials is null || credentials.RootElement.ValueKind != JsonValueKind.Array) return null;
            var passwords = credentials.RootElement.EnumerateArray()
                .Where(row => Read(row, "type", out var kind) && kind == "password").ToArray();
            if (passwords.Length != 1 || !Read(passwords[0], "id", out var credential) ||
                !Guid.TryParseExact(credential, "D", out var credentialId) || credentialId == Guid.Empty ||
                !Single(passwords[0], "createdDate", out var created) || created.ValueKind != JsonValueKind.Number ||
                !created.TryGetInt64(out var millis) || millis <= 0 || millis > 253402300799999L)
                return null;
            return new(email, credentialId, DateTimeOffset.FromUnixTimeMilliseconds(millis));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException)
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
    private static bool Read(JsonElement obj, string name, out string value)
    {
        value = Single(obj, name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() ?? "" : "";
        return !string.IsNullOrWhiteSpace(value);
    }
    public void Dispose() => http.Dispose();
}
