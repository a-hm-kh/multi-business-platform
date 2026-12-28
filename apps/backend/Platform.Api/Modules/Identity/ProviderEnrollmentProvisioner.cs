using System.Net;
using System.Net.Http.Headers;
using System.Net.Mail;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

internal enum ProviderProvisioningState { Disabled, Conflict, Unavailable, Missing, InitialPasswordObserved, RecipientPasswordObserved, EnabledRecipientObserved }
internal sealed record ProviderProvisioningResult(ProviderProvisioningState State, string? Subject = null,
    string? DiagnosticStage = null, int? HttpStatus = null, Guid? CredentialId = null, string? VerifiedEmail = null)
{
    public override string ToString()=>State.ToString();
}
// Fixed stage and numeric HTTP status only; never expose tokens or response bodies.

// Server-owned reservation identity. Ownership nonce must be generated once and
// persisted by a trusted future coordinator before calling the provider.
internal sealed record ProviderEnrollmentReservation(Guid OrganizationId, Guid RequestId, Guid OwnershipNonce)
{
    internal string Username => $"enroll-{OrganizationId:N}-{RequestId:N}";
}

// Loopback development prerequisite only. No user-supplied identity, password,
// enable, update or delete API; no production service account is provisioned.
internal sealed class ProviderEnrollmentProvisioner : IDisposable
{
    internal const string ClientId = "platform-enrollment-provisioner";
    private readonly string origin;
    internal string Authority { get; }
    private readonly AuthenticationHeaderValue authorization;
    private readonly HttpClient client;

    internal ProviderEnrollmentProvisioner(string authority, string secret)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) ||
            uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != "/realms/business" || uri.UserInfo.Length != 0 ||
            uri.Query.Length != 0 || uri.Fragment.Length != 0 || authority.EndsWith('/') ||
            secret.Length is < 32 or > 512 ||
            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development provisioning configuration.");
        Authority = authority;
        origin = uri.GetLeftPart(UriPartial.Authority);
        authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
            Encoding.ASCII.GetBytes(ClientId + ":" + secret)));
        client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 65536
        };
    }

    internal Task<ProviderProvisioningResult> CreateDisabledAsync(ProviderEnrollmentReservation reservation,
        CancellationToken cancellationToken) => ExecuteAsync(reservation, true, cancellationToken);

    // Read-only observation. Missing is not proof of permanent absence: a
    // previously dispatched create may still commit. Never create on this path.
    internal Task<ProviderProvisioningResult> InspectDisabledAsync(ProviderEnrollmentReservation reservation,
        CancellationToken cancellationToken) => ExecuteAsync(reservation, false, cancellationToken);

    internal Task<ProviderProvisioningResult> InspectInitialPasswordAsync(ProviderEnrollmentReservation reservation,
        CancellationToken cancellationToken) => ExecuteAsync(reservation, false, cancellationToken, expectInitialPassword: true);

    internal Task<ProviderProvisioningResult> InspectRecipientPasswordAsync(ProviderEnrollmentReservation reservation,
        CancellationToken cancellationToken) => ExecuteAsync(reservation, false, cancellationToken, expectInitialPassword: true, expectRecipientPassword: true);

    internal Task<ProviderProvisioningResult> InspectEnabledRecipientAsync(ProviderEnrollmentReservation reservation,
        CancellationToken cancellationToken) => ExecuteAsync(reservation, false, cancellationToken, true, true, true);

    private async Task<ProviderProvisioningResult> ExecuteAsync(ProviderEnrollmentReservation reservation,
        bool allowCreate, CancellationToken cancellationToken, bool expectInitialPassword = false, bool expectRecipientPassword = false, bool expectEnabled = false)
    {
        if (reservation.OrganizationId == Guid.Empty || reservation.RequestId == Guid.Empty ||
            reservation.OwnershipNonce == Guid.Empty)
            return new(ProviderProvisioningState.Conflict);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var stage = "token";
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, origin + "/realms/business/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api"
            });
            using var response = await client.SendAsync(login, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK) return Unavailable(stage, response.StatusCode);
            using var tokenDoc = await ReadJsonAsync(response, deadline.Token);
            if (!ReadString(tokenDoc.RootElement, "access_token", out var token) || token.Length > 16384 ||
                !ReadString(tokenDoc.RootElement, "token_type", out var type) || type != "Bearer")
                return Unavailable("token-format");

            stage = "initial-lookup";
            var existing = await LookupAsync(reservation, token, deadline.Token, expectInitialPassword, expectRecipientPassword, expectEnabled);
            if (existing is not null) return existing;
            if (!allowCreate) return new(ProviderProvisioningState.Missing);
            stage = "create";
            using var create = Request(HttpMethod.Post, "/users", token);
            // Buffer the small, fixed JSON representation so POST has a known content length.
            create.Content = new StringContent(JsonSerializer.Serialize(new
            {
                username = reservation.Username,
                enabled = false,
                attributes = new Dictionary<string, string[]>
                {
                    ["platformEnrollmentOwner"] = [reservation.OwnershipNonce.ToString("N")],
                    ["platformEnrollmentOrganization"] = [reservation.OrganizationId.ToString("N")]
                }
            }), Encoding.UTF8, "application/json");
            using var created = await client.SendAsync(create, deadline.Token);
            if (created.StatusCode is not (HttpStatusCode.Created or HttpStatusCode.Conflict))
                return Unavailable(stage, created.StatusCode);
            // Never follow a returned Location or treat a conflict as ownership.
            // Re-read by exact reserved username and verify the full disabled state.
            stage = "post-create-lookup";
            return await LookupAsync(reservation, token, deadline.Token) ?? Unavailable("post-create-missing");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unavailable(stage + "-timeout");
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            return Unavailable(stage + (error is JsonException ? "-json" : "-transport"));
        }
    }

    // Only called after a committed one-shot dispatch intent. Never retries
    // the password write or changes enabled status. The caller retains the
    // random secret in process; no recipient delivery is implemented here.
    internal Task<ProviderProvisioningResult> SetInitialPasswordAsync(ProviderEnrollmentReservation reservation,
        Guid expectedSubject, byte[] randomSecret, CancellationToken cancellationToken) =>
        WritePasswordAsync(reservation, expectedSubject, randomSecret, null, cancellationToken);

    internal Task<ProviderProvisioningResult> SetRecipientPasswordAsync(ProviderEnrollmentReservation reservation,
        Guid expectedSubject, Guid previousCredential, byte[] recipientSecret, CancellationToken cancellationToken) =>
        previousCredential == Guid.Empty ? Task.FromResult(new ProviderProvisioningResult(ProviderProvisioningState.Conflict))
            : WritePasswordAsync(reservation, expectedSubject, recipientSecret, previousCredential, cancellationToken);

    private async Task<ProviderProvisioningResult> WritePasswordAsync(ProviderEnrollmentReservation reservation,
        Guid expectedSubject, byte[] randomSecret, Guid? previousCredential, CancellationToken cancellationToken)
    {
        if (reservation.OrganizationId == Guid.Empty || reservation.RequestId == Guid.Empty ||
            reservation.OwnershipNonce == Guid.Empty || expectedSubject == Guid.Empty || randomSecret.Length != 32)
            return new(ProviderProvisioningState.Conflict);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var stage = "credential-token";
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, origin + "/realms/business/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api"
            });
            using var response = await client.SendAsync(login, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK) return Unavailable(stage, response.StatusCode);
            using var tokenDoc = await ReadJsonAsync(response, deadline.Token);
            if (!ReadString(tokenDoc.RootElement, "access_token", out var token) || token.Length > 16384 ||
                !ReadString(tokenDoc.RootElement, "token_type", out var type) || type != "Bearer")
                return Unavailable("credential-token-format");

            stage = "credential-precheck";
            var before = await LookupAsync(reservation, token, deadline.Token, expectInitialPassword: previousCredential.HasValue);
            if (before?.State == ProviderProvisioningState.Unavailable) return before;
            if (before?.State != (previousCredential.HasValue ? ProviderProvisioningState.InitialPasswordObserved : ProviderProvisioningState.Disabled) ||
                (previousCredential.HasValue && before.CredentialId != previousCredential) ||
                !Guid.TryParseExact(before.Subject, "D", out var actual) || actual != expectedSubject)
                return new(ProviderProvisioningState.Conflict);

            stage = "credential-dispatch";
            using var reset = Request(HttpMethod.Put, "/users/" + expectedSubject.ToString("D") + "/reset-password", token);
            // The provider requires a JSON string; the temporary managed
            // string and HTTP library copies cannot be guaranteed zeroized.
            reset.Content = new StringContent(JsonSerializer.Serialize(new
            {
                type = "password", value = Convert.ToHexString(randomSecret), temporary = !previousCredential.HasValue
            }), Encoding.UTF8, "application/json");
            using var written = await client.SendAsync(reset, deadline.Token);
            if (written.StatusCode != HttpStatusCode.NoContent) return Unavailable(stage, written.StatusCode);

            stage = "credential-readback";
            var after = await LookupAsync(reservation, token, deadline.Token, expectInitialPassword: true, expectRecipientPassword: previousCredential.HasValue);
            if (after?.State == ProviderProvisioningState.Unavailable) return after;
            if (after?.State != (previousCredential.HasValue ? ProviderProvisioningState.RecipientPasswordObserved : ProviderProvisioningState.InitialPasswordObserved) ||
                !Guid.TryParseExact(after.Subject, "D", out actual) || actual != expectedSubject)
                return new(ProviderProvisioningState.Conflict);
            return after;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unavailable(stage + "-timeout");
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            return Unavailable(stage + (error is JsonException ? "-json" : "-transport"));
        }
    }

    // Only after a committed enablement intent. The account remains locally
    // inactive, even if the provider update succeeds or its outcome is uncertain.
    internal async Task<ProviderProvisioningResult> EnableRecipientAsync(ProviderEnrollmentReservation reservation,
        Guid expectedSubject, Guid expectedCredential, CancellationToken cancellationToken, string? expectedEmail = null)
    {
        if (reservation.OrganizationId == Guid.Empty || reservation.RequestId == Guid.Empty ||
            reservation.OwnershipNonce == Guid.Empty || expectedSubject == Guid.Empty || expectedCredential == Guid.Empty ||
            !ValidEmail(expectedEmail))
            return new(ProviderProvisioningState.Conflict);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var stage = "enable-token";
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, origin + "/realms/business/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api"
            });
            using var response = await client.SendAsync(login, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK) return Unavailable(stage, response.StatusCode);
            using var tokenDoc = await ReadJsonAsync(response, deadline.Token);
            if (!ReadString(tokenDoc.RootElement, "access_token", out var token) || token.Length > 16384 ||
                !ReadString(tokenDoc.RootElement, "token_type", out var type) || type != "Bearer")
                return Unavailable("enable-token-format");
            stage = "enable-precheck";
            var before = await LookupAsync(reservation, token, deadline.Token, true, true);
            if (before?.State == ProviderProvisioningState.Unavailable) return before;
            if (before?.State != ProviderProvisioningState.RecipientPasswordObserved ||
                !Guid.TryParseExact(before.Subject, "D", out var actual) || actual != expectedSubject ||
                before.CredentialId != expectedCredential ||
                (before.VerifiedEmail is not null && before.VerifiedEmail != expectedEmail))
                return new(ProviderProvisioningState.Conflict);
            stage = "enable-dispatch";
            using var enable = Request(HttpMethod.Put, "/users/" + expectedSubject.ToString("D"), token);
            enable.Content = new StringContent(JsonSerializer.Serialize(new{enabled=true,email=expectedEmail,emailVerified=true}), Encoding.UTF8, "application/json");
            using var written = await client.SendAsync(enable, deadline.Token);
            if (written.StatusCode != HttpStatusCode.NoContent) return Unavailable(stage, written.StatusCode);
            stage = "enable-readback";
            var after = await LookupAsync(reservation, token, deadline.Token, true, true, true);
            if (after?.State == ProviderProvisioningState.Unavailable) return after;
            if (after?.State != ProviderProvisioningState.EnabledRecipientObserved ||
                !Guid.TryParseExact(after.Subject, "D", out actual) || actual != expectedSubject ||
                after.CredentialId != expectedCredential || after.VerifiedEmail != expectedEmail)
                return new(ProviderProvisioningState.Conflict);
            return after;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unavailable(stage + "-timeout");
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            return Unavailable(stage + (error is JsonException ? "-json" : "-transport"));
        }
    }

    // Only a committed suspension intent can reach this internal adapter.
    // Retry converges on disabled; it never creates, enables or deletes an identity.
    internal async Task<ProviderProvisioningResult> DisableSuspendedRecipientAsync(ProviderEnrollmentReservation reservation,
        Guid expectedSubject, Guid expectedCredential, CancellationToken cancellationToken)
    {
        if (reservation.OrganizationId == Guid.Empty || reservation.RequestId == Guid.Empty ||
            reservation.OwnershipNonce == Guid.Empty || expectedSubject == Guid.Empty || expectedCredential == Guid.Empty)
            return new(ProviderProvisioningState.Conflict);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var stage = "suspend-token";
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, origin + "/realms/business/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api"
            });
            using var response = await client.SendAsync(login, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK) return Unavailable(stage, response.StatusCode);
            using var tokenDoc = await ReadJsonAsync(response, deadline.Token);
            if (!ReadString(tokenDoc.RootElement, "access_token", out var token) || token.Length > 16384 ||
                !ReadString(tokenDoc.RootElement, "token_type", out var type) || type != "Bearer")
                return Unavailable("suspend-token-format");
            stage = "suspend-precheck";
            // A previous dispatch may have committed even if its response was lost.
            // Observe an already disabled exact account without another write.
            var disabled = await LookupAsync(reservation, token, deadline.Token, true, true);
            if (disabled?.State == ProviderProvisioningState.Unavailable) return disabled;
            if (disabled?.State == ProviderProvisioningState.RecipientPasswordObserved &&
                disabled.Subject == expectedSubject.ToString("D") && disabled.CredentialId == expectedCredential)
                return disabled;
            var before = await LookupAsync(reservation, token, deadline.Token, true, true, true);
            if (before?.State == ProviderProvisioningState.Unavailable) return before;
            if (before?.State != ProviderProvisioningState.EnabledRecipientObserved ||
                !Guid.TryParseExact(before.Subject, "D", out var actual) || actual != expectedSubject ||
                before.CredentialId != expectedCredential)
                return new(ProviderProvisioningState.Conflict);
            stage = "suspend-dispatch";
            using var enable = Request(HttpMethod.Put, "/users/" + expectedSubject.ToString("D"), token);
            enable.Content = new StringContent("{\"enabled\":false}", Encoding.UTF8, "application/json");
            using var written = await client.SendAsync(enable, deadline.Token);
            if (written.StatusCode != HttpStatusCode.NoContent) return Unavailable(stage, written.StatusCode);
            stage = "suspend-readback";
            var after = await LookupAsync(reservation, token, deadline.Token, true, true);
            if (after?.State == ProviderProvisioningState.Unavailable) return after;
            if (after?.State != ProviderProvisioningState.RecipientPasswordObserved ||
                !Guid.TryParseExact(after.Subject, "D", out actual) || actual != expectedSubject ||
                after.CredentialId != expectedCredential)
                return new(ProviderProvisioningState.Conflict);
            return after;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unavailable(stage + "-timeout");
        }
        catch (Exception error) when (error is HttpRequestException or IOException or JsonException or InvalidOperationException)
        {
            return Unavailable(stage + (error is JsonException ? "-json" : "-transport"));
        }
    }

    private static ProviderProvisioningResult Unavailable(string stage, HttpStatusCode? status = null) =>
        new(ProviderProvisioningState.Unavailable, DiagnosticStage: stage, HttpStatus: status is null ? null : (int)status.Value);

    private async Task<ProviderProvisioningResult?> LookupAsync(ProviderEnrollmentReservation reservation, string token,
        CancellationToken cancellationToken, bool expectInitialPassword = false, bool expectRecipientPassword = false, bool expectEnabled = false)
    {
        using var search = Request(HttpMethod.Get, "/users?username=" + Uri.EscapeDataString(reservation.Username) +
            "&exact=true&max=2", token);
        using var response = await client.SendAsync(search, cancellationToken);
        if (response.StatusCode != HttpStatusCode.OK) return Unavailable("search", response.StatusCode);
        using var doc = await ReadJsonAsync(response, cancellationToken);
        var users = doc.RootElement;
        if (users.ValueKind != JsonValueKind.Array) return Unavailable("search-format");
        if (users.GetArrayLength() == 0) return null;
        if (users.GetArrayLength() != 1 || !ReadString(users[0], "id", out var id) ||
            !Guid.TryParseExact(id, "D", out var subject) || subject == Guid.Empty)
            return new(ProviderProvisioningState.Conflict);

        // Fetch by verified safe ID, then check exact identity and metadata.
        using var get = Request(HttpMethod.Get, "/users/" + id, token);
        using var found = await client.SendAsync(get, cancellationToken);
        if (found.StatusCode != HttpStatusCode.OK) return Unavailable("read-user", found.StatusCode);
        using var details = await ReadJsonAsync(found, cancellationToken);
        var user = details.RootElement;
        if (!ReadString(user, "id", out var actualId) || actualId != id ||
            !ReadString(user, "username", out var username) || username != reservation.Username ||
            !SingleProperty(user, "enabled", out var enabled) || enabled.ValueKind != (expectEnabled ? JsonValueKind.True : JsonValueKind.False) ||
            !SingleProperty(user, "attributes", out var attributes) ||
            !ExactAttribute(attributes, "platformEnrollmentOwner", reservation.OwnershipNonce.ToString("N")) ||
            !ExactAttribute(attributes, "platformEnrollmentOrganization", reservation.OrganizationId.ToString("N")))
            return new(ProviderProvisioningState.Conflict);
        // Exact email is observed only when independently marked verified.
        // Unverified/malformed profile values cannot satisfy contact binding.
        string? verifiedEmail=null;
        if(SingleProperty(user,"emailVerified",out var emailVerified) && emailVerified.ValueKind==JsonValueKind.True)
        {
            if(!ReadString(user,"email",out var email) || !ValidEmail(email))
                return new(ProviderProvisioningState.Conflict);
            verifiedEmail=email;
        }
        using var credentials = Request(HttpMethod.Get, "/users/" + id + "/credentials", token);
        using var credentialResponse = await client.SendAsync(credentials, cancellationToken);
        if (credentialResponse.StatusCode != HttpStatusCode.OK) return Unavailable("read-credentials", credentialResponse.StatusCode);
        using var credentialDoc = await ReadJsonAsync(credentialResponse, cancellationToken);
        var entries = credentialDoc.RootElement;
        if (entries.ValueKind != JsonValueKind.Array) return new(ProviderProvisioningState.Conflict);
        if (!expectInitialPassword)
            return entries.GetArrayLength() == 0 ? new(ProviderProvisioningState.Disabled, id) : new(ProviderProvisioningState.Conflict);
        if (entries.GetArrayLength() != 1 || !ReadString(entries[0], "type", out var kind) || kind != "password" ||
            !ReadString(entries[0], "id", out var credential) || !Guid.TryParseExact(credential, "D", out var credentialId) ||
            credentialId == Guid.Empty || !SingleProperty(user, "requiredActions", out var actions) ||
            actions.ValueKind != JsonValueKind.Array ||
            actions.EnumerateArray().Any(a => a.ValueKind != JsonValueKind.String) ||
            actions.EnumerateArray().Any(a => a.GetString() == "UPDATE_PASSWORD") == expectRecipientPassword)
            return new(ProviderProvisioningState.Conflict);
        return new(expectEnabled ? ProviderProvisioningState.EnabledRecipientObserved : expectRecipientPassword ? ProviderProvisioningState.RecipientPasswordObserved : ProviderProvisioningState.InitialPasswordObserved, id, CredentialId: credentialId,VerifiedEmail:verifiedEmail);
    }

    private HttpRequestMessage Request(HttpMethod method, string path, string token)
    {
        var request = new HttpRequestMessage(method, origin + "/admin/realms/business" + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        return request;
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentType?.MediaType != "application/json")
            throw new JsonException("Unexpected provider response type.");
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellationToken));
    }

    private static bool SingleProperty(JsonElement obj, string name, out JsonElement value)
    {
        value = default;
        if (obj.ValueKind != JsonValueKind.Object) return false;
        var matches = obj.EnumerateObject().Where(p => p.NameEquals(name)).ToArray();
        if (matches.Length != 1) return false;
        value = matches[0].Value;
        return true;
    }

    private static bool ReadString(JsonElement obj, string name, out string value)
    {
        value = "";
        if (!SingleProperty(obj, name, out var element) || element.ValueKind != JsonValueKind.String) return false;
        value = element.GetString() ?? "";
        return value.Length > 0;
    }

    private static bool ExactAttribute(JsonElement attributes, string name, string expected) =>
        SingleProperty(attributes, name, out var values) && values.ValueKind == JsonValueKind.Array &&
        values.GetArrayLength() == 1 && values[0].ValueKind == JsonValueKind.String &&
        string.Equals(values[0].GetString(), expected, StringComparison.Ordinal);

    private static bool ValidEmail(string? value)=>value is {Length:>=3 and <=254} &&
        !value.Any(c=>char.IsControl(c)||char.IsWhiteSpace(c)) &&
        MailAddress.TryCreate(value,out var address) && address.Address==value && address.DisplayName.Length==0;

    public void Dispose() => client.Dispose();
}
