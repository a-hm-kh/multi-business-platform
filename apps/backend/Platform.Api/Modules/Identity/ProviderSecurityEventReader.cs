using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace Platform.Api.Modules.Identity;

internal sealed record ProviderSecurityEvent(string Id, string Subject, string Kind, DateTimeOffset OccurredAt);
internal enum SecurityEventReadOutcome { Observed, Pending, Overflow }
internal sealed record SecurityEventRead(SecurityEventReadOutcome Outcome, IReadOnlyList<ProviderSecurityEvent> Events);

// Bounded read-only development adapter. The configured realm ID is obtained
// from trusted provider configuration, not inferred from a user event.
// No cursor advancement, deletion, mutation or claim of complete history.
internal sealed class ProviderSecurityEventReader : IDisposable
{
    internal const string ClientId = "platform-security-event-reader";
    internal const int PageSize = 100;
    internal const int MaxPages = 5;
    internal const int BatchLimit = PageSize * MaxPages;
    internal string Authority { get; }
    private readonly string realmId;
    private readonly string endpoint;
    private readonly bool administrativeEvents;
    private readonly HttpClient http;
    private readonly AuthenticationHeaderValue authorization;
    private readonly TimeProvider clock;

    internal ProviderSecurityEventReader(string authority, string configuredRealmId, string secret,
        HttpMessageHandler? testHandler = null, TimeProvider? clock = null, bool administrativeEvents = false)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) || uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath is not ("/realms/business" or "/realms/platform-admin") ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 || authority.EndsWith('/') ||
            !SafeId(configuredRealmId) || secret.Length is < 32 or > 512 ||
            secret.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Invalid development security event reader configuration.");
        Authority = authority;
        realmId = configuredRealmId;
        this.administrativeEvents = administrativeEvents;
        endpoint = uri.GetLeftPart(UriPartial.Authority) + "/admin" + uri.AbsolutePath +
            (administrativeEvents
                ? "/admin-events?resourceTypes=USER&operationTypes=UPDATE&operationTypes=ACTION&operationTypes=DELETE"
                : "/events?type=UPDATE_PASSWORD&type=UPDATE_EMAIL");
        authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId + ":" + secret)));
        http = new HttpClient(testHandler ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false })
        { Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 1024 * 1024 };
        this.clock = clock ?? TimeProvider.System;
    }

    private static SecurityEventRead Pending() => new(SecurityEventReadOutcome.Pending, []);

    internal async Task<SecurityEventRead> ReadAsync(CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var login = new HttpRequestMessage(HttpMethod.Post, Authority + "/protocol/openid-connect/token");
            login.Headers.Authorization = authorization;
            login.Content = new FormUrlEncodedContent(new Dictionary<string,string>
            { ["grant_type"] = "client_credentials", ["scope"] = "kc-admin-api" });
            using var response = await http.SendAsync(login, timeout.Token);
            if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != "application/json") return Pending();
            using var token = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
            if (!Text(token.RootElement,"access_token",out var bearer) || bearer.Length > 16384 ||
                !Text(token.RootElement,"token_type",out var type) || type != "Bearer") return Pending();
            var found = new Dictionary<string,ProviderSecurityEvent>(StringComparer.Ordinal);
            ProviderSecurityEvent? boundary = null;
            for (var page = 0; page < MaxPages; page++)
            {
                // Request one extra row and overlap that row with the next
                // page. Offset paging is not a snapshot: reject detectable
                // movement, truncation or inconsistency; never advance a
                // watermark or assert completeness even after matching edges.
                var offset = (page * PageSize).ToString(System.Globalization.CultureInfo.InvariantCulture);
                using var request = new HttpRequestMessage(HttpMethod.Get,endpoint + "&first=" + offset + "&max=101");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer",bearer);
                request.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
                using var result = await http.SendAsync(request,timeout.Token);
                if (result.StatusCode != HttpStatusCode.OK || result.Content.Headers.ContentType?.MediaType != "application/json") return Pending();
                using var events = JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(timeout.Token));
                if (events.RootElement.ValueKind != JsonValueKind.Array) return Pending();
                var length = events.RootElement.GetArrayLength();
                if (length > PageSize + 1) return new(SecurityEventReadOutcome.Overflow, []);
                if (boundary is not null && length == 0) return Pending();
                var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
                var index = 0;
                ProviderSecurityEvent? last = null;
                foreach (var item in events.RootElement.EnumerateArray())
                {
                    if (!Text(item,"realmId",out var realm) || realm != realmId ||
                        !Text(item,"id",out var id) || !SafeId(id) ||
                        !Single(item,"time",out var time) || time.ValueKind != JsonValueKind.Number ||
                        !time.TryGetInt64(out var millis) || millis <= 0 || millis > now ||
                        !AbsentOrNull(item,"error")) return Pending();
                    string subject;
                    string? kind;
                    if (administrativeEvents)
                    {
                        if (!Guid.TryParseExact(id,"D",out var eventId) || eventId==Guid.Empty ||
                            !Text(item,"resourceType",out var resource) || resource!="USER" ||
                            !Text(item,"operationType",out var operation) || operation is not ("UPDATE" or "ACTION" or "DELETE") ||
                            !Text(item,"resourcePath",out var path)) return Pending();
                        var segments=path.Split('/');
                        if (segments.Length<2 || segments[0]!="users" ||
                            segments.Any(s=>string.IsNullOrEmpty(s) || s is "." or ".." || s.Contains('%') || s.Contains('?') || s.Contains('#')))
                            return Pending();
                        subject=segments[1];
                        // An administrative profile UPDATE does not prove which field changed.
                        kind=segments.Length==3 && segments[2]=="reset-password"
                            ? "password_changed" : "provider_account_changed";
                        id="admin-"+id;
                    }
                    else
                    {
                        if (!Text(item,"userId",out subject) || !Text(item,"type",out var eventType) ||
                            id.StartsWith("admin-",StringComparison.Ordinal)) return Pending();
                        kind=eventType switch
                        { "UPDATE_PASSWORD"=>"password_changed", "UPDATE_EMAIL"=>"recovery_contact_changed", _=>null };
                    }
                    if (kind is null || !Guid.TryParseExact(subject,"D",out var uid) || uid==Guid.Empty) return Pending();
                    var evidence = new ProviderSecurityEvent(id,subject,kind,DateTimeOffset.FromUnixTimeMilliseconds(millis));
                    if (index == 0 && boundary is not null && evidence != boundary) return Pending();
                    // Across a paged response, the only permitted repeated
                    // ID is the exact overlap. Preserve single-response exact
                    // deduplication but reject duplicate positions in full pages.
                    if (found.TryGetValue(id,out var prior) &&
                        (prior != evidence || ((page > 0 || length > PageSize) && !(index == 0 && evidence == boundary))))
                        return Pending();
                    found[id] = evidence;
                    last = evidence;
                    index++;
                }
                if (length <= PageSize)
                {
                    // No raw event details, IP addresses, emails or tokens
                    // retained. A short page is only a bounded observation.
                    return new(SecurityEventReadOutcome.Observed,found.Values.OrderBy(e => e.OccurredAt)
                        .ThenBy(e => e.Id,StringComparer.Ordinal).ToArray());
                }
                if (page == MaxPages - 1) return new(SecurityEventReadOutcome.Overflow, []);
                boundary = last;
            }
            return new(SecurityEventReadOutcome.Overflow, []);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or OperationCanceledException or InvalidOperationException or ArgumentException)
        { return Pending(); }
    }
    private static bool SafeId(string s) => s.Length is >= 1 and <= 512 &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    private static bool Single(JsonElement obj,string name,out JsonElement value)
    {
        value=default;
        if (obj.ValueKind != JsonValueKind.Object) return false;
        var found=obj.EnumerateObject().Where(p=>p.NameEquals(name)).ToArray();
        if (found.Length != 1) return false;
        value=found[0].Value;
        return true;
    }
    private static bool AbsentOrNull(JsonElement obj,string name)
    {
        if (obj.ValueKind != JsonValueKind.Object) return false;
        var found=obj.EnumerateObject().Where(p=>p.NameEquals(name)).ToArray();
        return found.Length == 0 || (found.Length == 1 && found[0].Value.ValueKind == JsonValueKind.Null);
    }
    private static bool Text(JsonElement obj,string name,out string value)
    {
        value=Single(obj,name,out var item) && item.ValueKind==JsonValueKind.String ? item.GetString() ?? "" : "";
        return !string.IsNullOrWhiteSpace(value);
    }
    public void Dispose()=>http.Dispose();
}
