using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Logging;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Platform.Api.Infrastructure;
using Platform.Api.Foundation;
using Microsoft.EntityFrameworkCore;

if (args is ["abandoned-reservation"])
{
    string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing abandoned reservation fixture configuration.");
    using var provider = new ProviderEnrollmentProvisioner(Required("PROBE_AUTHORITY"), Required("PROBE_PROVISIONING_SECRET"));
    var worker = new AbandonedReservationObserver(Required("PROBE_ABANDONED_CONNECTION"), provider);
    Console.WriteLine(await worker.RunOnceAsync(CancellationToken.None));
    return;
}

if (args is ["admin-reconciliation"])
{
    string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing admin reconciliation fixture configuration.");
    using var provider = new AdministratorProviderSessionTerminator(Required("PROBE_AUTHORITY"), Required("PROBE_ADMIN_RECONCILIATION_SECRET"));
    var worker = new AdministratorRevocationWorker(Required("PROBE_ADMIN_RECONCILIATION_CONNECTION"), provider);
    var outcome = await worker.RunOnceAsync(CancellationToken.None);
    Console.WriteLine(outcome);
    if (outcome == AdministratorRevocationWorkOutcome.Pending) Console.Error.WriteLine("ADMIN_RECONCILIATION_STAGE:" + worker.LastOutcome);
    return;
}

if (args is ["administrator-recovery"])
{
    await Platform.LiveIdentity.Probe.AdministratorRecoveryProbe.RunAsync();
    return;
}

if (args is ["recovery-completion"])
{
    await Platform.LiveIdentity.Probe.RecoveryCompletionProbe.RunAsync();
    return;
}

if (args is ["recovery-dispatch"])
{
    string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing recovery fixture configuration.");
    using var provider = new ProviderRecoveryDispatcher(Required("PROBE_AUTHORITY"), Required("PROBE_RECOVERY_PROVIDER_SECRET"));
    var worker = new IdentityRecoveryDispatchWorker(Required("PROBE_RECOVERY_DISPATCH_CONNECTION"), provider);
    Console.WriteLine(await worker.RunOnceAsync(Guid.Parse(Required("PROBE_RECOVERY_ID")), CancellationToken.None));
    return;
}

if (args is ["initial-contact-approval"])
{
    await Platform.LiveIdentity.Probe.InitialContactApprovalProbe.RunAsync();
    return;
}

if (args is ["initial-contact-proof"])
{
    await Platform.LiveIdentity.Probe.InitialContactProofProbe.RunAsync();
    return;
}

if (args is ["provider-security-event"])
{
    string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing security event fixture configuration.");
    using var provider = new ProviderSecurityEventReader(Required("PROBE_AUTHORITY"),
        Required("PROBE_SECURITY_EVENT_REALM"), Required("PROBE_SECURITY_EVENT_SECRET"));
    var worker = new ProviderSecurityEventIngestor(Required("PROBE_SECURITY_EVENT_CONNECTION"), provider);
    var result = await worker.RunOnceAsync(CancellationToken.None);
    Console.WriteLine($"{result.Outcome}|{result.Acknowledged}|{result.Unresolved}");
    return;
}

if (args is ["security-notification"])
{
    string Required(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException("Missing notification fixture configuration.");
    var mail = new SecurityMailTransport("127.0.0.1", int.Parse(Required("PROBE_MAIL_PORT")),
        "security@example.invalid", null, null, disposableLoopback: true);
    var worker = new IdentityNotificationWorker(Required("PROBE_NOTIFICATION_CONNECTION"), mail);
    Console.WriteLine(await worker.RunOnceAsync(CancellationToken.None));
    return;
}

if (args is ["native-refresh"])
{
    await Platform.LiveIdentity.Probe.NativeRefreshProbe.RunAsync();
    return;
}

if (args is ["owner-identity"])
{
    await Platform.LiveIdentity.Probe.OwnerIdentityProbe.RunAsync();
    return;
}

if (args is ["administrator-identity"])
{
    await Platform.LiveIdentity.Probe.AdministratorIdentityProbe.RunAsync();
    return;
}

if (args is ["provision-coordinator"])
{
    await Platform.LiveIdentity.Probe.ProvisioningCoordinatorProbe.RunAsync();
    return;
}

if (args is ["provision-enrollment"])
{
    await Platform.LiveIdentity.Probe.ProviderProvisioningProbe.RunAsync();
    return;
}

if (args is ["enrollment"])
{
    await Platform.LiveIdentity.Probe.EnrollmentProbe.RunAsync();
    return;
}

if (args is ["backup-encrypt"] or ["backup-decrypt"])
{
    await Platform.LiveIdentity.Probe.BackupEnvelopeProbe.RunAsync(args[0] == "backup-encrypt");
    return;
}

if (args is ["administrator-logout"] or ["administrator-logout-unavailable"])
{
    await Platform.LiveIdentity.Probe.LogoutProbe.RunAsync(args[0] == "administrator-logout-unavailable", administrator: true);
    return;
}

if (args is ["logout"] or ["logout-unavailable"])
{
    await Platform.LiveIdentity.Probe.LogoutProbe.RunAsync(args[0] == "logout-unavailable");
    return;
}

// Executable integration probe only. Not a production API or a user-facing endpoint.
// No static signing keys: use the same authentication middleware as the real API.
var authority = Environment.GetEnvironmentVariable("PROBE_AUTHORITY")
    ?? throw new InvalidOperationException("Missing probe authority.");
var accessToken = Environment.GetEnvironmentVariable("PROBE_ACCESS_TOKEN")
    ?? throw new InvalidOperationException("Missing access token.");
var idToken = Environment.GetEnvironmentVariable("PROBE_ID_TOKEN")
    ?? throw new InvalidOperationException("Missing ID token.");
var expectedSubject = Environment.GetEnvironmentVariable("PROBE_EXPECTED_SUBJECT")
    ?? throw new InvalidOperationException("Missing subject.");
var connection = ControlConnection.Validate(Environment.GetEnvironmentVariable("PROBE_CONTROL_CONNECTION"));
Guid RequiredId(string name) => Guid.Parse(Environment.GetEnvironmentVariable(name)
    ?? throw new InvalidOperationException("Missing fixture identifier."));
var expectedAccount = RequiredId("PROBE_EXPECTED_ACCOUNT");
var expectedOrganization = RequiredId("PROBE_EXPECTED_ORGANIZATION");
var expectedSession = RequiredId("PROBE_EXPECTED_SESSION");
var otherOrganization = RequiredId("PROBE_OTHER_ORGANIZATION");
var stage = Environment.GetEnvironmentVariable("PROBE_SESSION_STAGE");
if (stage is not ("unbound" or "active" or "revoked" or "suspended"))
    throw new InvalidOperationException("Unexpected fixture stage.");
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    EnvironmentName = "Development",
    Args = Array.Empty<string>()
});
builder.Logging.ClearProviders(); // Do not emit token or request information.
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Services.AddCustomerBearerAuthentication(authority);
builder.Services.AddDbContext<ControlDbContext>(options =>
    options.UseNpgsql(connection).UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<ExternalAccountResolver>();
builder.Services.AddScoped<CustomerSessionResolver>();
await using var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/identity-probe", (HttpContext context) =>
{
    var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
    return identity is not null && identity.Issuer == authority &&
           identity.Subject == expectedSubject && !string.IsNullOrWhiteSpace(identity.ProviderSessionId) &&
           context.User.Claims.All(c => c.Type is "iss" or "sub" or "sid" or "auth_time")
        ? Results.NoContent() : Results.StatusCode(500);
}).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
// Test-only endpoints. The deployed Platform.Api never maps these routes.
app.MapGet("/account-probe", async (HttpContext context, ExternalAccountResolver resolver) =>
{
    var account = await resolver.ResolveAsync(context.User, context.RequestAborted);
    if (account is null) return Results.StatusCode(403);
    return account == expectedAccount ? Results.NoContent() : Results.StatusCode(500);
}).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
app.MapGet("/session-probe/{organizationId:guid}", async (
    Guid organizationId, HttpContext context, CustomerSessionResolver resolver) =>
{
    var resolved = await resolver.ResolveAsync(context.User, organizationId, context.RequestAborted);
    if (resolved is null) return Results.StatusCode(403);
    return resolved == new ResolvedCustomerSession(expectedAccount, expectedSession, expectedOrganization)
        ? Results.NoContent() : Results.StatusCode(500);
}).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
// Optional test-only protected operation: current local eligibility AND current
// provider state are required. Provider failure cannot authorize an operation.
var introspectionSecret = Environment.GetEnvironmentVariable("PROBE_INTROSPECTION_SECRET");
var introspectionExpected = Environment.GetEnvironmentVariable("PROBE_INTROSPECTION_EXPECTED");
using var introspection = introspectionSecret is null ? null : new ProviderTokenIntrospection(authority, introspectionSecret);
if (introspection is not null)
{
    app.MapGet("/provider-aware-probe/{organizationId:guid}", async (
        Guid organizationId, HttpContext context, CustomerSessionResolver resolver) =>
    {
        if (await resolver.ResolveAsync(context.User, organizationId, context.RequestAborted) is null)
            return Results.StatusCode(403);
        var verified = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
        if (verified is null ||
            !AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrEmpty(header.Parameter))
            return Results.Unauthorized();
        var providerState = await introspection.CheckAsync(header.Parameter, verified, context.RequestAborted);
        return Results.StatusCode(providerState switch
        {
            ProviderTokenState.Active => 204,
            ProviderTokenState.Inactive => 403,
            _ => 503
        });
    }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
}
app.MapGet("/business-probe", () => Results.NoContent()).RequireAuthorization();
await app.StartAsync();
try
{
    var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()
        ?? throw new InvalidOperationException("No listener.");
    using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
    {
        BaseAddress = new Uri(addresses.Addresses.Single()),
        Timeout = TimeSpan.FromSeconds(30)
    };
    async Task Expect(string path, string? token, HttpStatusCode expected)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await client.SendAsync(request);
        if (response.StatusCode != expected)
            throw new InvalidOperationException($"Unexpected probe status: {(int)response.StatusCode}; expected {(int)expected}.");
    }

    await Expect("/identity-probe", accessToken, HttpStatusCode.NoContent);
    await Expect("/identity-probe", idToken, HttpStatusCode.Unauthorized);
    var parts = accessToken.Split('.');
    parts[2] = (parts[2][0] == 'A' ? "B" : "A") + parts[2][1..];
    await Expect("/identity-probe", string.Join('.', parts), HttpStatusCode.Unauthorized);
    await Expect("/identity-probe", null, HttpStatusCode.Unauthorized);
    await Expect("/business-probe", accessToken, HttpStatusCode.Forbidden);
    Console.WriteLine("PASS: live Keycloak access token, discovery/JWKS, ID token and tampering rejection, business access denied");
    var sessionPath = $"/session-probe/{expectedOrganization}";
    await Expect("/account-probe", accessToken,
        stage is "unbound" or "suspended" ? HttpStatusCode.Forbidden : HttpStatusCode.NoContent);
    await Expect(sessionPath, accessToken,
        stage == "active" ? HttpStatusCode.NoContent : HttpStatusCode.Forbidden);
    await Expect($"/session-probe/{otherOrganization}", accessToken, HttpStatusCode.Forbidden);
    await Expect(sessionPath, idToken, HttpStatusCode.Unauthorized);
    await Expect(sessionPath, null, HttpStatusCode.Unauthorized);
    await Expect(sessionPath, string.Join('.', parts), HttpStatusCode.Unauthorized);
    Console.WriteLine($"PASS: live token internal account and session eligibility ({stage}); wrong organization and invalid tokens denied");
    if (introspection is not null)
    {
        var path = $"/provider-aware-probe/{expectedOrganization}";
        var expected = introspectionExpected switch
        {
            "active" => HttpStatusCode.NoContent,
            "inactive" or "local-denied" => HttpStatusCode.Forbidden,
            "unavailable" => HttpStatusCode.ServiceUnavailable,
            _ => throw new InvalidOperationException("Unexpected provider-aware fixture state.")
        };
        await Expect(path, accessToken, expected);
        await Expect($"/provider-aware-probe/{otherOrganization}", accessToken, HttpStatusCode.Forbidden);
        await Expect(path, idToken, HttpStatusCode.Unauthorized);
        await Expect(path, null, HttpStatusCode.Unauthorized);
        await Expect(path, string.Join('.', parts), HttpStatusCode.Unauthorized);
        Console.WriteLine($"PASS: provider-aware session gate ({introspectionExpected})");
    }
}
finally
{
    await app.StopAsync();
}
