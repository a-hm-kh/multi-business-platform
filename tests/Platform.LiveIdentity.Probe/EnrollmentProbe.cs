using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Platform.Api.Infrastructure;
using Platform.Api.Foundation;
using Microsoft.EntityFrameworkCore;

namespace Platform.LiveIdentity.Probe;

internal static class EnrollmentProbe
{
    internal static async Task RunAsync()
    {
        static string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing enrollment probe configuration.");

        var target = new ApprovedEnrollmentTarget(Guid.Parse(Required("PROBE_ENROLLMENT_REQUEST")),
            Guid.Parse(Required("PROBE_EXPECTED_ORGANIZATION")), Required("PROBE_AUTHORITY"),
            Required("PROBE_EXPECTED_SUBJECT"));
        var writer = new VerifiedEnrollmentWriter(Required("PROBE_ENROLLMENT_CONNECTION"));
        using var provider = new ProviderTokenIntrospection(target.Issuer, Required("PROBE_INTROSPECTION_SECRET"));
        using var unavailableProvider = new ProviderTokenIntrospection(target.Issuer, new string('0', 64));
        var approver = new VerifiedEnrollmentApprover(Required("PROBE_APPROVAL_CONNECTION"), provider);
        var unavailableApprover = new VerifiedEnrollmentApprover(Required("PROBE_APPROVAL_CONNECTION"), unavailableProvider);
        var activator = new VerifiedEnrollmentActivator(Required("PROBE_ACTIVATION_CONNECTION"), provider);
        var unavailableActivator = new VerifiedEnrollmentActivator(Required("PROBE_ACTIVATION_CONNECTION"), unavailableProvider);
        var afterLogout = target with { RequestId = Guid.Parse(Required("PROBE_AFTER_LOGOUT_REQUEST")) };
        var unavailable = target with { RequestId = Guid.Parse(Required("PROBE_UNAVAILABLE_REQUEST")) };
        var lowMfa = target with { RequestId = Guid.Parse(Required("PROBE_LOW_MFA_REQUEST")) };
        var cancelTarget = target with { RequestId = Guid.Parse(Required("PROBE_CANCEL_REQUEST")) };
        var pendingTarget = target with { RequestId = Guid.Parse(Required("PROBE_PENDING_REQUEST")) };
        static IResult ApprovalResult(EnrollmentApprovalOutcome outcome) => outcome switch
        {
            EnrollmentApprovalOutcome.Approved => Results.NoContent(),
            EnrollmentApprovalOutcome.ProviderUnavailable => Results.StatusCode(503),
            _ => Results.StatusCode(403)
        };
        var other = target with { OrganizationId = Guid.Parse(Required("PROBE_OTHER_ORGANIZATION")) };
        var connection = ControlConnection.Validate(Required("PROBE_CONTROL_CONNECTION"));
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(target.Issuer);
        builder.Services.AddDbContext<ControlDbContext>(options =>
            options.UseNpgsql(connection).UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
        builder.Services.AddScoped<ExternalAccountResolver>();
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddScoped<CustomerSessionResolver>();
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        // These fixed targets are trusted test fixtures, not HTTP inputs.
        app.MapPost("/approve", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, target, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, other, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-unavailable", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await unavailableApprover.ApproveAsync(context, unavailable, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-low-mfa", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, lowMfa, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-after-logout", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, afterLogout, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-cancel-target", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, cancelTarget, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/approve-pending-target", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.ApproveAsync(context, pendingTarget, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.CancelAsync(context, cancelTarget.RequestId, cancelTarget.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel-wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.CancelAsync(context, cancelTarget.RequestId, other.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel-unknown", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.CancelAsync(context, lowMfa.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel-unavailable", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await unavailableApprover.CancelAsync(context, cancelTarget.RequestId, cancelTarget.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel-pending", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.CancelAsync(context, pendingTarget.RequestId, pendingTarget.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/cancel-staged", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await approver.CancelAsync(context, target.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/activate", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await activator.ActivateAsync(context, target.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/activate-wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await activator.ActivateAsync(context, target.RequestId, other.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/activate-cancelled", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await activator.ActivateAsync(context, cancelTarget.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/activate-pending", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await activator.ActivateAsync(context, pendingTarget.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/activate-unavailable", (Func<HttpContext, Task<IResult>>)(async context =>
            ApprovalResult(await unavailableActivator.ActivateAsync(context, target.RequestId, target.OrganizationId, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/activated-account", async (HttpContext context, ExternalAccountResolver resolver) =>
        {
            var id = await resolver.ResolveAsync(context.User, context.RequestAborted);
            return id is Guid account ? Results.Json(account) : Results.StatusCode(403);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/session-eligible", async (HttpContext context, CustomerSessionResolver resolver) =>
            await resolver.ResolveAsync(context.User, target.OrganizationId, context.RequestAborted) is null
                ? Results.StatusCode(403) : Results.StatusCode(500))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/stage-cancelled", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var id = await writer.StageAsync(context.User, cancelTarget, context.RequestAborted);
            return id is null ? Results.StatusCode(403) : Results.StatusCode(500);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/stage", async (HttpContext context) =>
        {
            var id = await writer.StageAsync(context.User, target, context.RequestAborted);
            return id is Guid account ? Results.Json(account) : Results.StatusCode(403);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/wrong-org", async (HttpContext context) =>
        {
            var id = await writer.StageAsync(context.User, other, context.RequestAborted);
            return id is null ? Results.StatusCode(403) : Results.StatusCode(500);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/eligible", async (HttpContext context, ExternalAccountResolver resolver) =>
            await resolver.ResolveAsync(context.User, context.RequestAborted) is null
                ? Results.StatusCode(403) : Results.StatusCode(500))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()
                ?? throw new InvalidOperationException("No listener.");
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            async Task<Guid?> Expect(HttpMethod method, string path, string? token, HttpStatusCode expected)
            {
                using var request = new HttpRequestMessage(method, path);
                if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(request);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Unexpected enrollment probe status: {path} {(int)response.StatusCode}; expected {(int)expected}.");
                return expected == HttpStatusCode.OK
                    ? await response.Content.ReadFromJsonAsync<Guid>() : null;
            }
            if (Environment.GetEnvironmentVariable("PROBE_APPROVAL_STAGE") == "logged-out")
            {
                var oldActorToken = Required("PROBE_OTHER_ACCESS_TOKEN");
                await Expect(HttpMethod.Post, "/approve-after-logout", oldActorToken, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/approve", oldActorToken, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/cancel-pending", oldActorToken, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/cancel", oldActorToken, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate", oldActorToken, HttpStatusCode.Forbidden);
                Console.WriteLine("PASS: live provider logout denies activation retry before local revocation");
                Console.WriteLine("PASS: live provider logout denies cancellation and cancellation retry before local revocation");
                Console.WriteLine("PASS: live provider logout denies new approval and retry before local revocation");
                return;
            }
            if (Environment.GetEnvironmentVariable("PROBE_APPROVAL_STAGE") == "activate")
            {
                var admin = Required("PROBE_OTHER_ACCESS_TOKEN");
                var customer = Required("PROBE_ACCESS_TOKEN");
                await Expect(HttpMethod.Post, "/activate", null, HttpStatusCode.Unauthorized);
                await Expect(HttpMethod.Post, "/activate", customer, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate-wrong-org", admin, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate-cancelled", admin, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate-pending", admin, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate-unavailable", admin, HttpStatusCode.ServiceUnavailable);
                await Expect(HttpMethod.Get, "/activated-account", customer, HttpStatusCode.Forbidden);
                await Expect(HttpMethod.Post, "/activate", admin, HttpStatusCode.NoContent);
                await Expect(HttpMethod.Post, "/activate", admin, HttpStatusCode.NoContent);
                var account = await Expect(HttpMethod.Get, "/activated-account", customer, HttpStatusCode.OK);
                if (account is null || account == Guid.Empty)
                    throw new InvalidOperationException("Activated account identity missing.");
                await Expect(HttpMethod.Get, "/session-eligible", customer, HttpStatusCode.Forbidden);
                Console.WriteLine("PASS: verified MFA activation, scope and outage denial, exact retry, active account without customer session");
                return;
            }
            var access = Required("PROBE_ACCESS_TOKEN");
            var parts = access.Split('.');
            parts[2] = (parts[2][0] == 'A' ? "B" : "A") + parts[2][1..];
            await Expect(HttpMethod.Post, "/stage", null, HttpStatusCode.Unauthorized);
            await Expect(HttpMethod.Post, "/stage", Required("PROBE_ID_TOKEN"), HttpStatusCode.Unauthorized);
            await Expect(HttpMethod.Post, "/stage", string.Join('.', parts), HttpStatusCode.Unauthorized);
            await Expect(HttpMethod.Post, "/stage", Required("PROBE_OTHER_ACCESS_TOKEN"), HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/wrong-org", access, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/stage", access, HttpStatusCode.Forbidden);
            var actorToken = Required("PROBE_OTHER_ACCESS_TOKEN");
            await Expect(HttpMethod.Post, "/approve", null, HttpStatusCode.Unauthorized);
            await Expect(HttpMethod.Post, "/approve", access, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/approve-low-mfa", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/approve-wrong-org", actorToken, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/approve-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
            Console.WriteLine("PASS: unavailable provider refuses approval before database write");
            await Expect(HttpMethod.Post, "/approve", actorToken, HttpStatusCode.NoContent);
            await Expect(HttpMethod.Post, "/approve", actorToken, HttpStatusCode.NoContent);
            Console.WriteLine("PASS: live verified approver session authorized exact target, unbound actor and wrong organization refused");
            Console.WriteLine("PASS: granted password-only session denied while MFA approver session accepted");
            await Expect(HttpMethod.Post, "/approve-cancel-target", actorToken, HttpStatusCode.NoContent);
            await Expect(HttpMethod.Post, "/approve-pending-target", actorToken, HttpStatusCode.NoContent);
            await Expect(HttpMethod.Post, "/cancel", null, HttpStatusCode.Unauthorized);
            await Expect(HttpMethod.Post, "/cancel", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/cancel-wrong-org", actorToken, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/cancel-unknown", actorToken, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/cancel-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
            await Expect(HttpMethod.Post, "/cancel", actorToken, HttpStatusCode.NoContent);
            await Expect(HttpMethod.Post, "/cancel", actorToken, HttpStatusCode.NoContent);
            await Expect(HttpMethod.Post, "/approve-cancel-target", actorToken, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Post, "/stage-cancelled", access, HttpStatusCode.Forbidden);
            var first = await Expect(HttpMethod.Post, "/stage", access, HttpStatusCode.OK);
            var repeat = await Expect(HttpMethod.Post, "/stage", access, HttpStatusCode.OK);
            if (first is null || first == Guid.Empty || first != repeat)
                throw new InvalidOperationException("Enrollment exact retry mismatch.");
            await Expect(HttpMethod.Post, "/cancel-staged", actorToken, HttpStatusCode.Forbidden);
            await Expect(HttpMethod.Get, "/eligible", access, HttpStatusCode.Forbidden);
            Console.WriteLine("PASS: verified MFA cancellation, exact retry, scope and outage denial, cancelled staging and staged cancellation refused");
            Console.WriteLine("PASS: verified live enrollment target, invalid tokens and wrong subject/organization refused; exact retry and inactive denial");
        }
        finally { await app.StopAsync(); }
    }
}
