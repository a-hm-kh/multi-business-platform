using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class AdministratorIdentityProbe
{
    private sealed class UnavailableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromException<HttpResponseMessage>(new HttpRequestException("Disposable introspection transport outage"));
    }
    internal static async Task RunAsync()
    {
        static string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing administrator fixture configuration.");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(Required("PROBE_BUSINESS_AUTHORITY"));
        builder.Services.AddPlatformAdministratorAuthentication(Required("PROBE_ADMIN_AUTHORITY"));
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapGet("/admin-identity", (HttpContext context) =>
        {
            var identity = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User);
            return identity?.Subject == Required("PROBE_ADMIN_SUBJECT") &&
                CustomerBearerAuthentication.GetVerifiedIdentity(context.User) is null
                ? Results.NoContent() : Results.StatusCode(403);
        }).RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapGet("/customer-identity", (HttpContext context) =>
            CustomerBearerAuthentication.GetVerifiedIdentity(context.User) is not null &&
            PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User) is null
                ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        using var provider = ProviderTokenIntrospection.ForAdministrator(Required("PROBE_ADMIN_AUTHORITY"), Required("PROBE_ADMIN_INTROSPECTION_SECRET"));
        using var unavailableProvider = ProviderTokenIntrospection.ForAdministrator(Required("PROBE_ADMIN_AUTHORITY"),
            Required("PROBE_ADMIN_INTROSPECTION_SECRET"), new UnavailableHandler());
        var sessions = new PlatformAdministratorSessions(Required("PROBE_ADMIN_SESSION_CONNECTION"), provider);
        var unavailableSessions = new PlatformAdministratorSessions(Required("PROBE_ADMIN_SESSION_CONNECTION"), unavailableProvider);
        app.MapGet("/admin-provider-state", async (HttpContext context) =>
        {
            var identity = PlatformAdministratorAuthentication.GetVerifiedIdentity(context.User)!;
            var token = AuthenticationHeaderValue.Parse(context.Request.Headers.Authorization.ToString()).Parameter!;
            var state = await provider.CheckAdministratorAsync(token, identity, context.RequestAborted);
            return Results.StatusCode(state == ProviderTokenState.Active ? 204 : state == ProviderTokenState.Inactive ? 403 : 503);
        }).RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapPost("/admin-session-revoke-unavailable", async (HttpContext context) =>
            await unavailableSessions.RevokeAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapGet("/admin-session-unavailable", async (HttpContext context) =>
            await unavailableSessions.ResolveAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapPost("/admin-session-issue-unavailable", async (HttpContext context) =>
            await unavailableSessions.IssueAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapPost("/admin-session-issue", async (HttpContext context) =>
            await sessions.IssueAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapGet("/admin-session", async (HttpContext context) =>
            await sessions.ResolveAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapPost("/admin-session-revoke", async (HttpContext context) =>
            await sessions.RevokeAsync(context, context.RequestAborted) is not null ? Results.NoContent() : Results.StatusCode(403))
            .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        app.MapGet("/unclassified", () => Results.NoContent());
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            async Task Expect(string route, string? token, HttpStatusCode expected, HttpMethod? method = null)
            {
                using var message = new HttpRequestMessage(method ?? HttpMethod.Get, route);
                if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(message);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Admin identity probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            var admin = Required("PROBE_ADMIN_ACCESS");
            var customer = Required("PROBE_CUSTOMER_ACCESS");
            if (Required("PROBE_ADMIN_STAGE") == "reactivated-old")
            {
                await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
                await Expect("/admin-provider-state", admin, HttpStatusCode.NoContent);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                Console.WriteLine("PASS: actual pre-reactivation MFA token is live but cannot issue an unseen local session");
                return;
            }
            if (Required("PROBE_ADMIN_STAGE") == "reactivated-fresh")
            {
                await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
                await Expect("/admin-provider-state", admin, HttpStatusCode.NoContent);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.NoContent, HttpMethod.Post);
                await Expect("/admin-session-issue", admin, HttpStatusCode.NoContent, HttpMethod.Post);
                await Expect("/admin-session", admin, HttpStatusCode.NoContent);
                await Expect("/admin-session-revoke", admin, HttpStatusCode.NoContent, HttpMethod.Post);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                Console.WriteLine("PASS: actual new interactive MFA login after reactivation issued and revoked one local session");
                return;
            }
            if (Required("PROBE_ADMIN_STAGE") is "callback-before" or "callback-after")
            {
                await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
                await Expect("/admin-provider-state", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                if (Required("PROBE_ADMIN_STAGE") == "callback-after")
                    await Expect("/admin-session-revoke", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                Console.WriteLine("PASS: actual administrator provider logout denied access at " + Required("PROBE_ADMIN_STAGE"));
                return;
            }
            if (Required("PROBE_ADMIN_STAGE") == "logged-out")
            {
                await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
                await Expect("/admin-provider-state", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                await Expect("/admin-session-revoke", admin, HttpStatusCode.NoContent, HttpMethod.Post);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
                Console.WriteLine("PASS: actual administrator provider logout denied access before local revocation; local revoke remained available");
                return;
            }
            await Expect("/admin-identity", null, HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
            await Expect("/admin-identity", Required("PROBE_ADMIN_ID"), HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", Required("PROBE_ADMIN_LOW"), HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", customer, HttpStatusCode.Unauthorized);
            await Expect("/customer-identity", customer, HttpStatusCode.NoContent);
            await Expect("/customer-identity", admin, HttpStatusCode.Unauthorized);
            await Expect("/unclassified", customer, HttpStatusCode.Forbidden);
            await Expect("/unclassified", admin, HttpStatusCode.Unauthorized);
            await Expect("/admin-provider-state", admin, HttpStatusCode.NoContent);
            await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
            await Expect("/admin-session-issue-unavailable", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
            await Expect("/admin-session-issue", customer, HttpStatusCode.Unauthorized, HttpMethod.Post);
            await Expect("/admin-session-issue", Required("PROBE_ADMIN_LOW"), HttpStatusCode.Unauthorized, HttpMethod.Post);
            await Expect("/admin-session-issue", admin, HttpStatusCode.NoContent, HttpMethod.Post);
            await Expect("/admin-session-issue", admin, HttpStatusCode.NoContent, HttpMethod.Post);
            await Expect("/admin-session", admin, HttpStatusCode.NoContent);
            await Expect("/admin-session-unavailable", admin, HttpStatusCode.Forbidden);
            await Expect("/admin-session", admin, HttpStatusCode.NoContent);
            if (Required("PROBE_ADMIN_STAGE") == "local-revoke")
            {
                await Expect("/admin-session-revoke-unavailable", admin, HttpStatusCode.NoContent, HttpMethod.Post);
                await Expect("/admin-session", admin, HttpStatusCode.Forbidden);
                await Expect("/admin-session-issue", admin, HttpStatusCode.Forbidden, HttpMethod.Post);
            }
            Console.WriteLine("PASS: actual administrator local session issued and resolved; simulated transport outage denied");
            Console.WriteLine("PASS: actual MFA admin identity accepted; low assurance, ID tokens, cross-realm tokens and unclassified routes denied");
        }
        finally { await app.StopAsync(); }
    }
}
