using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class RecoveryCompletionProbe
{
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing recovery fixture configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var recovery = Guid.Parse(Required("PROBE_RECOVERY_ID"));
        var organization = Guid.Parse(Required("PROBE_EXPECTED_ORGANIZATION"));
        using var provider = new ProviderRecoveryDispatcher(authority, Required("PROBE_RECOVERY_PROVIDER_SECRET"));
        using var introspection = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"));
        var completion = new VerifiedRecoveryCompletion(Required("PROBE_RECOVERY_COMPLETION_CONNECTION"), provider, introspection);
        var management = new VerifiedAccountManagement(Required("PROBE_ACCOUNT_MANAGEMENT_CONNECTION"), introspection);
        var ownerMode = Required("PROBE_RECOVERY_OWNER") == "1";
        var owner = new VerifiedOwnerSessionIssuer(Required("PROBE_OWNER_CONNECTION"), introspection);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        { EnvironmentName = "Development", Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(CredentialSetupOutcome outcome) => Results.StatusCode(outcome switch
        { CredentialSetupOutcome.Claimed => 204, CredentialSetupOutcome.Unavailable => 503, _ => 403 });
        app.MapPost("/complete", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await completion.CompleteAsync(context, recovery, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/wrong-case", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await completion.CompleteAsync(context, Guid.NewGuid(), context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/issue", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(ownerMode
                ? (await owner.IssueAsync(context, organization, context.RequestAborted)).Outcome
                : (await management.IssueAsync(context, organization, context.RequestAborted)).Outcome)))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/ordinary-issue", (Func<HttpContext, Task<IResult>>)(async context =>
            Result((await management.IssueAsync(context, organization, context.RequestAborted)).Outcome)))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(ownerMode
                ? (await owner.IssueAsync(context, Guid.Parse(Required("PROBE_OTHER_ORGANIZATION")), context.RequestAborted)).Outcome
                : (await management.IssueAsync(context, Guid.Parse(Required("PROBE_OTHER_ORGANIZATION")), context.RequestAborted)).Outcome)))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            { BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(40) };
            async Task<HttpStatusCode> Send(string route, string? token)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, route);
                if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(request);
                return response.StatusCode;
            }
            async Task Expect(string route, string? token, HttpStatusCode expected)
            {
                var status = await Send(route, token);
                if (status != expected)
                    throw new InvalidOperationException($"Recovery probe {route} HTTP {(int)status} expected {(int)expected}");
            }
            var access = Required("PROBE_RECOVERY_ACCESS");
            var stage = Required("PROBE_RECOVERY_STAGE");
            await Expect("/complete", null, HttpStatusCode.Unauthorized);
            await Expect("/complete", Required("PROBE_RECOVERY_ID_TOKEN"), HttpStatusCode.Unauthorized);
            await Expect("/wrong-org", access, HttpStatusCode.Forbidden);
            if (ownerMode) await Expect("/ordinary-issue", access, HttpStatusCode.Forbidden);
            if (stage == "owner-before" && ownerMode)
            {
                await Expect("/issue", access, HttpStatusCode.NoContent);
                await Expect("/issue", access, HttpStatusCode.NoContent);
            }
            else if (stage == "owner-low" && ownerMode)
            {
                await Expect("/complete", access, HttpStatusCode.Forbidden);
                await Expect("/issue", access, HttpStatusCode.Forbidden);
            }
            else if (stage == "pending")
            {
                await Expect("/issue", access, HttpStatusCode.Forbidden);
                // Imported fixture credential metadata may lack a creation
                // timestamp. Either denial or unavailable is fail-closed.
                var status = await Send("/complete", access);
                if (status is not (HttpStatusCode.Forbidden or HttpStatusCode.ServiceUnavailable))
                    throw new InvalidOperationException("Pending recovery accepted unchanged credential.");
            }
            else if (stage == "complete")
            {
                await Expect("/issue", access, HttpStatusCode.Forbidden);
                await Expect("/wrong-case", access, HttpStatusCode.Forbidden);
                await Expect("/complete", access, HttpStatusCode.NoContent);
                await Expect("/complete", access, HttpStatusCode.NoContent);
                await Expect("/issue", access, HttpStatusCode.Forbidden);
            }
            else if (stage == "fresh")
            {
                await Expect("/complete", access, HttpStatusCode.Forbidden);
                await Expect("/issue", access, HttpStatusCode.NoContent);
                await Expect("/issue", access, HttpStatusCode.NoContent);
            }
            else throw new InvalidOperationException("Unknown recovery fixture stage.");
            Console.WriteLine("PASS: recovery completion " + stage);
        }
        finally { await app.StopAsync(); }
    }
}
