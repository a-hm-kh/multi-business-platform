using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

// Disposable HTTP host; deliberately separate from customer authentication
// and from the deployed API. No caller-supplied credential/contact evidence.
internal static class AdministratorRecoveryProbe
{
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing administrator recovery fixture configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var recovery = Guid.Parse(Required("PROBE_RECOVERY_ID"));
        var subject = Required("PROBE_RECOVERY_SUBJECT");
        using var provider = new ProviderRecoveryDispatcher(authority, Required("PROBE_RECOVERY_PROVIDER_SECRET"));
        using var introspection = ProviderTokenIntrospection.ForAdministrator(authority, Required("PROBE_INTROSPECTION_SECRET"));
        var sessions = new PlatformAdministratorSessions(Required("PROBE_ADMIN_SESSION_CONNECTION"), introspection);
        var start = new VerifiedRecoveryStart(Required("PROBE_RECOVERY_START_CONNECTION"), provider, introspection);
        var completion = new VerifiedRecoveryCompletion(Required("PROBE_RECOVERY_COMPLETION_CONNECTION"), provider, introspection);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        { EnvironmentName = "Development", Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddPlatformAdministratorAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(CredentialSetupOutcome outcome) => Results.StatusCode(outcome switch
        { CredentialSetupOutcome.Claimed => 204, CredentialSetupOutcome.Unavailable => 503, _ => 403 });
        void Map(string route, Func<HttpContext, Task<IResult>> handler) =>
            app.MapPost(route, handler).RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        Map("/issue", async context => Results.StatusCode(
            await sessions.IssueAsync(context, context.RequestAborted) is not null ? 204 : 403));
        Map("/resolve", async context => Results.StatusCode(
            await sessions.ResolveAsync(context, context.RequestAborted) is not null ? 204 : 403));
        Map("/start", async context => Result(await start.BeginAsync(context, recovery, subject, context.RequestAborted)));
        Map("/wrong-target", async context => Result(await start.BeginAsync(context, recovery, Guid.NewGuid().ToString("D"), context.RequestAborted)));
        Map("/complete", async context => Result(await completion.CompleteAsync(context, recovery, context.RequestAborted)));
        Map("/wrong-case", async context => Result(await completion.CompleteAsync(context, Guid.NewGuid(), context.RequestAborted)));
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
                    throw new InvalidOperationException($"Admin recovery probe {route} HTTP {(int)status} expected {(int)expected}");
            }
            var access = Required("PROBE_RECOVERY_ACCESS");
            var stage = Required("PROBE_RECOVERY_STAGE");
            await Expect("/complete", null, HttpStatusCode.Unauthorized);
            await Expect("/complete", Required("PROBE_RECOVERY_ID_TOKEN"), HttpStatusCode.Unauthorized);
            if (stage == "start")
            {
                var actor = Required("PROBE_RECOVERY_OPERATOR_ACCESS");
                await Expect("/start", actor, HttpStatusCode.Forbidden); // no local actor session yet
                await Expect("/issue", actor, HttpStatusCode.NoContent);
                await Expect("/issue", access, HttpStatusCode.NoContent);
                await Expect("/resolve", access, HttpStatusCode.NoContent);
                await Expect("/start", access, HttpStatusCode.Forbidden); // self recovery
                await Expect("/wrong-target", actor, HttpStatusCode.Forbidden);
                await Expect("/start", actor, HttpStatusCode.NoContent);
                await Expect("/start", actor, HttpStatusCode.NoContent);
                await Expect("/resolve", actor, HttpStatusCode.NoContent);
                await Expect("/resolve", access, HttpStatusCode.Forbidden);
                await Expect("/issue", access, HttpStatusCode.Forbidden);
            }
            else if (stage == "pending")
            {
                await Expect("/issue", access, HttpStatusCode.Forbidden);
                await Expect("/resolve", access, HttpStatusCode.Forbidden);
                var status = await Send("/complete", access);
                if (status is not (HttpStatusCode.Forbidden or HttpStatusCode.ServiceUnavailable))
                    throw new InvalidOperationException("Pending administrator recovery accepted unchanged credential.");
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
                await Expect("/resolve", access, HttpStatusCode.NoContent);
            }
            else throw new InvalidOperationException("Unknown administrator recovery fixture stage.");
            Console.WriteLine("PASS: administrator recovery " + stage);
        }
        finally { await app.StopAsync(); }
    }
}
