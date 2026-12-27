using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class InitialContactApprovalProbe
{
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing contact approval fixture configuration.");
        using var reader = new ProviderSecurityContactReader(Required("PROBE_AUTHORITY"), Required("PROBE_CONTACT_READER_SECRET"));
        var authority = Required("PROBE_ADMIN_AUTHORITY");
        using var introspection = ProviderTokenIntrospection.ForAdministrator(authority, Required("PROBE_ADMIN_INTROSPECTION_SECRET"));
        var approval = new VerifiedInitialContactApproval(Required("PROBE_CONTACT_APPROVAL_CONNECTION"), reader, introspection);
        var sessions = new PlatformAdministratorSessions(Required("PROBE_ADMIN_SESSION_CONNECTION"), introspection);
        var candidate = Guid.Parse(Required("PROBE_CONTACT_CANDIDATE"));
        var other = Guid.Parse(Required("PROBE_CONTACT_OTHER_CANDIDATE"));
        var subject = Required("PROBE_APPROVAL_SUBJECT");
        var otherSubject = Required("PROBE_CONTACT_OTHER_SUBJECT");
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        { EnvironmentName = "Development", Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddPlatformAdministratorAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(CredentialSetupOutcome value) => Results.StatusCode(value switch
        { CredentialSetupOutcome.Claimed => 204, CredentialSetupOutcome.Unavailable => 503, _ => 403 });
        void Map(string route, Func<HttpContext, Task<IResult>> handler) =>
            app.MapPost(route, handler).RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
        Map("/session", async context => Results.StatusCode(
            await sessions.IssueAsync(context, context.RequestAborted) is not null ? 204 : 403));
        Map("/approve", async context => Result(await approval.ApproveAsync(context,candidate,subject,context.RequestAborted)));
        Map("/other", async context => Result(await approval.ApproveAsync(context,other,otherSubject,context.RequestAborted)));
        Map("/duplicate", async context => Result(await approval.ApproveAsync(context,Guid.NewGuid(),subject,context.RequestAborted)));
        Map("/unknown", async context => Result(await approval.ApproveAsync(context,Guid.NewGuid(),Guid.NewGuid().ToString("D"),context.RequestAborted)));
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            { BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(40) };
            async Task Expect(string route, string? token, HttpStatusCode expected)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post,route);
                if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer",token);
                using var response = await client.SendAsync(request);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Contact approval probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            var actor = Required("PROBE_APPROVAL_ACTOR");
            var stage = Required("PROBE_APPROVAL_STAGE");
            await Expect("/approve",null,HttpStatusCode.Unauthorized);
            await Expect("/approve",Required("PROBE_APPROVAL_ID_TOKEN"),HttpStatusCode.Unauthorized);
            await Expect("/approve",Required("PROBE_APPROVAL_CUSTOMER"),HttpStatusCode.Unauthorized);
            if (stage == "first")
            {
                await Expect("/approve",actor,HttpStatusCode.Forbidden);
                await Expect("/session",actor,HttpStatusCode.NoContent);
                await Expect("/other",actor,HttpStatusCode.Forbidden);
                await Expect("/unknown",actor,HttpStatusCode.Forbidden);
                await Expect("/approve",actor,HttpStatusCode.NoContent);
                await Expect("/approve",actor,HttpStatusCode.NoContent);
                await Expect("/duplicate",actor,HttpStatusCode.Forbidden);
            }
            else if (stage == "second")
            {
                await Expect("/other",actor,HttpStatusCode.NoContent);
                await Expect("/other",actor,HttpStatusCode.NoContent);
            }
            else throw new InvalidOperationException("Unknown contact approval fixture stage.");
            Console.WriteLine("PASS: initial contact approval " + stage);
        }
        finally { await app.StopAsync(); }
    }
}
