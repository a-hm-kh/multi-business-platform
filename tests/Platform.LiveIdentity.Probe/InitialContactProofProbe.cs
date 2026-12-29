using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

// Test host only. Codes enter the process through stdin and the actual
// confirmation HTTP body, never argv/env/logs. No candidate creation route.
internal static class InitialContactProofProbe
{
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing contact proof fixture configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var candidate = Guid.Parse(Required("PROBE_CONTACT_CANDIDATE"));
        var otherCandidate = Guid.Parse(Required("PROBE_CONTACT_OTHER_CANDIDATE"));
        using var provider = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"));
        var mail = new SecurityMailTransport("127.0.0.1", int.Parse(Required("PROBE_MAIL_PORT")),
            "security@example.invalid", null, null, disposableLoopback: true);
        var proof = new VerifiedInitialSecurityContact(Required("PROBE_CONTACT_CONNECTION"), provider, mail);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        { EnvironmentName = "Development", Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(CredentialSetupOutcome value) => Results.StatusCode(value switch
        { CredentialSetupOutcome.Issued or CredentialSetupOutcome.Claimed => 204,
          CredentialSetupOutcome.Unavailable => 503, _ => 403 });
        void MapIssue(string route, Guid id) =>
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                Result(await proof.IssueAsync(context, id, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        MapIssue("/issue", candidate);
        MapIssue("/issue-other", otherCandidate);
        app.MapPost("/confirm", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            if (context.Request.ContentLength != 32) return Results.BadRequest();
            // Own a temporary mutable buffer, then clear it after constructing
            // the ticket used by the adapter.
            var bytes = new byte[32];
            try
            {
                await context.Request.Body.ReadExactlyAsync(bytes, context.RequestAborted);
                using var ticket = new CredentialSetupTicket(bytes);
                return Result(await proof.ConfirmAsync(context, candidate, ticket, context.RequestAborted));
            }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            { BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(40) };
            async Task Expect(string route, string? token, HttpStatusCode expected, byte[]? body = null)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, route);
                if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                if (body is not null) request.Content = new ByteArrayContent(body);
                using var response = await client.SendAsync(request);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Contact proof probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            var access = Required("PROBE_CONTACT_ACCESS");
            var peer = Required("PROBE_CONTACT_PEER");
            var other = Required("PROBE_CONTACT_OTHER");
            var stage = Required("PROBE_CONTACT_STAGE");
            if (stage == "issue")
            {
                await Expect("/issue", null, HttpStatusCode.Unauthorized);
                await Expect("/issue", Required("PROBE_CONTACT_ID_TOKEN"), HttpStatusCode.Unauthorized);
                await Expect("/issue", other, HttpStatusCode.Forbidden);
                await Expect("/issue-other", access, HttpStatusCode.Forbidden);
                await Expect("/confirm", access, HttpStatusCode.Forbidden, new byte[32]);
                await Expect("/issue", access, HttpStatusCode.NoContent);
                await Expect("/issue", access, HttpStatusCode.Forbidden);
                await Expect("/issue", peer, HttpStatusCode.Forbidden);
            }
            else if (stage == "confirm")
            {
                var line = await Console.In.ReadLineAsync();
                if (line is null || line.Length != 64) throw new InvalidOperationException("Invalid fixture code length.");
                var bytes = Convert.FromHexString(line);
                try
                {
                    var wrong = (byte[])bytes.Clone();
                    wrong[0] ^= 1;
                    try { await Expect("/confirm", access, HttpStatusCode.Forbidden, wrong); }
                    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(wrong); }
                    await Expect("/confirm", peer, HttpStatusCode.Forbidden, bytes);
                    await Expect("/confirm", other, HttpStatusCode.Forbidden, bytes);
                    await Expect("/confirm", access, HttpStatusCode.NoContent, bytes);
                    await Expect("/confirm", access, HttpStatusCode.Forbidden, bytes);
                    await Expect("/issue", access, HttpStatusCode.Forbidden);
                }
                finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
            }
            else if (stage == "refused")
            {
                await Expect("/issue-other", other, HttpStatusCode.ServiceUnavailable);
                await Expect("/issue-other", other, HttpStatusCode.Forbidden);
            }
            else throw new InvalidOperationException("Unknown contact proof fixture stage.");
            Console.WriteLine("PASS: initial contact proof " + stage);
        }
        finally { await app.StopAsync(); }
    }
}
