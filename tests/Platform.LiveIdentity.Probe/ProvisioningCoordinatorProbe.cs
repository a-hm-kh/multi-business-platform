using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class ProvisioningCoordinatorProbe
{
    internal static async Task RunAsync()
    {
        static string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing coordinator probe configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var organization = Guid.Parse(Required("PROBE_EXPECTED_ORGANIZATION"));
        var other = Guid.Parse(Required("PROBE_OTHER_ORGANIZATION"));
        var requestId = Guid.Parse(Required("PROBE_RESERVATION_REQUEST"));
        var connection = Required("PROBE_RESERVATION_CONNECTION");
        var actorToken = Required("PROBE_ACCESS_TOKEN");
        using var provider = new ProviderEnrollmentProvisioner(authority, Required("PROBE_PROVISIONING_SECRET"));
        using var unavailable = new ProviderEnrollmentProvisioner(authority, new string('0',64));
        using var introspection = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"));
        var coordinator = new VerifiedProvisioningCoordinator(connection, introspection, provider);
        var unavailableCoordinator = new VerifiedProvisioningCoordinator(connection, introspection, unavailable);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(EnrollmentProvisioningResult result) => result.Outcome switch
        {
            EnrollmentProvisioningOutcome.Bound => Results.NoContent(),
            EnrollmentProvisioningOutcome.Unavailable => Results.StatusCode(503),
            EnrollmentProvisioningOutcome.Conflict => Results.StatusCode(409),
            _ => Results.StatusCode(403)
        };
        app.MapPost("/provision", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, requestId, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, requestId, other, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/unavailable", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await unavailableCoordinator.ProvisionAsync(context, requestId, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/new", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, Guid.Parse(Required("PROBE_DENIED_REQUEST")), organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        // Fixture-only interruption at the committed external-write boundary.
        // Never install this route in the application or return the nonce.
        app.MapPost("/interrupt", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var (outcome, reservation) = await coordinator.ReserveAsync(context, requestId, organization, context.RequestAborted);
            if (reservation is null) return Result(new(outcome));
            var created = await provider.CreateDisabledAsync(reservation, context.RequestAborted);
            return created.State == ProviderProvisioningState.Disabled && created.Subject is not null
                ? Results.NoContent() : Results.StatusCode(503);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()
                ?? throw new InvalidOperationException("Missing probe listener.");
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(60)
            };
            async Task Expect(string route, string? token, HttpStatusCode expected)
            {
                using var message = new HttpRequestMessage(HttpMethod.Post, route);
                if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(message);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Coordinator probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            switch (Required("PROBE_COORDINATOR_STAGE"))
            {
                case "interrupt":
                    await Expect("/provision", null, HttpStatusCode.Unauthorized);
                    await Expect("/provision", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/interrupt", actorToken, HttpStatusCode.NoContent);
                    Console.WriteLine("PASS: verified reservation committed before disabled provider creation; interrupted before binding");
                    break;
                case "resume":
                    await Expect("/provision", actorToken, HttpStatusCode.NoContent);
                    await Expect("/provision", actorToken, HttpStatusCode.NoContent);
                    Console.WriteLine("PASS: resumed verified provisioning and exact binding retry");
                    break;
                case "logged-out":
                    await Expect("/provision", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/new", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: actual provider logout denies reservation retry and new request");
                    break;
                default: throw new InvalidOperationException("Unknown coordinator stage.");
            }
        }
        finally { await app.StopAsync(); }
    }
}
