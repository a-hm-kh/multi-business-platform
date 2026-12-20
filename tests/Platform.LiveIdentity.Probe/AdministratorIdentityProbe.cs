using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;

namespace Platform.LiveIdentity.Probe;

internal static class AdministratorIdentityProbe
{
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
        app.MapGet("/unclassified", () => Results.NoContent());
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            async Task Expect(string route, string? token, HttpStatusCode expected)
            {
                using var message = new HttpRequestMessage(HttpMethod.Get, route);
                if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(message);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Admin identity probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            var admin = Required("PROBE_ADMIN_ACCESS");
            var customer = Required("PROBE_CUSTOMER_ACCESS");
            await Expect("/admin-identity", null, HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", admin, HttpStatusCode.NoContent);
            await Expect("/admin-identity", Required("PROBE_ADMIN_ID"), HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", Required("PROBE_ADMIN_LOW"), HttpStatusCode.Unauthorized);
            await Expect("/admin-identity", customer, HttpStatusCode.Unauthorized);
            await Expect("/customer-identity", customer, HttpStatusCode.NoContent);
            await Expect("/customer-identity", admin, HttpStatusCode.Unauthorized);
            await Expect("/unclassified", customer, HttpStatusCode.Forbidden);
            await Expect("/unclassified", admin, HttpStatusCode.Unauthorized);
            Console.WriteLine("PASS: actual MFA admin identity accepted; low assurance, ID tokens, cross-realm tokens and unclassified routes denied");
        }
        finally { await app.StopAsync(); }
    }
}
