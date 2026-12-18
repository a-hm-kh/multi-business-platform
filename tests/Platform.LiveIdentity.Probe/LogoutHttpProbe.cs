using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Logging;
using Platform.Api.Modules.Authentication;

namespace Platform.LiveIdentity.Probe;

// Test-only loopback host. Do not map this route in the deployed API.
internal static class LogoutHttpProbe
{
    internal static async Task RunAsync(ProviderLogoutCallback callback, string token,
        string tampered, string accessToken, string idToken, bool unavailable)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development",
            Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        app.MapPost("/backchannel", async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            return Results.StatusCode(await callback.HandleAsync(context.Request, context.RequestAborted));
        });
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()
                ?? throw new InvalidOperationException("Missing HTTP fixture listener.");
            using var client = new HttpClient(new HttpClientHandler
            {
                UseProxy = false, AllowAutoRedirect = false
            }) { BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(45) };
            async Task Expect(string value, HttpStatusCode expected)
            {
                using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = value });
                using var response = await client.PostAsync("/backchannel", content);
                if (response.StatusCode != expected || (await response.Content.ReadAsByteArrayAsync()).Length != 0 ||
                    response.Headers.CacheControl?.NoStore != true)
                    throw new InvalidOperationException($"Unexpected logout HTTP response: {(int)response.StatusCode}; expected {(int)expected}.");
            }

            // Reject invalid credentials even during a database outage.
            await Expect(tampered, HttpStatusCode.BadRequest);
            await Expect(accessToken, HttpStatusCode.BadRequest);
            await Expect(idToken, HttpStatusCode.BadRequest);
            if (unavailable)
            {
                await Expect(token, HttpStatusCode.ServiceUnavailable);
                Console.WriteLine("PASS: actual logout HTTP request returns 503 during database outage; invalid tokens rejected");
                return;
            }

            // Concurrent HTTP deliveries use independently committed writer transactions.
            await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Expect(token, HttpStatusCode.OK)));
            await Expect(token, HttpStatusCode.OK);
            Console.WriteLine("PASS: actual logout HTTP callback committed concurrent and repeated deliveries before 200 acknowledgement");
        }
        finally
        {
            await app.StopAsync();
        }
    }
}
