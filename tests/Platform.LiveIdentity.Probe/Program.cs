using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Logging;
using Platform.Api.Modules.Authentication;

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
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    EnvironmentName = "Development",
    Args = Array.Empty<string>()
});
builder.Logging.ClearProviders(); // Do not emit token or request information.
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Services.AddCustomerBearerAuthentication(authority);
await using var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/identity-probe", (HttpContext context) =>
{
    var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
    return identity is not null && identity.Issuer == authority &&
           identity.Subject == expectedSubject && !string.IsNullOrWhiteSpace(identity.ProviderSessionId) &&
           context.User.Claims.All(c => c.Type is "iss" or "sub" or "sid")
        ? Results.NoContent() : Results.StatusCode(500);
}).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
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
}
finally
{
    await app.StopAsync();
}
