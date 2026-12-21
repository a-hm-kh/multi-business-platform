using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.EntityFrameworkCore;
using Platform.Api.Foundation;
using Platform.Api.Infrastructure;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class OwnerIdentityProbe
{
    private sealed class UnavailableHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromException<HttpResponseMessage>(new HttpRequestException("Disposable introspection transport outage"));
    }

    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing owner fixture configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var org = Guid.Parse(Required("PROBE_EXPECTED_ORGANIZATION"));
        var other = Guid.Parse(Required("PROBE_OTHER_ORGANIZATION"));
        var account = Guid.Parse(Required("PROBE_EXPECTED_ACCOUNT"));
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(authority);
        builder.Services.AddDbContext<ControlDbContext>(options => options
            .UseNpgsql(ControlConnection.Validate(Required("PROBE_CONTROL_CONNECTION")))
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddScoped<CustomerSessionResolver>();
        using var provider = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"));
        using var unavailableProvider = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"), new UnavailableHandler());
        var issuer = new VerifiedOwnerSessionIssuer(Required("PROBE_OWNER_CONNECTION"), provider);
        var unavailableIssuer = new VerifiedOwnerSessionIssuer(Required("PROBE_OWNER_CONNECTION"), unavailableProvider);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        async Task<IResult> Issue(HttpContext context, Guid organization, VerifiedOwnerSessionIssuer writer)
        {
            var result = await writer.IssueAsync(context, organization, context.RequestAborted);
            return result.Outcome == CredentialSetupOutcome.Claimed && result.SessionId is { } id
                ? Results.Json(id) : Results.StatusCode(result.Outcome == CredentialSetupOutcome.Unavailable ? 503 : 403);
        }
        app.MapPost("/owner-issue/{organization:guid}", (HttpContext context, Guid organization) =>
            Issue(context, organization, issuer)).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/owner-unavailable/{organization:guid}", (HttpContext context, Guid organization) =>
            Issue(context, organization, unavailableIssuer)).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/local-session/{organization:guid}", async (HttpContext context, Guid organization, CustomerSessionResolver resolver) =>
        {
            var result = await resolver.ResolveAsync(context.User, organization, context.RequestAborted);
            return result is not null && result.AccountId == account && result.OrganizationId == org
                ? Results.Json(result.SessionId) : Results.StatusCode(403);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        // Local eligibility alone is insufficient during delayed provider logout.
        app.MapGet("/owner-protected/{organization:guid}", async (HttpContext context, Guid organization, CustomerSessionResolver resolver) =>
        {
            var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
            if (identity is null || !CustomerBearerAuthentication.HasOwnerMfa(context.User, DateTimeOffset.UtcNow) ||
                await resolver.ResolveAsync(context.User, organization, context.RequestAborted) is not { } result ||
                result.AccountId != account || result.OrganizationId != org)
                return Results.StatusCode(403);
            var token = AuthenticationHeaderValue.Parse(context.Request.Headers.Authorization.ToString()).Parameter!;
            var state = await provider.CheckOwnerAsync(token, identity, context.RequestAborted);
            return Results.StatusCode(state == ProviderTokenState.Active ? 204 : state == ProviderTokenState.Inactive ? 403 : 503);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapGet("/unclassified", () => Results.NoContent());
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(30)
            };
            async Task<Guid?> Expect(string route, string? token, HttpStatusCode expected, HttpMethod? method = null, Guid? scope = null)
            {
                using var message = new HttpRequestMessage(method ?? HttpMethod.Get, route == "/unclassified" ? route : route + "/" + (scope ?? org));
                if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(message);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Owner probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
                if (expected != HttpStatusCode.OK) return null;
                return System.Text.Json.JsonSerializer.Deserialize<Guid>(await response.Content.ReadAsStringAsync());
            }
            var low = Required("PROBE_OWNER_LOW");
            var high = Required("PROBE_OWNER_HIGH");
            var stage = Required("PROBE_OWNER_STAGE");
            if (stage == "before-designation")
            {
                if (await Expect("/local-session", low, HttpStatusCode.OK) != Guid.Parse(Required("PROBE_EXPECTED_SESSION")))
                    throw new InvalidOperationException("Unexpected original customer session.");
                await Expect("/owner-issue", low, HttpStatusCode.Forbidden, HttpMethod.Post);
                Console.WriteLine("PASS: actual password-only customer session eligible before owner designation");
                return;
            }
            await Expect("/local-session", low, HttpStatusCode.Forbidden);
            await Expect("/owner-issue", low, HttpStatusCode.Forbidden, HttpMethod.Post);
            await Expect("/owner-protected", low, HttpStatusCode.Forbidden);
            if (stage == "password-denied")
            {
                Console.WriteLine("PASS: actual password-only owner token denied after designation");
                return;
            }
            if (stage is "fresh" or "refreshed")
            {
                await Expect("/owner-issue", Required("PROBE_OWNER_ID"), HttpStatusCode.Unauthorized, HttpMethod.Post);
                await Expect("/owner-issue", Required("PROBE_OWNER_EMPLOYEE"), HttpStatusCode.Forbidden, HttpMethod.Post);
                await Expect("/owner-issue", high, HttpStatusCode.Forbidden, HttpMethod.Post, other);
                await Expect("/owner-unavailable", high, HttpStatusCode.ServiceUnavailable, HttpMethod.Post);
                await Expect("/unclassified", high, HttpStatusCode.Forbidden);
                if (stage == "fresh") await Expect("/local-session", high, HttpStatusCode.Forbidden);
                var issued = await Expect("/owner-issue", high, HttpStatusCode.OK, HttpMethod.Post);
                if (issued is null || issued == Guid.Empty || issued == Guid.Parse(Required("PROBE_EXPECTED_SESSION")) ||
                    issued != await Expect("/owner-issue", high, HttpStatusCode.OK, HttpMethod.Post) ||
                    issued != await Expect("/local-session", high, HttpStatusCode.OK))
                    throw new InvalidOperationException("Owner session binding mismatch.");
                await Expect("/owner-protected", high, HttpStatusCode.NoContent);
                await Expect("/owner-protected", high, HttpStatusCode.Forbidden, scope: other);
                Console.WriteLine(stage == "fresh"
                    ? "PASS: actual owner password plus OTP issued exact scoped session; wrong scope and outage denied"
                    : "PASS: actual owner rotating refresh retained original local session and assurance");
                return;
            }
            if (stage is not ("provider-logout" or "local-revoked"))
                throw new InvalidOperationException("Unknown owner probe stage.");
            await Expect("/owner-issue", high, HttpStatusCode.Forbidden, HttpMethod.Post);
            await Expect("/owner-protected", high, HttpStatusCode.Forbidden);
            await Expect("/local-session", high, stage == "provider-logout" ? HttpStatusCode.OK : HttpStatusCode.Forbidden);
            Console.WriteLine(stage == "provider-logout"
                ? "PASS: actual owner provider logout denied protected access before local revocation"
                : "PASS: actual owner revoked session denied without revival");
        }
        finally { await app.StopAsync(); }
    }
}
