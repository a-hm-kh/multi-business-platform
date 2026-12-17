using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Platform.Api.Foundation;

public sealed record HealthResponse(string Status);

internal static class FoundationEndpoints
{
    internal static void MapFoundationEndpoints(this WebApplication app)
    {
        app.MapGet("/health/live", (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            return TypedResults.Ok(new HealthResponse("healthy"));
        }).WithName("Liveness").AllowAnonymous();

        app.MapGet("/health/ready", async (HttpContext context, HealthCheckService checks,
            CancellationToken cancellationToken) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            var report = await checks.CheckHealthAsync(cancellationToken);
            var ready = report.Status == HealthStatus.Healthy;
            return Results.Json(new HealthResponse(ready ? "healthy" : "unhealthy"),
                statusCode: ready ? StatusCodes.Status200OK : StatusCodes.Status503ServiceUnavailable);
        }).WithName("Readiness").Produces<HealthResponse>(200).Produces<HealthResponse>(503).AllowAnonymous();
    }
}
