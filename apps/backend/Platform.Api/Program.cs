using Microsoft.EntityFrameworkCore;
using Platform.Api.Foundation;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Platform.Api.Infrastructure;

// Maintenance runs as an explicitly opted-in separate process, never
// as an HTTP endpoint or with the API's database login.
if (IdentityMaintenanceCommand.IsCommand(args))
{
    Environment.ExitCode = await IdentityMaintenanceCommand.RunAsync(args);
    return;
}

// Separate explicit, loopback-only disposable identity composition; the
// regular foundation host still exposes no identity/business operations.
if (IdentityWorkflowHost.IsCommand(args))
{
    Environment.ExitCode = await IdentityWorkflowHost.RunAsync(args);
    return;
}

var builder = WebApplication.CreateBuilder(args);
// Development only; no production TLS, account enrollment or business authorization yet.
if (!builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Foundation 0.2 is restricted to Development.");

var connection = ControlConnection.Validate(builder.Configuration.GetConnectionString("Control"));
builder.Services.AddDbContext<ControlDbContext>(options =>
    options.UseNpgsql(connection, npgsql => npgsql.CommandTimeout(3))
        .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
builder.Services.AddScoped<ExternalAccountResolver>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddScoped<CustomerSessionResolver>();
builder.Services.AddHealthChecks()
    .AddCheck<ControlDatabaseHealthCheck>("control-schema", timeout: TimeSpan.FromSeconds(5));
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi();
builder.Services.AddCustomerBearerAuthentication(builder.Configuration["Authentication:CustomerAuthority"]);

var app = builder.Build();
app.UseExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();
app.MapFoundationEndpoints();
app.MapOpenApi().AllowAnonymous();
app.Run();

public partial class Program { }
