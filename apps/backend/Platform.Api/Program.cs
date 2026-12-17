using Microsoft.EntityFrameworkCore;
using Platform.Api.Foundation;
using Platform.Api.Infrastructure;

var builder = WebApplication.CreateBuilder(args);
// This release has no authentication or production TLS configuration. Fail closed.
if (!builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Foundation 0.2 is restricted to Development.");

var connection = ControlConnection.Validate(builder.Configuration.GetConnectionString("Control"));
builder.Services.AddDbContext<ControlDbContext>(options =>
    options.UseNpgsql(connection, npgsql => npgsql.CommandTimeout(3))
        .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
builder.Services.AddHealthChecks()
    .AddCheck<ControlDatabaseHealthCheck>("control-schema", timeout: TimeSpan.FromSeconds(5));
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi();

var app = builder.Build();
app.UseExceptionHandler();
app.MapFoundationEndpoints();
app.MapOpenApi();
app.Run();

public partial class Program { }
