using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Platform.Api.Foundation;
using Platform.Api.Infrastructure;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

// Only called by the disposable integration harness. The actual runtime database
// credentials are read from the existing service environment and never printed.
const string issuer = "https://fixture.invalid/business";
const string other = "https://other.invalid/business";
var connection = ControlConnection.Validate(Environment.GetEnvironmentVariable("ConnectionStrings__Control"));
var options = new DbContextOptionsBuilder<ControlDbContext>()
    .UseNpgsql(connection).UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking).Options;
await using var db = new ControlDbContext(options);
var accounts = new ExternalAccountResolver(db);
var sessions = new CustomerSessionResolver(db, TimeProvider.System);

static Guid Id(string prefix, int i) => Guid.Parse($"{prefix}-0000-4000-8000-{i:D12}");
static Guid Account(int i) => Id("00000000", i);
static Guid Org(int i) => Id("10000000", i);
static Guid Session(int i) => Id("20000000", i);

var fixtureSessionId = Session(1);
var fixtureAuth = await db.CustomerSessions.Where(s => s.Id == fixtureSessionId).Select(s => s.AuthenticatedAt).SingleAsync()
    ?? throw new InvalidOperationException("Missing fixture original authentication");

ClaimsPrincipal Principal(string iss, string sub, string sid, string? scheme = CustomerBearerAuthentication.Scheme)
    => new(new ClaimsIdentity(new[] {
        new Claim("iss", iss), new Claim("sub", sub), new Claim("sid", sid),
        new Claim("auth_time", fixtureAuth.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)),
        new Claim("organization", Org(1).ToString()), new Claim("role", "administrator")
    }, scheme));

static void Check(bool success, string name)
{
    if (!success) throw new InvalidOperationException("Session binding probe failed: " + name);
}

var a = Principal(issuer, "Subject-1", "sid-1");
var b = Principal(other, "Subject-1", "sid-1");
Check(await accounts.ResolveAsync(a, default) == Account(1), "active external account");
Check(await accounts.ResolveAsync(b, default) == Account(10), "issuer isolation");
Check(await accounts.ResolveAsync(Principal(issuer, "subject-1", "sid-1"), default) is null, "exact subject");
Check(await accounts.ResolveAsync(Principal(issuer, "Subject-2", "sid-2"), default) is null, "suspended account");
Check(await accounts.ResolveAsync(Principal(issuer, "Subject-3", "sid-3"), default) is null, "inactive link");
Check(await accounts.ResolveAsync(Principal(issuer, "unknown", "sid-1"), default) is null, "unknown identity");
Check(await accounts.ResolveAsync(Principal(issuer, "Subject-1", "sid-1", null), default) is null, "unauthenticated principal");
Console.WriteLine("PASS: actual EF/PostgreSQL external account resolver, active state and exact identity isolation");

Check(await sessions.ResolveAsync(a, Org(1), default) == new ResolvedCustomerSession(Account(1), Session(1), Org(1)), "valid finite session after two hours (simulated)");
Check(await sessions.ResolveAsync(b, Org(10), default) == new ResolvedCustomerSession(Account(10), Session(10), Org(10)), "same subject and sid from another issuer");
Check(await sessions.ResolveAsync(a, Org(10), default) is null, "other organization");
Check(await sessions.ResolveAsync(b, Org(1), default) is null, "provider cannot grant another organization");
Check(await sessions.ResolveAsync(a, Guid.Empty, default) is null, "empty organization");
Check(await sessions.ResolveAsync(Principal(issuer, "Subject-1", "SID-1"), Org(1), default) is null, "exact provider session");
Check(await sessions.ResolveAsync(Principal(issuer, "Subject-1", "sid-10"), Org(1), default) is null, "unbound session");
Check(await sessions.ResolveAsync(Principal(issuer, "Subject-1", "sid-1", "OtherScheme"), Org(1), default) is null, "wrong authentication scheme");
for (var i = 2; i <= 9; i++)
    Check(await sessions.ResolveAsync(Principal(issuer, $"Subject-{i}", $"sid-{i}"), Org(i), default) is null, $"inactive or unbound fixture {i}");
Console.WriteLine("PASS: actual EF/PostgreSQL session resolution within original authentication window, revocation, expiry, future issue, membership and organization denial");
