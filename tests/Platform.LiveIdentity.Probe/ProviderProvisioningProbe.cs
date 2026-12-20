using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class ProviderProvisioningProbe
{
    internal static async Task RunAsync()
    {
        static string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing provisioning probe configuration.");
        var authority = Required("PROBE_AUTHORITY");
        using var provider = new ProviderEnrollmentProvisioner(authority, Required("PROBE_PROVISIONING_SECRET"));
        using var unavailable = new ProviderEnrollmentProvisioner(authority, new string('0', 64));
        var reservation = new ProviderEnrollmentReservation(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var other = reservation with { OrganizationId = Guid.NewGuid(), OwnershipNonce = Guid.NewGuid() };
        var conflict = reservation with { OwnershipNonce = Guid.NewGuid() };
        var ct = CancellationToken.None;
        static void Require(bool condition, string message)
        {
            if (!condition) throw new InvalidOperationException(message);
        }
        var invalid = await provider.CreateDisabledAsync(reservation with { RequestId = Guid.Empty }, ct);
        Require(invalid.State == ProviderProvisioningState.Conflict && invalid.Subject is null, "Invalid reservation accepted.");
        var rejected = await unavailable.CreateDisabledAsync(reservation, ct);
        Require(rejected.State == ProviderProvisioningState.Unavailable && rejected.Subject is null, "Invalid service credential accepted.");
        var first = await provider.CreateDisabledAsync(reservation, ct);
        Require(first.State == ProviderProvisioningState.Disabled && first.Subject is not null,
            "Disabled provider creation failed: " + first.State + " stage=" + (first.DiagnosticStage ?? "none") + " status=" + (first.HttpStatus ?? 0));
        var repeat = await provider.CreateDisabledAsync(reservation, ct);
        Require(repeat == first, "Provider retry changed subject.");
        var refused = await provider.CreateDisabledAsync(conflict, ct);
        Require(refused.State == ProviderProvisioningState.Conflict && refused.Subject is null, "Conflicting ownership adopted.");
        var separate = await provider.CreateDisabledAsync(other, ct);
        Require(separate.State == ProviderProvisioningState.Disabled && separate.Subject is not null && separate.Subject != first.Subject,
            "Organization reservation was not independent.");
        Require(await provider.CreateDisabledAsync(reservation, ct) == first, "Conflicting attempt modified provider account.");
        var racing = new ProviderEnrollmentReservation(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        var results = await Task.WhenAll(provider.CreateDisabledAsync(racing, ct), provider.CreateDisabledAsync(racing, ct));
        Require(results.All(x => x.State == ProviderProvisioningState.Disabled && x.Subject is not null) && results[0] == results[1],
            "Concurrent provisioning retry did not converge.");
        Console.WriteLine("PASS: actual disabled provider provisioning, no credentials, exact retry, conflicting ownership denial, independent scope and concurrent convergence");
        Console.WriteLine("PASS: invalid provisioning reservation and confidential credential denied");
    }
}
