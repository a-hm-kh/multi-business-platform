using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderEnrollmentProvisionerTests
{
    private static readonly string Secret = new('a', 64);

    [Theory]
    [InlineData("https://127.0.0.1:5081/realms/business")]
    [InlineData("http://example.invalid/realms/business")]
    [InlineData("http://127.0.0.1:5081/realms/platform-admin")]
    [InlineData("http://127.0.0.1:5081/realms/business?extra=1")]
    [InlineData("http://127.0.0.1:5081/realms/business#fragment")]
    [InlineData("http://user@127.0.0.1:5081/realms/business")]
    public void RefusesUnexpectedAuthority(string authority)
    {
        Assert.Throws<InvalidOperationException>(() => new ProviderEnrollmentProvisioner(authority, Secret));
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:invalid")]
    public void RefusesInvalidSecret(string secret)
    {
        Assert.Throws<InvalidOperationException>(() =>
            new ProviderEnrollmentProvisioner("http://127.0.0.1:5081/realms/business", secret));
    }

    [Fact]
    public async Task EmptyReservationDeniedBeforeNetwork()
    {
        using var provider = new ProviderEnrollmentProvisioner("http://127.0.0.1:1/realms/business", Secret);
        var reservation = new ProviderEnrollmentReservation(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        foreach (var invalid in new[]
        {
            reservation with { OrganizationId = Guid.Empty },
            reservation with { RequestId = Guid.Empty },
            reservation with { OwnershipNonce = Guid.Empty }
        })
        {
            var result = await provider.CreateDisabledAsync(invalid, CancellationToken.None);
            Assert.Equal(ProviderProvisioningState.Conflict, result.State);
            Assert.Null(result.Subject);
        }
    }

    [Fact]
    public void ReservedUsernameSeparatesOrganizationAndRequest()
    {
        var reservation = new ProviderEnrollmentReservation(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
        Assert.NotEqual(reservation.Username, (reservation with { OrganizationId = Guid.NewGuid() }).Username);
        Assert.NotEqual(reservation.Username, (reservation with { RequestId = Guid.NewGuid() }).Username);
        Assert.Equal(reservation.Username, (reservation with { OwnershipNonce = Guid.NewGuid() }).Username);
    }
}
