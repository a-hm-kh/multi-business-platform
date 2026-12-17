using Npgsql;
using Platform.Api.Foundation;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ControlConnectionTests
{
    private static NpgsqlConnectionStringBuilder Valid() => new()
    {
        Host = "localhost", Database = "platform_control", Username = "platform_runtime",
        Password = Guid.NewGuid().ToString("N"), Timeout = 90, CommandTimeout = 90,
        IncludeErrorDetail = true, PersistSecurityInfo = true
    };

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingConfigurationIsRejected(string? value) =>
        Assert.Throws<InvalidOperationException>(() => ControlConnection.Validate(value));

    [Theory]
    [InlineData("platform_bootstrap")]
    [InlineData("platform_migrator")]
    [InlineData("postgres")]
    public void PrivilegedIdentityIsRejected(string username)
    {
        var connection = Valid(); connection.Username = username;
        Assert.Throws<InvalidOperationException>(() => ControlConnection.Validate(connection.ConnectionString));
    }

    [Fact]
    public void OtherDatabaseIsRejected()
    {
        var connection = Valid(); connection.Database = "tenant_example";
        Assert.Throws<InvalidOperationException>(() => ControlConnection.Validate(connection.ConnectionString));
    }

    [Fact]
    public void MissingPasswordIsRejected()
    {
        var connection = Valid(); connection.Password = "";
        Assert.Throws<InvalidOperationException>(() => ControlConnection.Validate(connection.ConnectionString));
    }

    [Fact]
    public void MalformedConfigurationDoesNotEchoInput()
    {
        var marker = Guid.NewGuid().ToString("N");
        var error = Assert.Throws<InvalidOperationException>(() => ControlConnection.Validate("unsupported=" + marker));
        Assert.DoesNotContain(marker, error.ToString());
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void ValidConfigurationHasBoundedTimeoutsAndRedactedErrors()
    {
        var result = new NpgsqlConnectionStringBuilder(ControlConnection.Validate(Valid().ConnectionString));
        Assert.Equal(3, result.Timeout);
        Assert.Equal(3, result.CommandTimeout);
        Assert.False(result.IncludeErrorDetail);
        Assert.False(result.PersistSecurityInfo);
    }
}
