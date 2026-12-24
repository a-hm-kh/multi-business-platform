using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class IdentityMaintenanceRunnerTests
{
    [Theory]
    [InlineData("Development", "Development", "1", true)]
    [InlineData("Development", null, "1", true)]
    [InlineData("Production", "Development", "1", false)]
    [InlineData("Development", "Production", "1", false)]
    [InlineData("Development", "Development", null, false)]
    [InlineData(null, "Development", "1", false)]
    public void SeparateDevelopmentOptInRequired(string? dotnet, string? aspnet, string? enabled, bool expected)
    {
        Assert.Equal(expected, IdentityMaintenanceCommand.IsAllowed(name => name switch
        {
            "DOTNET_ENVIRONMENT" => dotnet,
            "ASPNETCORE_ENVIRONMENT" => aspnet,
            "SHIFT_IDENTITY_MAINTENANCE_ENABLED" => enabled,
            _ => null
        }));
    }

    [Fact]
    public void CommandDoesNotCaptureNormalApiStartupOrAcceptExtraArguments()
    {
        Assert.True(IdentityMaintenanceCommand.IsCommand(["--identity-maintenance"]));
        Assert.True(IdentityMaintenanceCommand.IsCommand(["--identity-maintenance-once"]));
        Assert.False(IdentityMaintenanceCommand.IsCommand([]));
        Assert.False(IdentityMaintenanceCommand.IsCommand(["--identity-maintenance", "request-id"]));
        Assert.False(IdentityMaintenanceCommand.IsCommand(["--urls", "http://127.0.0.1:8080"]));
    }

    [Fact]
    public async Task StopsAtEmptyAfterCompletedWork()
    {
        var queue = new Queue<MaintenanceStep>([MaintenanceStep.Completed, MaintenanceStep.Completed, MaintenanceStep.Empty]);
        var runner = new IdentityMaintenanceRunner(_ => Task.FromResult(queue.Dequeue()));
        Assert.Equal(new MaintenanceCycle(2, false, false), await runner.RunCycleAsync(default));
        Assert.Empty(queue);
    }

    [Fact]
    public async Task PendingStopsCycleWithoutRetryingUncertainOperation()
    {
        var calls = 0;
        var runner = new IdentityMaintenanceRunner(_ =>
            Task.FromResult(++calls == 1 ? MaintenanceStep.Completed : MaintenanceStep.Pending));
        Assert.Equal(new MaintenanceCycle(1, true, false), await runner.RunCycleAsync(default));
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task FullQueueCannotCauseUnboundedDrain()
    {
        var calls = 0;
        var runner = new IdentityMaintenanceRunner(_ =>
        {
            calls++;
            return Task.FromResult(MaintenanceStep.Completed);
        });
        Assert.Equal(new MaintenanceCycle(8, false, true), await runner.RunCycleAsync(default));
        Assert.Equal(8, calls);
    }

    [Fact]
    public async Task CancellationPreventsFurtherClaims()
    {
        using var stop = new CancellationTokenSource();
        var calls = 0;
        var runner = new IdentityMaintenanceRunner(_ =>
        {
            calls++;
            stop.Cancel();
            return Task.FromResult(MaintenanceStep.Completed);
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runner.RunCycleAsync(stop.Token));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ContinuousModeCanStopWithoutAnotherClaim()
    {
        using var stop = new CancellationTokenSource();
        var claims = 0;
        var reports = 0;
        var runner = new IdentityMaintenanceRunner(_ =>
        {
            claims++;
            return Task.FromResult(MaintenanceStep.Empty);
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runner.RunAsync(cycle =>
        {
            Assert.Equal(new MaintenanceCycle(0, false, false), cycle);
            reports++;
            stop.Cancel();
        }, stop.Token));
        Assert.Equal(1, claims);
        Assert.Equal(1, reports);
    }
}
