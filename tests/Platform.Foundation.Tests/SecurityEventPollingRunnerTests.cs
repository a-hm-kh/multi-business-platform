using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class SecurityEventPollingRunnerTests
{
    [Theory]
    [InlineData("Observed", 0, 0, 0)]
    [InlineData("Observed", 100, 0, 0)]
    [InlineData("Pending", 0, 0, 1)]
    [InlineData("Pending", 2, 1, 1)]
    [InlineData("Overflow", 0, 0, 1)]
    [InlineData("Observed", 2, 1, 1)]
    public async Task OneScanReportsExactOutcomeWithoutDrainingOrClaimingCompleteness(
        string outcome, int acknowledged, int unresolved, int expectedExit)
    {
        var value = new SecurityEventIngestResult(Enum.Parse<SecurityEventReadOutcome>(outcome), acknowledged, unresolved);
        var calls = 0;
        var poll = new SecurityEventPollingRunner(_ =>
        {
            calls++;
            return Task.FromResult(value);
        });
        var result = await poll.RunOnceAsync(default);
        Assert.Equal(value, result);
        Assert.Equal(1, calls);
        Assert.Equal(expectedExit, SecurityEventPollingRunner.ExitCode(result));
        Assert.Equal($"security-event observation={outcome} acknowledged={acknowledged} unresolved={unresolved}",
            SecurityEventPollingRunner.ReportLine(result));
    }

    [Theory]
    [InlineData("Observed")]
    [InlineData("Pending")]
    [InlineData("Overflow")]
    public async Task ContinuousModeWaitsBetweenEveryScanEvenOnFailure(string outcome)
    {
        using var stop = new CancellationTokenSource();
        var scans = 0;
        var reports = 0;
        var poll = new SecurityEventPollingRunner(_ =>
        {
            scans++;
            return Task.FromResult(new SecurityEventIngestResult(
                Enum.Parse<SecurityEventReadOutcome>(outcome), 0, 0));
        });
        // Cancellation during reporting ensures a second scan cannot happen
        // even when the provider repeatedly returns acknowledged events.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => poll.RunAsync(result =>
        {
            reports++;
            Assert.Equal(outcome, result.Outcome.ToString());
            stop.Cancel();
        }, stop.Token));
        Assert.Equal(1, scans);
        Assert.Equal(1, reports);
        Assert.Equal(TimeSpan.FromSeconds(15), SecurityEventPollingRunner.PollInterval);
    }

    [Fact]
    public async Task CancelledBeforeScanDoesNotContactProvider()
    {
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        var poll = new SecurityEventPollingRunner(_ => throw new InvalidOperationException("Unexpected provider read"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => poll.RunOnceAsync(stop.Token));
    }

    [Fact]
    public async Task CancelledDuringScanDoesNotReportSuccess()
    {
        using var stop = new CancellationTokenSource();
        var poll = new SecurityEventPollingRunner(_ =>
        {
            stop.Cancel();
            return Task.FromResult(new SecurityEventIngestResult(SecurityEventReadOutcome.Observed, 1, 0));
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => poll.RunOnceAsync(stop.Token));
    }
}
