namespace Platform.Api.Modules.Identity;

// An observed provider batch is not a drained queue: acknowledged events
// include exact replays. Read once per cycle, never run the leased-worker
// drain loop or interpret a read as a complete provider history.
internal sealed class SecurityEventPollingRunner(
    Func<CancellationToken, Task<SecurityEventIngestResult>> read,
    TimeProvider? clock = null)
{
    internal static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(15);

    internal async Task<SecurityEventIngestResult> RunOnceAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var result = await read(ct);
        ct.ThrowIfCancellationRequested();
        return result;
    }

    internal async Task RunAsync(Action<SecurityEventIngestResult> report, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var result = await RunOnceAsync(ct);
            report(result);
            // Pending and overflow are visible non-success outcomes, not
            // permission to hammer the provider or advance a watermark.
            await Task.Delay(PollInterval, clock ?? TimeProvider.System, ct);
        }
    }

    internal static int ExitCode(SecurityEventIngestResult result) =>
        result.Outcome == SecurityEventReadOutcome.Observed && result.Unresolved == 0 ? 0 : 1;

    internal static string ReportLine(SecurityEventIngestResult result) =>
        $"security-event observation={result.Outcome} acknowledged={result.Acknowledged} unresolved={result.Unresolved}";
}
