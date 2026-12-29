namespace Platform.Api.Modules.Identity;

internal enum MaintenanceStep { Empty, Completed, Pending }
internal readonly record struct MaintenanceCycle(int Completed, bool Pending, bool LimitReached);

// Bounded, serial, cancellable polling. A failed/uncertain operation is not
// automatically replayed by this runner: the worker's durable lease and
// claim policy remain authoritative. No request or identity input.
internal sealed class IdentityMaintenanceRunner(Func<CancellationToken, Task<MaintenanceStep>> step,
    TimeProvider? clock = null)
{
    internal const int BatchLimit = 8;
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(15);

    internal async Task<MaintenanceCycle> RunCycleAsync(CancellationToken ct)
    {
        var completed = 0;
        while (completed < BatchLimit)
        {
            ct.ThrowIfCancellationRequested();
            var outcome = await step(ct);
            ct.ThrowIfCancellationRequested();
            if (outcome == MaintenanceStep.Empty) return new(completed, false, false);
            if (outcome != MaintenanceStep.Completed) return new(completed, true, false);
            completed++;
        }
        return new(completed, false, true);
    }

    internal async Task RunAsync(Action<MaintenanceCycle> report, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var cycle = await RunCycleAsync(ct);
            report(cycle);
            // Even a full batch or dependency outage waits before polling.
            // Avoid an unbounded drain, busy loop or concurrent refresh.
            await Task.Delay(PollInterval, clock ?? TimeProvider.System, ct);
        }
    }
}
