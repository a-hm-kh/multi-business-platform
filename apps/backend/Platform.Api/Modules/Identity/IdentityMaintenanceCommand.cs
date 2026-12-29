using System.Runtime.InteropServices;

namespace Platform.Api.Modules.Identity;

// Explicit separate development process. No HTTP routes or implicit service
// registration. Dedicated credentials per capability, environment only;
// guarded event observation explicitly uses a separate incident credential.
// Deployment, secret distribution, real provider ACL and monitoring remain
// separate acceptance gates. Existing API startup is unchanged.
internal static class IdentityMaintenanceCommand
{
    internal static bool IsCommand(string[] args) =>
        args is ["--identity-maintenance"] or ["--identity-maintenance-once"];

    internal static bool IsAllowed(Func<string, string?> env) =>
        env("SHIFT_IDENTITY_MAINTENANCE_ENABLED") == "1" &&
        env("DOTNET_ENVIRONMENT") == "Development" &&
        env("ASPNETCORE_ENVIRONMENT") is null or "Development";

    internal static async Task<int> RunAsync(string[] args)
    {
        if (!IsCommand(args) || !IsAllowed(Environment.GetEnvironmentVariable))
        {
            Console.Error.WriteLine("Identity maintenance is disabled.");
            return 2;
        }
        using var stop = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; stop.Cancel(); };
        Console.CancelKeyPress += handler;
        using var terminate = OperatingSystem.IsWindows() ? null :
            PosixSignalRegistration.Create(PosixSignal.SIGTERM, context =>
            { context.Cancel = true; stop.Cancel(); });
        try
        {
            string Required(string name) =>
                Environment.GetEnvironmentVariable("SHIFT_IDENTITY_MAINTENANCE_" + name) is { Length: > 0 } value
                    ? value : throw new InvalidOperationException("Missing identity maintenance configuration.");

            var kind = Required("KIND");
            var connection = Required("CONNECTION");
            var once = args[0] == "--identity-maintenance-once";
            async Task<int> Execute(Func<CancellationToken, Task<MaintenanceStep>> step)
            {
                var runner = new IdentityMaintenanceRunner(step);
                static void Report(MaintenanceCycle cycle) =>
                    Console.WriteLine($"maintenance completed={cycle.Completed} pending={(cycle.Pending ? 1 : 0)} limit={(cycle.LimitReached ? 1 : 0)}");
                if (!once)
                {
                    await runner.RunAsync(Report, stop.Token);
                    return 0;
                }
                var result = await runner.RunCycleAsync(stop.Token);
                Report(result);
                return result.Pending ? 1 : 0;
            }

            switch (kind)
            {
                case "abandoned-reservation":
                {
                    using var provider = new ProviderEnrollmentProvisioner(Required("AUTHORITY"), Required("PROVIDER_SECRET"));
                    var worker = new AbandonedReservationObserver(connection, provider);
                    return await Execute(async ct => (await worker.RunOnceAsync(ct)) switch
                    {
                        AbandonedReservationWorkOutcome.Empty => MaintenanceStep.Empty,
                        AbandonedReservationWorkOutcome.Observed => MaintenanceStep.Completed,
                        _ => MaintenanceStep.Pending
                    });
                }
                case "expired-enablement":
                {
                    using var provider = new ProviderEnrollmentProvisioner(Required("AUTHORITY"), Required("PROVIDER_SECRET"));
                    var worker = new ExpiredEnablementReconciler(connection, provider);
                    return await Execute(async ct => (await worker.RunOnceAsync(ct)) switch
                    {
                        ExpiredEnablementWorkOutcome.Empty => MaintenanceStep.Empty,
                        ExpiredEnablementWorkOutcome.DisabledObserved => MaintenanceStep.Completed,
                        _ => MaintenanceStep.Pending
                    });
                }
                case "administrator-revocation":
                {
                    using var provider = new AdministratorProviderSessionTerminator(Required("AUTHORITY"), Required("PROVIDER_SECRET"));
                    var worker = new AdministratorRevocationWorker(connection, provider);
                    return await Execute(async ct => (await worker.RunOnceAsync(ct)) switch
                    {
                        AdministratorRevocationWorkOutcome.Empty => MaintenanceStep.Empty,
                        AdministratorRevocationWorkOutcome.Observed => MaintenanceStep.Completed,
                        _ => MaintenanceStep.Pending
                    });
                }
                case "customer-revocation":
                {
                    using var provider=AdministratorProviderSessionTerminator.ForCustomer(Required("AUTHORITY"),Required("PROVIDER_SECRET"));
                    var worker=new CustomerRevocationWorker(connection,provider);
                    return await Execute(async ct=>(await worker.RunOnceAsync(ct)) switch
                    {
                        CustomerRevocationWorkOutcome.Empty=>MaintenanceStep.Empty,
                        CustomerRevocationWorkOutcome.Observed=>MaintenanceStep.Completed,
                        _=>MaintenanceStep.Pending
                    });
                }
                case "queued-suspension":
                {
                    using var provider = new ProviderEnrollmentProvisioner(Required("AUTHORITY"), Required("PROVIDER_SECRET"));
                    var worker = new QueuedSuspensionReconciler(connection, provider);
                    return await Execute(async ct => (await worker.RunOnceAsync(ct)) switch
                    {
                        SuspensionWorkOutcome.Empty => MaintenanceStep.Empty,
                        SuspensionWorkOutcome.DisabledObserved => MaintenanceStep.Completed,
                        _ => MaintenanceStep.Pending
                    });
                }
                case "recovery-dispatch":
                {
                    using var provider = new ProviderRecoveryDispatcher(Required("AUTHORITY"), Required("PROVIDER_SECRET"));
                    var worker = new IdentityRecoveryDispatchWorker(connection, provider);
                    var journal=new ProviderSecurityJournal(Required("JOURNAL_SOURCE_CONNECTION"),Required("JOURNAL_ACCESS_CONNECTION"),provider.Authority,Required("JOURNAL_WITNESS_CONNECTION"),readOnly:true);
                    return await Execute(async ct =>
                    {
                        var revisions=new ControlSecurityRevisionGuard(Required("JOURNAL_ACCESS_CONNECTION"),Required("JOURNAL_WITNESS_CONNECTION"));
                        if(!await journal.AccessReadyAsync(ct) || !await revisions.AccessReadyAsync(ct)) return MaintenanceStep.Pending;
                        return (await worker.RunNextAsync(ct)) switch
                        {
                            RecoveryWorkOutcome.NoClaim => MaintenanceStep.Empty,
                            RecoveryWorkOutcome.Dispatched => MaintenanceStep.Completed,
                            _ => MaintenanceStep.Pending
                        };
                    });
                }
                case "owner-provider-mfa-monitor":
                {
                    using var worker=new OwnerProviderMfaProvisioner(connection,Required("AUTHORITY"),Required("PROVIDER_SECRET"));
                    return await Execute(worker.AuditDueAsync);
                }
                case "owner-provider-mfa":
                case "owner-provider-mfa-audit":
                {
                    if(!once) throw new InvalidOperationException("Explicit owner policy invocation required.");
                    using var worker=new OwnerProviderMfaProvisioner(connection,Required("AUTHORITY"),Required("PROVIDER_SECRET"));
                    var organization=Guid.Parse(Required("ORGANIZATION_ID"));
                    var account=Guid.Parse(Required("ACCOUNT_ID"));
                    var accepted=kind=="owner-provider-mfa-audit"?await worker.AuditAsync(organization,account,stop.Token):await worker.EnforceAsync(organization,account,stop.Token);
                    Console.WriteLine(accepted?"owner-provider-mfa observed":"owner-provider-mfa pending");
                    return accepted?0:1;
                }
                case "offline-state-fingerprint":
                {
                    if(!once) throw new InvalidOperationException("Explicit offline state verification required.");
                    using var limit=CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    limit.CancelAfter(TimeSpan.FromMinutes(10));
                    var digest=await OfflineDatabaseFingerprint.ComputeAsync(connection,Required("RESTORE_DATABASE"),limit.Token);
                    Console.WriteLine(Convert.ToHexString(digest));
                    return 0;
                }
                case "witness-review-exact-restore":
                case "witness-release-exact-restore":
                case "witness-verify-restored-state":
                case "witness-pin-archive":
                case "witness-verify-archive":
                case "witness-verify-restored-heads":
                {
                    if(!once) throw new InvalidOperationException("Explicit offline archive verification required.");
                    var verified=await IndependentArchiveEvidenceCommand.RunAsync(kind,connection,Required,stop.Token);
                    Console.WriteLine(!verified?"independent archive operation denied":
                        kind=="witness-release-exact-restore"?"exact planned restore barrier and review release committed; live readiness required":
                        "independent archive evidence verified; access unchanged");
                    return verified?0:1;
                }
                case "journal-reconcile-witness-prefix":
                {
                    if(!once) throw new InvalidOperationException("Explicit quarantined prefix reconciliation required.");
                    var journal=new ProviderSecurityJournal(Required("JOURNAL_SOURCE_CONNECTION"),connection,
                        Required("AUTHORITY"),Required("JOURNAL_WITNESS_CONNECTION"));
                    var result=await journal.ReconcileWitnessPrefixAsync(stop.Token);
                    Console.WriteLine("witness-prefix "+result.ToString()+"; quarantine retained");
                    return result==WitnessPrefixResult.RetainedPrefixReconciled?0:1;
                }
                case "control-revision-check":
                {
                    if(!once) throw new InvalidOperationException("Explicit read-only control revision check required.");
                    var guard=new ControlSecurityRevisionGuard(Required("JOURNAL_ACCESS_CONNECTION"),connection);
                    var current=await guard.AccessReadyAsync(stop.Token);
                    Console.WriteLine(current?"control revision current":"control revision denied");
                    return current?0:1;
                }
                case "control-revision-register":
                {
                    if(!once) throw new InvalidOperationException("Explicit independent control revision registration required.");
                    var guard=new ControlSecurityRevisionGuard(Required("JOURNAL_ACCESS_CONNECTION"),connection,"platform_witness_bootstrap");
                    var accepted=await guard.RegisterAsync(stop.Token);
                    Console.WriteLine(accepted?"control revision registered":"control revision registration denied");
                    return accepted?0:1;
                }
                case "control-revision-monitor":
                {
                    var guard=new ControlSecurityRevisionGuard(Required("JOURNAL_ACCESS_CONNECTION"),connection,"platform_witness_control_revision_mirror");
                    do
                    {
                        var cycle=await guard.RunOnceAsync(Required("WITNESS_INCIDENT_CONNECTION"),Required("AUTHORITY"),stop.Token);
                        Console.WriteLine("control-revision "+cycle.ToString());
                        if(once) return cycle==ControlRevisionCycle.Current?0:1;
                        await Task.Delay(TimeSpan.FromMilliseconds(cycle==ControlRevisionCycle.Backlog?250:500),stop.Token);
                    }while(!stop.IsCancellationRequested);
                    return 0;
                }
                case "witness-register":
                {
                    if(!once) throw new InvalidOperationException("Explicit witness registration required.");
                    var authority=Required("AUTHORITY");
                    var reader=new ProviderSecurityJournal(Required("JOURNAL_SOURCE_CONNECTION"),Required("JOURNAL_ACCESS_CONNECTION"),
                        authority,Required("JOURNAL_WITNESS_CONNECTION"),readOnly:true);
                    var head=await reader.ReadLiveHeadAsync(stop.Token);
                    if(head is null || head.Head!=0 || head.Anchor!=Guid.Empty) return 1;
                    var witness=new IndependentSecurityWitness(connection,authority,"platform_witness_bootstrap");
                    var registered=await witness.RegisterAsync(head.Epoch,stop.Token);
                    Console.WriteLine(registered?"witness registration recorded":"witness registration denied");
                    return registered?0:1;
                }
                case "witness-fence":
                {
                    if(!once) throw new InvalidOperationException("Explicit witness restore fence required.");
                    var witness=new IndependentSecurityWitness(connection,Required("AUTHORITY"),"platform_witness_incident");
                    var recorded=await witness.FenceAsync(Guid.Parse(Required("INCIDENT_ID")),Required("FENCE_REASON"),stop.Token);
                    Console.WriteLine(recorded?"independent restore fence recorded":"independent restore fence denied");
                    return recorded?0:1;
                }
                case "journal-register":
                case "journal-propose-release":
                case "journal-release":
                {
                    if(!once) throw new InvalidOperationException("Explicit journal operator invocation required.");
                    var result=await JournalReviewCommand.RunAsync(kind,connection,Required("JOURNAL_SOURCE_CONNECTION"),
                        Required("JOURNAL_ACCESS_CONNECTION"),Required("AUTHORITY"),Required("JOURNAL_WITNESS_CONNECTION"),Required,stop.Token);
                    Console.WriteLine(result==0?"journal operator operation recorded":"journal operator operation denied");
                    return result;
                }
                case "provider-security-journal":
                {
                    var journal=new ProviderSecurityJournal(Required("JOURNAL_SOURCE_CONNECTION"),connection,Required("AUTHORITY"),Required("JOURNAL_WITNESS_CONNECTION"));
                    do
                    {
                        var cycle=await journal.RunOnceAsync(stop.Token);
                        Console.WriteLine("security-journal "+cycle.ToString());
                        if(once) return cycle==JournalCycle.Current?0:1;
                        await Task.Delay(TimeSpan.FromSeconds(cycle==JournalCycle.Backlog?2:10),stop.Token);
                    }while(!stop.IsCancellationRequested);
                    return 0;
                }
                case "provider-event-gap":
                {
                    if (!once) throw new InvalidOperationException("Explicit incident invocation required.");
                    var worker=new ProviderEventGapQuarantine(connection);
                    var evidence=Guid.Parse(Required("EVIDENCE_ID"));
                    var accepted=await worker.QuarantineAsync(Required("AUTHORITY"),evidence,Required("GAP_REASON"),stop.Token);
                    Console.WriteLine(accepted?"provider-gap quarantined":"provider-gap rejected");
                    return accepted?0:1;
                }
                case "provider-security-event":
                case "provider-administrative-event":
                case "guarded-provider-security-event":
                case "guarded-provider-administrative-event":
                {
                    using var provider = new ProviderSecurityEventReader(Required("AUTHORITY"), Required("REALM_ID"), Required("PROVIDER_SECRET"),
                        administrativeEvents: kind.EndsWith("administrative-event",StringComparison.Ordinal));
                    var worker = new ProviderSecurityEventIngestor(connection, provider);
                    Func<CancellationToken,Task<SecurityEventIngestResult>> read=worker.RunOnceAsync;
                    if(kind.StartsWith("guarded-",StringComparison.Ordinal))
                    {
                        var guard=new ProviderEventGuard(Required("GAP_CONNECTION"),Required("AUTHORITY"));
                        read=ct=>guard.ObserveAsync(worker.RunOnceAsync,ct);
                    }
                    var poll = new SecurityEventPollingRunner(read);
                    static void ReportEvent(SecurityEventIngestResult result) =>
                        Console.WriteLine(SecurityEventPollingRunner.ReportLine(result));
                    if (!once)
                    {
                        await poll.RunAsync(ReportEvent, stop.Token);
                        return 0;
                    }
                    var result = await poll.RunOnceAsync(stop.Token);
                    ReportEvent(result);
                    return SecurityEventPollingRunner.ExitCode(result);
                }
                case "security-notification":
                {
                    if (!int.TryParse(Required("SMTP_PORT"), out var port))
                        throw new InvalidOperationException("Invalid SMTP port.");
                    var mail = new SecurityMailTransport(Required("SMTP_HOST"), port, Required("SMTP_FROM"),
                        Required("SMTP_USERNAME"), Required("SMTP_PASSWORD"));
                    var worker = new IdentityNotificationWorker(connection, mail);
                    return await Execute(async ct => (await worker.RunOnceAsync(ct)) switch
                    {
                        NotificationWorkOutcome.Empty => MaintenanceStep.Empty,
                        NotificationWorkOutcome.Delivered => MaintenanceStep.Completed,
                        _ => MaintenanceStep.Pending
                    });
                }
                default: throw new InvalidOperationException("Unsupported maintenance worker.");
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (Exception)
        {
            // Fixed diagnostic only: exceptions may contain credentials,
            // connection details, recipient metadata or provider responses.
            Console.Error.WriteLine("Identity maintenance stopped: configuration or worker failure.");
            return 2;
        }
        finally { Console.CancelKeyPress -= handler; }
    }
}
