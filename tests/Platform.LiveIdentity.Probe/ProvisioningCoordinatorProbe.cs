using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class ProvisioningCoordinatorProbe
{
    internal static async Task RunAsync()
    {
        static string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing coordinator probe configuration.");
        var authority = Required("PROBE_AUTHORITY");
        var organization = Guid.Parse(Required("PROBE_EXPECTED_ORGANIZATION"));
        var other = Guid.Parse(Required("PROBE_OTHER_ORGANIZATION"));
        var requestId = Guid.Parse(Required("PROBE_RESERVATION_REQUEST"));
        var missingRequest = Guid.Parse(Required("PROBE_CANCEL_MISSING_REQUEST"));
        var orphanRequest = Guid.Parse(Required("PROBE_CANCEL_ORPHAN_REQUEST"));
        var stageRequest = Guid.Parse(Required("PROBE_STAGE_REQUEST"));
        var connection = Required("PROBE_RESERVATION_CONNECTION");
        var actorToken = Required("PROBE_ACCESS_TOKEN");
        using var provider = new ProviderEnrollmentProvisioner(authority, Required("PROBE_PROVISIONING_SECRET"));
        using var unavailable = new ProviderEnrollmentProvisioner(authority, new string('0',64));
        using var introspection = new ProviderTokenIntrospection(authority, Required("PROBE_INTROSPECTION_SECRET"));
        var coordinator = new VerifiedProvisioningCoordinator(connection, introspection, provider);
        var unavailableCoordinator = new VerifiedProvisioningCoordinator(connection, introspection, unavailable);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development", Args = Array.Empty<string>()
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddCustomerBearerAuthentication(authority);
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        static IResult Result(EnrollmentProvisioningResult result) => result.Outcome switch
        {
            EnrollmentProvisioningOutcome.Bound => Results.NoContent(),
            EnrollmentProvisioningOutcome.Unavailable => Results.StatusCode(503),
            EnrollmentProvisioningOutcome.Conflict => Results.StatusCode(409),
            _ => Results.StatusCode(403)
        };
        app.MapPost("/provision", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, requestId, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/wrong-org", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, requestId, other, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/unavailable", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await unavailableCoordinator.ProvisionAsync(context, requestId, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/new", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, Guid.Parse(Required("PROBE_DENIED_REQUEST")), organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        // Fixture-only interruption at the committed external-write boundary.
        // Never install this route in the application or return the nonce.
        app.MapPost("/interrupt", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var (outcome, reservation) = await coordinator.ReserveAsync(context, requestId, organization, context.RequestAborted);
            if (reservation is null) return Result(new(outcome));
            var created = await provider.CreateDisabledAsync(reservation, context.RequestAborted);
            return created.State == ProviderProvisioningState.Disabled && created.Subject is not null
                ? Results.NoContent() : Results.StatusCode(503);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        static IResult CancellationResult(EnrollmentCancellationResult result) => result.Outcome switch
        {
            EnrollmentCancellationOutcome.Denied => Results.StatusCode(403),
            EnrollmentCancellationOutcome.Unavailable => Results.StatusCode(503),
            EnrollmentCancellationOutcome.Cancelled => result.Observation switch
            {
                ProviderProvisioningState.Missing => Results.NoContent(),
                ProviderProvisioningState.Disabled => Results.Ok(),
                ProviderProvisioningState.Unavailable => Results.StatusCode(202),
                ProviderProvisioningState.Conflict => Results.StatusCode(409),
                _ => Results.StatusCode(500)
            },
            _ => Results.StatusCode(500)
        };
        // Status codes only for this disposable probe; no operational HTTP contract.
        void CancelRoute(string route, Guid request, Guid org, VerifiedProvisioningCoordinator service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CancellationResult(await service.CancelAsync(context, request, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        CancelRoute("/cancel-bound", requestId, organization, coordinator);
        CancelRoute("/cancel-missing", missingRequest, organization, coordinator);
        CancelRoute("/cancel-orphan", orphanRequest, organization, coordinator);
        CancelRoute("/cancel-missing-unavailable", missingRequest, organization, unavailableCoordinator);
        CancelRoute("/cancel-wrong-org", requestId, other, coordinator);
        CancelRoute("/cancel-unknown", Guid.Parse(Required("PROBE_DENIED_REQUEST")), organization, coordinator);
        app.MapPost("/reserve-missing", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var (outcome, reservation) = await coordinator.ReserveAsync(context, missingRequest, organization, context.RequestAborted);
            return reservation is null ? Result(new(outcome)) : Results.NoContent();
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/interrupt-orphan", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var (outcome, reservation) = await coordinator.ReserveAsync(context, orphanRequest, organization, context.RequestAborted);
            if (reservation is null) return Result(new(outcome));
            var created = await provider.CreateDisabledAsync(reservation, context.RequestAborted);
            return created.State == ProviderProvisioningState.Disabled && created.Subject is not null
                ? Results.NoContent() : Results.StatusCode(503);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/retry-missing", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, missingRequest, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/retry-orphan", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, orphanRequest, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        static IResult StagingResult(EnrollmentStagingResult result) => result.Outcome switch
        {
            EnrollmentStagingOutcome.Staged when result.AccountId.HasValue => Results.NoContent(),
            EnrollmentStagingOutcome.Unavailable => Results.StatusCode(503),
            EnrollmentStagingOutcome.Conflict => Results.StatusCode(409),
            _ => Results.StatusCode(403)
        };
        void StageRoute(string route, Guid request, Guid org, VerifiedProvisioningCoordinator service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                StagingResult(await service.StageAsync(context, request, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        StageRoute("/stage-target", stageRequest, organization, coordinator);
        StageRoute("/stage-unavailable", stageRequest, organization, unavailableCoordinator);
        StageRoute("/stage-wrong-org", stageRequest, other, coordinator);
        StageRoute("/stage-cancelled", requestId, organization, coordinator);
        app.MapPost("/provision-stage", (Func<HttpContext, Task<IResult>>)(async context =>
            Result(await coordinator.ProvisionAsync(context, stageRequest, organization, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        CancelRoute("/cancel-staged", stageRequest, organization, coordinator);
        var credentialConnection = Required("PROBE_CREDENTIAL_CONNECTION");
        var credentialSetup = new VerifiedCredentialSetup(credentialConnection, introspection, provider);
        var unavailableCredentialSetup = new VerifiedCredentialSetup(credentialConnection, introspection, unavailable);
        CredentialSetupTicket? ticket = null;
        using var wrongTicket = new CredentialSetupTicket(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        static IResult CredentialResult(CredentialSetupOutcome outcome) => outcome switch
        {
            CredentialSetupOutcome.Issued or CredentialSetupOutcome.Claimed or CredentialSetupOutcome.PasswordObserved => Results.NoContent(),
            CredentialSetupOutcome.Unavailable => Results.StatusCode(503),
            CredentialSetupOutcome.Conflict => Results.StatusCode(409),
            _ => Results.StatusCode(403)
        };
        // Fixture only: keep the secret inside the process; no response body,
        // request body, URL, environment variable or log contains the ticket.
        void IssueRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
            {
                var result = await service.IssueAsync(context, request, org, context.RequestAborted);
                if (result.Outcome == CredentialSetupOutcome.Issued)
                {
                    if (ticket is not null || result.Ticket is null)
                    {
                        result.Ticket?.Dispose();
                        throw new InvalidOperationException("Unexpected repeat ticket.");
                    }
                    ticket = result.Ticket;
                }
                else if (result.Ticket is not null)
                {
                    result.Ticket.Dispose();
                    throw new InvalidOperationException("Ticket returned on denial.");
                }
                return CredentialResult(result.Outcome);
            })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        IssueRoute("/credential-issue", stageRequest, organization, credentialSetup);
        IssueRoute("/credential-unavailable", stageRequest, organization, unavailableCredentialSetup);
        IssueRoute("/credential-wrong-org", stageRequest, other, credentialSetup);
        IssueRoute("/credential-cancelled", requestId, organization, credentialSetup);
        app.MapPost("/credential-wrong-claim", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult(await credentialSetup.ClaimAsync(context, stageRequest, organization, wrongTicket, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/credential-claim", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult(await credentialSetup.ClaimAsync(context, stageRequest, organization,
                ticket ?? throw new InvalidOperationException("Missing fixture ticket."), context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        void PasswordRoute(string route, VerifiedCredentialSetup service, bool wrong = false)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await service.WriteInitialPasswordAsync(context, stageRequest, organization,
                    wrong ? wrongTicket : ticket ?? throw new InvalidOperationException("Missing fixture ticket."),
                    context.RequestAborted)))).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        PasswordRoute("/password-write", credentialSetup);
        PasswordRoute("/password-wrong-ticket", credentialSetup, true);
        PasswordRoute("/password-unavailable", unavailableCredentialSetup);
        CredentialSetupTicket? recipientChallenge = null;
        void HandoffIssueRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
            {
                var result = await service.IssueHandoffAsync(context, request, org, context.RequestAborted);
                using var issued = result.Ticket;
                if (result.Outcome == CredentialSetupOutcome.Issued)
                {
                    if (issued is null || recipientChallenge is not null)
                        throw new InvalidOperationException("Unexpected handoff challenge.");
                    // Actual SMTP transfer to a disposable, independently
                    // read recipient mailbox. No human identity claim.
                    var mail = new SecurityMailTransport("127.0.0.1", int.Parse(Required("PROBE_MAIL_PORT")),
                        "security@example.invalid", null, null, disposableLoopback: true);
                    if (!await mail.SendHandoffAsync("recipient@example.invalid", issued, context.RequestAborted))
                        return Results.StatusCode(503);
                    using var recipient = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
                        { Timeout = TimeSpan.FromSeconds(10) };
                    var proof = await recipient.GetStringAsync("http://127.0.0.1:" + int.Parse(Required("PROBE_RECIPIENT_PORT")) + "/handoff",
                        context.RequestAborted);
                    if (proof.Length != 64) throw new InvalidOperationException("Invalid captured handoff code.");
                    recipientChallenge = new CredentialSetupTicket(Convert.FromHexString(proof));
                }
                else if (issued is not null) throw new InvalidOperationException("Challenge returned on denial.");
                return CredentialResult(result.Outcome);
            })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        HandoffIssueRoute("/handoff-issue", stageRequest, organization, credentialSetup);
        HandoffIssueRoute("/handoff-wrong-org", stageRequest, other, credentialSetup);
        HandoffIssueRoute("/handoff-cancelled", requestId, organization, credentialSetup);
        HandoffIssueRoute("/handoff-unavailable", stageRequest, organization, unavailableCredentialSetup);
        app.MapPost("/handoff-confirm", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult(await credentialSetup.ConfirmHandoffAsync(context, stageRequest, organization,
                recipientChallenge ?? throw new InvalidOperationException("Missing fixture challenge."), context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/handoff-wrong-proof", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult(await credentialSetup.ConfirmHandoffAsync(context, stageRequest, organization, wrongTicket, context.RequestAborted))))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        void WitnessRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await service.AttestHandoffAsync(context, request, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        WitnessRoute("/witness", stageRequest, organization, credentialSetup);
        WitnessRoute("/witness-wrong-org", stageRequest, other, credentialSetup);
        WitnessRoute("/witness-cancelled", requestId, organization, credentialSetup);
        WitnessRoute("/witness-unavailable", stageRequest, organization, unavailableCredentialSetup);
        // Simulated recipient chooses a fresh secret in its own buffer.
        // Never place it in an HTTP body, URL, log or environment variable.
        // For the one disposable setup stage, take the simulated recipient's
        // random secret through a private stdin pipe, never command arguments.
        var setupStage = Required("PROBE_COORDINATOR_STAGE");
        byte[] ReadRecipientSecret()
        {
            if (setupStage != "recipient-password")
                return System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            var buffer = new byte[32];
            using var input = Console.OpenStandardInput();
            input.ReadExactly(buffer);
            if (input.ReadByte() != -1) throw new InvalidOperationException("Unexpected fixture input length.");
            return buffer;
        }
        using var recipientPassword = new CredentialSetupTicket(ReadRecipientSecret());
        void RecipientPasswordRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await service.SetRecipientPasswordAsync(context, request, org, recipientPassword, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        RecipientPasswordRoute("/recipient-password", stageRequest, organization, credentialSetup);
        RecipientPasswordRoute("/recipient-password-wrong-org", stageRequest, other, credentialSetup);
        RecipientPasswordRoute("/recipient-password-unavailable", stageRequest, organization, unavailableCredentialSetup);
        void EnableRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await service.EnableRecipientAsync(context, request, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        EnableRoute("/enable-recipient", stageRequest, organization, credentialSetup);
        EnableRoute("/enable-wrong-org", stageRequest, other, credentialSetup);
        EnableRoute("/enable-unavailable", stageRequest, organization, unavailableCredentialSetup);
        app.MapPost("/target-identity", (HttpContext context) =>
        {
            var identity = CustomerBearerAuthentication.GetVerifiedIdentity(context.User);
            return identity is not null && identity.Issuer == authority &&
                identity.Subject == Required("PROBE_TARGET_SUBJECT")
                ? Results.NoContent() : Results.StatusCode(403);
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        void TargetProofRoute(string route, Guid request, Guid org, VerifiedCredentialSetup service)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await service.RecordTargetLoginAsync(context, request, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        TargetProofRoute("/target-proof", stageRequest, organization, credentialSetup);
        TargetProofRoute("/target-proof-wrong-org", stageRequest, other, credentialSetup);
        TargetProofRoute("/target-proof-unavailable", stageRequest, organization, unavailableCredentialSetup);
        TargetProofRoute("/target-proof-cancelled", requestId, organization, credentialSetup);
        var localActivation = new VerifiedLocalActivation(Required("PROBE_LOCAL_ACTIVATION_CONNECTION"), introspection, provider);
        var management = new VerifiedAccountManagement(Required("PROBE_ACCOUNT_MANAGEMENT_CONNECTION"), introspection);
        ActivationActorEvidence? actorEvidence = null;
        Guid issuedSession = Guid.Empty;
        app.MapPost("/capture-actor", (HttpContext context) =>
        {
            actorEvidence = ActivationActorEvidence.Capture(context);
            return actorEvidence is null ? Results.StatusCode(403) : Results.NoContent();
        }).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        void LocalActivationRoute(string route, Guid org)
        {
            app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
                CredentialResult(await localActivation.ActivateAsync(context, actorEvidence, stageRequest, org, context.RequestAborted))))
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        }
        LocalActivationRoute("/activate-local", organization);
        LocalActivationRoute("/activate-local-wrong-org", other);
        app.MapPost("/issue-ordinary", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var result = await management.IssueAsync(context, organization, context.RequestAborted);
            if (result.SessionId is Guid id) issuedSession = id;
            return CredentialResult(result.Outcome);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/list-own", (Func<HttpContext, Task<IResult>>)(async context =>
        {
            var result = await management.ListAsync(context, organization, context.RequestAborted);
            if (result.Sessions is { } sessions && (sessions.GetArrayLength() != 1 ||
                sessions[0].GetProperty("session_id").GetGuid() != issuedSession ||
                !sessions[0].GetProperty("is_current").GetBoolean()))
                throw new InvalidOperationException("Unexpected own-session listing.");
            return CredentialResult(result.Outcome);
        })).RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/revoke-own", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult((await management.RevokeAsync(context, organization, issuedSession, context.RequestAborted)).Outcome)))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        app.MapPost("/suspend-ordinary", (Func<HttpContext, Task<IResult>>)(async context =>
            CredentialResult((await management.SuspendAsync(context, organization, Guid.Parse(Required("PROBE_TARGET_ACCOUNT")), context.RequestAborted)).Outcome)))
            .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
        await app.StartAsync();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()
                ?? throw new InvalidOperationException("Missing probe listener.");
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false })
            {
                BaseAddress = new Uri(addresses.Addresses.Single()), Timeout = TimeSpan.FromSeconds(60)
            };
            async Task Expect(string route, string? token, HttpStatusCode expected)
            {
                using var message = new HttpRequestMessage(HttpMethod.Post, route);
                if (token is not null) message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await client.SendAsync(message);
                if (response.StatusCode != expected)
                    throw new InvalidOperationException($"Coordinator probe {route} HTTP {(int)response.StatusCode} expected {(int)expected}");
            }
            switch (Required("PROBE_COORDINATOR_STAGE"))
            {
                case "interrupt":
                    await Expect("/provision", null, HttpStatusCode.Unauthorized);
                    await Expect("/provision", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/interrupt", actorToken, HttpStatusCode.NoContent);
                    Console.WriteLine("PASS: verified reservation committed before disabled provider creation; interrupted before binding");
                    break;
                case "resume":
                    await Expect("/provision", actorToken, HttpStatusCode.NoContent);
                    await Expect("/provision", actorToken, HttpStatusCode.NoContent);
                    Console.WriteLine("PASS: resumed verified provisioning and exact binding retry");
                    break;
                case "cancel":
                    await Expect("/cancel-bound", null, HttpStatusCode.Unauthorized);
                    await Expect("/cancel-bound", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/cancel-wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/cancel-unknown", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/reserve-missing", actorToken, HttpStatusCode.NoContent);
                    await Expect("/interrupt-orphan", actorToken, HttpStatusCode.NoContent);
                    await Expect("/cancel-missing-unavailable", actorToken, HttpStatusCode.Accepted);
                    await Expect("/retry-missing", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/cancel-missing", actorToken, HttpStatusCode.NoContent);
                    await Expect("/cancel-orphan", actorToken, HttpStatusCode.OK);
                    await Expect("/cancel-bound", actorToken, HttpStatusCode.OK);
                    await Expect("/retry-orphan", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/provision", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: verified cancellation before and after disabled creation and binding; unavailable inspection cannot revive intent");
                    break;
                case "cancel-retry":
                    await Expect("/cancel-missing", actorToken, HttpStatusCode.NoContent);
                    await Expect("/cancel-orphan", actorToken, HttpStatusCode.OK);
                    await Expect("/cancel-bound", actorToken, HttpStatusCode.OK);
                    await Expect("/retry-missing", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/retry-orphan", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/provision", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: read-only cancellation retry observes missing and retained disabled accounts without recreation");
                    break;
                case "stage":
                    await Expect("/stage-target", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/stage-cancelled", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/provision-stage", actorToken, HttpStatusCode.NoContent);
                    await Expect("/stage-target", null, HttpStatusCode.Unauthorized);
                    await Expect("/stage-target", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/stage-wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/stage-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/stage-target", actorToken, HttpStatusCode.NoContent);
                    await Expect("/cancel-staged", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: verified actor stages exact disabled provider account without target login or credential delivery");
                    break;
                case "stage-retry":
                    await Expect("/stage-target", actorToken, HttpStatusCode.NoContent);
                    await Expect("/provision-stage", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/cancel-staged", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: exact verified staging retry cannot recreate or cancel staged account");
                    break;
                case "credential":
                    await Expect("/credential-issue", null, HttpStatusCode.Unauthorized);
                    await Expect("/credential-issue", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/credential-wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-cancelled", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/credential-wrong-claim", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-issue", actorToken, HttpStatusCode.NoContent);
                    await Expect("/password-write", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-issue", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-wrong-claim", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-claim", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/credential-claim", actorToken, HttpStatusCode.NoContent);
                    await Expect("/credential-claim", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-issue", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: verified single-use credential setup authorization issued and claimed without password, delivery or target activation");
                    await Expect("/password-write", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/password-wrong-ticket", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/password-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/password-write", actorToken, HttpStatusCode.NoContent);
                    await Expect("/password-write", actorToken, HttpStatusCode.Conflict);
                    Console.WriteLine("PASS: actual initial temporary password written once and observed on exact disabled account; no delivery or activation");
                    await Expect("/handoff-issue", null, HttpStatusCode.Unauthorized);
                    await Expect("/handoff-issue", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/handoff-wrong-org", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-cancelled", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-unavailable", actorToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/handoff-wrong-proof", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-issue", actorToken, HttpStatusCode.NoContent);
                    await Expect("/handoff-issue", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-wrong-proof", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-confirm", Required("PROBE_LOW_ACTOR_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/handoff-confirm", actorToken, HttpStatusCode.NoContent);
                    await Expect("/handoff-confirm", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: actual SMTP supervised handoff challenge received and confirmed once under exact credential and current MFA; no human identity claim");
                    break;
                case "credential-retry":
                    await Expect("/credential-issue", actorToken, HttpStatusCode.Conflict);
                    await Expect("/credential-wrong-claim", actorToken, HttpStatusCode.Conflict);
                    await Expect("/password-wrong-ticket", actorToken, HttpStatusCode.Conflict);
                    await Expect("/handoff-issue", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-wrong-proof", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: committed authorization cannot be reissued after process and database restart");
                    break;
                case "witness":
                    var witnessToken = Required("PROBE_WITNESS_TOKEN");
                    await Expect("/witness", null, HttpStatusCode.Unauthorized);
                    await Expect("/witness", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/witness", Required("PROBE_WITNESS_LOW_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/witness-wrong-org", witnessToken, HttpStatusCode.Forbidden);
                    await Expect("/witness-cancelled", witnessToken, HttpStatusCode.Forbidden);
                    await Expect("/witness-unavailable", witnessToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/recipient-password", witnessToken, HttpStatusCode.Forbidden);
                    await Expect("/witness", witnessToken, HttpStatusCode.NoContent);
                    await Expect("/witness", witnessToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: distinct scoped MFA witness attests exact handoff once; original actor cannot self-attest");
                    break;
                case "witness-retry":
                    await Expect("/witness", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: independent attestation cannot be replayed after database restart");
                    break;
                case "recipient-password":
                    var recipientWitness = Required("PROBE_WITNESS_TOKEN");
                    await Expect("/recipient-password", null, HttpStatusCode.Unauthorized);
                    await Expect("/recipient-password", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/recipient-password", Required("PROBE_WITNESS_LOW_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/recipient-password-wrong-org", recipientWitness, HttpStatusCode.Forbidden);
                    await Expect("/recipient-password-unavailable", recipientWitness, HttpStatusCode.ServiceUnavailable);
                    await Expect("/recipient-password", recipientWitness, HttpStatusCode.NoContent);
                    await Expect("/recipient-password", recipientWitness, HttpStatusCode.Conflict);
                    Console.WriteLine("PASS: actual recipient-simulated password replaces discarded temporary credential once while account remains disabled");
                    break;
                case "recipient-password-retry":
                    await Expect("/recipient-password", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Conflict);
                    Console.WriteLine("PASS: recipient password replacement denied after process and database restart");
                    break;
                case "enable-no-grant":
                    await Expect("/enable-recipient", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: missing activation grant prevents provider enablement");
                    break;
                case "enable":
                    var enabler = Required("PROBE_WITNESS_TOKEN");
                    await Expect("/enable-recipient", null, HttpStatusCode.Unauthorized);
                    await Expect("/enable-recipient", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/enable-recipient", Required("PROBE_WITNESS_LOW_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/enable-wrong-org", enabler, HttpStatusCode.Forbidden);
                    await Expect("/enable-unavailable", enabler, HttpStatusCode.ServiceUnavailable);
                    await Expect("/enable-recipient", enabler, HttpStatusCode.NoContent);
                    await Expect("/enable-recipient", enabler, HttpStatusCode.Conflict);
                    Console.WriteLine("PASS: exact provider account enabled once after verified credential setup and explicit activation grant");
                    break;
                case "enable-retry":
                    await Expect("/enable-recipient", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Conflict);
                    Console.WriteLine("PASS: external enablement cannot be repeated after process and database restart");
                    break;
                case "target-login":
                    await Expect("/target-identity", Required("PROBE_TARGET_TOKEN"), HttpStatusCode.NoContent);
                    await Expect("/target-identity", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: actual target authorization-code token verified by production bearer middleware");
                    var targetToken = Required("PROBE_TARGET_TOKEN");
                    await Expect("/target-proof", null, HttpStatusCode.Unauthorized);
                    await Expect("/target-proof", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/target-proof", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/target-proof-wrong-org", targetToken, HttpStatusCode.Forbidden);
                    await Expect("/target-proof-cancelled", targetToken, HttpStatusCode.Forbidden);
                    await Expect("/target-proof-unavailable", targetToken, HttpStatusCode.ServiceUnavailable);
                    await Expect("/target-proof", targetToken, HttpStatusCode.NoContent);
                    await Expect("/target-proof", targetToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: exact live target login evidence committed once without local activation");
                    break;
                case "suspension-unavailable":
                    var unavailableReconciler = new ProviderSuspensionReconciler(Required("PROBE_SUSPENSION_CONNECTION"), unavailable);
                    if (await unavailableReconciler.ReconcileAsync(stageRequest, default) != CredentialSetupOutcome.Unavailable)
                        throw new InvalidOperationException("Unavailable provider unexpectedly acknowledged suspension.");
                    Console.WriteLine("PASS: unavailable provider leaves committed local suspension pending");
                    break;
                case "queued-suspension-unavailable":
                    var queuedUnavailable = new QueuedSuspensionReconciler(Required("PROBE_QUEUED_SUSPENSION_CONNECTION"), unavailable);
                    if (await queuedUnavailable.RunOnceAsync(default) != SuspensionWorkOutcome.Pending ||
                        await queuedUnavailable.RunOnceAsync(default) != SuspensionWorkOutcome.Empty)
                        throw new InvalidOperationException("Unavailable queued suspension retried before lease expiry.");
                    Console.WriteLine("PASS: queued suspension outage leaves exact claim pending without immediate retry");
                    break;
                case "suspension-reconcile":
                    var reconciler = new ProviderSuspensionReconciler(Required("PROBE_SUSPENSION_CONNECTION"), provider);
                    if (await reconciler.ReconcileAsync(requestId, default) != CredentialSetupOutcome.Denied ||
                        await reconciler.ReconcileAsync(stageRequest, default) != CredentialSetupOutcome.Denied)
                        throw new InvalidOperationException("Unexpected suspension reconciliation replay outcome.");
                    Console.WriteLine("PASS: exact suspended provider account disabled and observed once; unrelated request and replay denied");
                    break;
                case "local-operations":
                    var liveTarget = Required("PROBE_TARGET_TOKEN");
                    var liveWitness = Required("PROBE_WITNESS_TOKEN");
                    await Expect("/activate-local", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/issue-ordinary", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/capture-actor", Required("PROBE_WITNESS_LOW_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/capture-actor", actorToken, HttpStatusCode.NoContent);
                    await Expect("/activate-local", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/capture-actor", liveWitness, HttpStatusCode.NoContent);
                    await Expect("/activate-local-wrong-org", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/activate-local", liveTarget, HttpStatusCode.NoContent);
                    await Expect("/activate-local", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/issue-ordinary", liveTarget, HttpStatusCode.NoContent);
                    await Expect("/issue-ordinary", liveTarget, HttpStatusCode.NoContent);
                    await Expect("/list-own", liveTarget, HttpStatusCode.NoContent);
                    await Expect("/revoke-own", liveWitness, HttpStatusCode.Forbidden);
                    await Expect("/revoke-own", liveTarget, HttpStatusCode.NoContent);
                    await Expect("/issue-ordinary", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/list-own", liveTarget, HttpStatusCode.Forbidden);
                    await Expect("/suspend-ordinary", Required("PROBE_WITNESS_LOW_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/suspend-ordinary", liveWitness, HttpStatusCode.NoContent);
                    await Expect("/activate-local", liveTarget, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: live atomic local activation, original-auth session issuance, self revocation and scoped MFA suspension");
                    break;
                case "target-proof-retry":
                    await Expect("/target-proof", Required("PROBE_TARGET_TOKEN"), HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: target login evidence cannot be replayed after database restart");
                    break;
                case "target-proof-logged-out":
                    await Expect("/target-proof", Required("PROBE_TARGET_TOKEN"), HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: logged-out target token denied by live provider check");
                    break;
                case "witness-logged-out":
                    await Expect("/witness", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/recipient-password", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    await Expect("/enable-recipient", Required("PROBE_WITNESS_TOKEN"), HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: actual witness provider logout denies attestation");
                    break;
                case "logged-out":
                    await Expect("/provision", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/new", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/cancel-orphan", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/cancel-unknown", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/stage-target", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-issue", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/credential-wrong-claim", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/password-wrong-ticket", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-issue", actorToken, HttpStatusCode.Forbidden);
                    await Expect("/handoff-wrong-proof", actorToken, HttpStatusCode.Forbidden);
                    Console.WriteLine("PASS: actual provider logout denies reservation retry and new request");
                    break;
                default: throw new InvalidOperationException("Unknown coordinator stage.");
            }
        }
        finally { recipientChallenge?.Dispose(); ticket?.Dispose(); await app.StopAsync(); }
    }
}
