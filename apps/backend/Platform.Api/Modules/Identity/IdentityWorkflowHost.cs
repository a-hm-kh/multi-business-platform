using System.Net;
using Microsoft.EntityFrameworkCore;
using Platform.Api.Foundation;
using Platform.Api.Infrastructure;
using Platform.Api.Modules.Authentication;

namespace Platform.Api.Modules.Identity;

// Explicit separate disposable identity host. It maps only the verified
// session/owner/enrollment/contact/recovery boundaries below. No business
// data, public registration, raw credential returns, recovery-worker endpoint or
// deployment. It deliberately refuses default/production startup.
internal static class IdentityWorkflowHost
{
    internal static bool IsCommand(string[] args)=>args is ["--identity-workflow-host"];
    internal static bool IsAllowed(Func<string,string?> env)=>
        env("SHIFT_IDENTITY_WORKFLOW_ENABLED")=="1" && env("DOTNET_ENVIRONMENT")=="Development" &&
        env("ASPNETCORE_ENVIRONMENT") is null or "Development";

    internal static async Task<int> RunAsync(string[] args)
    {
        if(!IsCommand(args) || !IsAllowed(Environment.GetEnvironmentVariable))
        {
            Console.Error.WriteLine("Disposable identity workflow host is disabled.");
            return 2;
        }
        try
        {
            string Required(string name)=>Environment.GetEnvironmentVariable("SHIFT_IDENTITY_WORKFLOW_"+name) is {Length:>0} value
                ?value:throw new InvalidOperationException("Missing disposable identity configuration.");
            if(!int.TryParse(Required("PORT"),out var port) || port is <1024 or >65535)
                throw new InvalidOperationException("Invalid disposable identity host port.");
            var business=Required("BUSINESS_AUTHORITY");
            var central=Required("ADMIN_AUTHORITY");
            using var customerProvider=new ProviderTokenIntrospection(business,Required("BUSINESS_INTROSPECTION_SECRET"));
            using var administratorProvider=ProviderTokenIntrospection.ForAdministrator(central,Required("ADMIN_INTROSPECTION_SECRET"));
            using var ownerPolicy=new OwnerProviderMfaProvisioner(Required("OWNER_POLICY_CONNECTION"),business,Required("OWNER_POLICY_SECRET"));
            using var provisioningProvider=new ProviderEnrollmentProvisioner(business,Required("ENROLLMENT_PROVIDER_SECRET"));
            using var businessContactReader=new ProviderSecurityContactReader(business,Required("BUSINESS_CONTACT_READER_SECRET"));
            using var adminContactReader=new ProviderSecurityContactReader(central,Required("ADMIN_CONTACT_READER_SECRET"));
            using var customerKeys=new ProviderLogoutKeySource(business);
            using var adminKeys=new ProviderLogoutKeySource(central);
            var customerLogoutWriter=new ProviderLogoutReceiptWriter(Required("BUSINESS_LOGOUT_CONNECTION"));
            var adminLogoutWriter=ProviderLogoutReceiptWriter.ForAdministrator(Required("ADMIN_LOGOUT_CONNECTION"));
            var businessCallback=new ProviderLogoutCallback(customerKeys.ValidateAsync,customerLogoutWriter.ApplyAsync);
            var adminCallback=new ProviderLogoutCallback(adminKeys.ValidateAsync,adminLogoutWriter.ApplyAsync);
            var customerAccounts=new VerifiedAccountManagement(Required("ACCOUNT_MANAGEMENT_CONNECTION"),customerProvider);
            var ownerSessions=new VerifiedOwnerSessionIssuer(Required("OWNER_SESSION_CONNECTION"),customerProvider);
            var sessionControls=new VerifiedCustomerSessionControls(Required("CUSTOMER_SESSION_CONTROLS_CONNECTION"),customerProvider);
            var administratorSessions=new PlatformAdministratorSessions(Required("ADMIN_SESSION_CONNECTION"),administratorProvider);
            var administratorManagement=new PlatformAdministratorSessionManagement(Required("ADMIN_MANAGEMENT_CONNECTION"),administratorProvider);
            var ownerDesignation=new VerifiedOwnerDesignation(Required("OWNER_DESIGNATION_CONNECTION"),business,administratorProvider,ownerPolicy);
            if(!int.TryParse(Required("SMTP_PORT"),out var smtpPort))
                throw new InvalidOperationException("Invalid disposable mail port.");
            // Only a disposable local mailbox transport is accepted here.
            var mail=new SecurityMailTransport("127.0.0.1",smtpPort,Required("SMTP_FROM"),null,null,disposableLoopback:true);
            var coordinator=new VerifiedProvisioningCoordinator(Required("RESERVATION_CONNECTION"),customerProvider,provisioningProvider);
            var credentials=new VerifiedCredentialSetup(Required("CREDENTIAL_SETUP_CONNECTION"),customerProvider,provisioningProvider);
            var handoff=new VerifiedBoundRecipientHandoff(Required("BOUND_HANDOFF_CONNECTION"),customerProvider,provisioningProvider,mail);
            var activation=new VerifiedLocalActivation(Required("LOCAL_ACTIVATION_CONNECTION"),customerProvider,provisioningProvider);
            var enrollment=new VerifiedEnrollmentWorkflow(coordinator,credentials,handoff,activation);
            using var recipientEnrollment=new RecipientOwnedEnrollment(Required("RECIPIENT_OWNED_SETUP_CONNECTION"),customerProvider,credentials,activation,mail);
            var businessContactApproval=new VerifiedInitialContactApproval(Required("CONTACT_APPROVAL_CONNECTION"),businessContactReader,administratorProvider);
            var adminContactApproval=new VerifiedInitialContactApproval(Required("CONTACT_APPROVAL_CONNECTION"),adminContactReader,administratorProvider);
            var businessContactProof=new VerifiedInitialSecurityContact(Required("CONTACT_PROOF_CONNECTION"),customerProvider,mail);
            var adminContactProof=new VerifiedInitialSecurityContact(Required("CONTACT_PROOF_CONNECTION"),administratorProvider,mail);

            using var businessRecoveryProvider=new ProviderRecoveryDispatcher(business,Required("BUSINESS_RECOVERY_READER_SECRET"));
            using var adminRecoveryProvider=new ProviderRecoveryDispatcher(central,Required("ADMIN_RECOVERY_READER_SECRET"));
            var businessRecoveryStart=new VerifiedRecoveryStart(Required("RECOVERY_START_CONNECTION"),businessRecoveryProvider,administratorProvider);
            var adminRecoveryStart=new VerifiedRecoveryStart(Required("RECOVERY_START_CONNECTION"),adminRecoveryProvider,administratorProvider);
            var businessRecoveryCompletion=new VerifiedRecoveryCompletion(Required("RECOVERY_COMPLETION_CONNECTION"),businessRecoveryProvider,customerProvider);
            var adminRecoveryCompletion=new VerifiedRecoveryCompletion(Required("RECOVERY_COMPLETION_CONNECTION"),adminRecoveryProvider,administratorProvider);

            var journalSource=Required("JOURNAL_SOURCE_CONNECTION");
            var journalAccess=Required("JOURNAL_ACCESS_CONNECTION");
            var journalWitness=Required("JOURNAL_WITNESS_CONNECTION");
            var businessJournal=new ProviderSecurityJournal(journalSource,journalAccess,business,journalWitness,readOnly:true);
            var adminJournal=new ProviderSecurityJournal(journalSource,journalAccess,central,journalWitness,readOnly:true);

            var controlRevisions=new ControlSecurityRevisionGuard(journalAccess,journalWitness);

            var builder=WebApplication.CreateBuilder(new WebApplicationOptions{Args=[],EnvironmentName="Development"});
            // Discard external URL/endpoint/logging configuration. Fixed loopback
            // binding; no diagnostics, access logs, swagger or request-body logs.
            builder.Configuration.Sources.Clear();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(options=>
            {
                options.AddServerHeader=false;
                options.Listen(IPAddress.Loopback,port);
                options.Limits.MaxRequestBodySize=32768;
            });
            builder.Services.AddProblemDetails();
            var connection=ControlConnection.Validate(Required("CONTROL_CONNECTION"));
            builder.Services.AddDbContext<ControlDbContext>(o=>o.UseNpgsql(connection).UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking));
            builder.Services.AddSingleton(TimeProvider.System);
            builder.Services.AddScoped<CustomerSessionResolver>();
            builder.Services.AddCustomerBearerAuthentication(business);
            builder.Services.AddPlatformAdministratorAuthentication(central);
            await using var app=builder.Build();
            app.Use(async (context,next)=>
            {
                if(context.Connection.RemoteIpAddress is not { } remote || !IPAddress.IsLoopback(remote) ||
                   !context.Connection.LocalIpAddress!.Equals(IPAddress.Loopback) ||
                   context.Request.Host.Host!="127.0.0.1" || context.Request.Host.Port!=port)
                {
                    context.Response.StatusCode=403;
                    return;
                }
                context.Response.Headers["Cache-Control"]="no-store";
                context.Response.Headers["X-Content-Type-Options"]="nosniff";
                try
                {
                    // Local sign-out and signed backchannel receipts remain
                    // available during an incident; they never grant access.
                    var path=context.Request.Path.Value??"";
                    var denialOnly=path=="/identity/callback/business/logout" ||
                        path=="/identity/callback/platform-admin/logout" ||
                        path=="/identity/platform-admin/sessions/logout" ||
                        (path.StartsWith("/identity/business/",StringComparison.Ordinal) &&
                         path.EndsWith("/sessions/logout",StringComparison.Ordinal) &&
                         path.Split('/').Length==6 && Guid.TryParseExact(path.Split('/')[3],"D",out _));
                    // Cross-realm privileged workflows depend on both streams.
                    // Fail closed on missing source, lag, stale or quarantined
                    // checkpoint. No route accepts a cached positive verdict.
                    if(!denialOnly && (!await controlRevisions.AccessReadyAsync(context.RequestAborted) ||
                       !await businessJournal.AccessReadyAsync(context.RequestAborted) ||
                       !await adminJournal.AccessReadyAsync(context.RequestAborted)))
                    {
                        context.Response.StatusCode=503;
                        return;
                    }
                    // Buffer this bounded disposable identity response until
                    // the committed local revision is independently retained.
                    // Denial operations still run during outage; no false
                    // successful acknowledgement when evidence is unavailable.
                    var output=context.Response.Body;
                    await using var pending=new MemoryStream();
                    context.Response.Body=pending;
                    try
                    {
                        await next(context);
                        if(context.Response.StatusCode is >=200 and <300 &&
                           !await controlRevisions.AwaitCurrentAsync(context.RequestAborted))
                        {
                            if(context.Response.HasStarted){context.Abort();return;}
                            context.Response.StatusCode=503;
                            context.Response.ContentType=null;
                            context.Response.ContentLength=0;
                            return;
                        }
                        if(pending.Length>256*1024){context.Abort();return;}
                        pending.Position=0;
                        context.Response.Body=output;
                        await pending.CopyToAsync(output,context.RequestAborted);
                    }
                    finally{context.Response.Body=output;}
                }
                catch(Exception)
                {
                    if(!context.Response.HasStarted) { context.Response.StatusCode=503; }
                    else context.Abort();
                }
            });
            app.UseAuthentication();
            app.UseAuthorization();
            var customers=app.MapGroup("/identity/business/{organization:guid}")
                .RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
            var admins=app.MapGroup("/identity/platform-admin")
                .RequireAuthorization(PlatformAdministratorAuthentication.IdentityOnlyPolicy);
            customers.MapPost("/sessions/issue",async (HttpContext context,Guid organization,CancellationToken ct)=>
            {
                var result=await customerAccounts.IssueAsync(context,organization,ct);
                if(result.Outcome==CredentialSetupOutcome.Denied)
                    result=await ownerSessions.IssueAsync(context,organization,ct);
                if(result.Outcome==CredentialSetupOutcome.Denied)
                    result=await sessionControls.IssueScopedOperatorAsync(context,organization,ct);
                return Session(result);
            });
            customers.MapPost("/sessions/resolve",async (HttpContext context,Guid organization,CustomerSessionResolver resolver,CancellationToken ct)=>
            {
                var result=await ProviderBoundCustomerAccess.ResolveAsync(context,organization,resolver,customerProvider,ct);
                return result.Session is { } current && result.Outcome==CredentialSetupOutcome.Claimed
                    ?Results.Ok(new{sessionId=current.SessionId})
                    :Outcome(result.Outcome);
            });
            customers.MapGet("/sessions",async (HttpContext context,Guid organization,CancellationToken ct)=>
            {
                var result=await customerAccounts.ListAsync(context,organization,ct);
                if(result.Outcome==CredentialSetupOutcome.Denied) result=await sessionControls.ListOwnerAsync(context,organization,ct);
                return Session(result);
            });
            customers.MapPost("/sessions/{session:guid}/revoke",async (HttpContext context,Guid organization,Guid session,CancellationToken ct)=>
            {
                var result=await customerAccounts.RevokeAsync(context,organization,session,ct);
                if(result.Outcome==CredentialSetupOutcome.Denied) result=await sessionControls.RevokeOwnerAsync(context,organization,session,ct);
                return Session(result);
            });
            customers.MapPost("/sessions/logout",async (HttpContext context,Guid organization,CancellationToken ct)=>
                Session(await sessionControls.LogoutAsync(context,organization,ct)));
            customers.MapGet("/accounts/{account:guid}/sessions",async (HttpContext context,Guid organization,Guid account,CancellationToken ct)=>
                Session(await customerAccounts.ListManagedAsync(context,organization,account,ct)));
            customers.MapPost("/managed-sessions/{session:guid}/revoke",async (HttpContext context,Guid organization,Guid session,CancellationToken ct)=>
                Session(await customerAccounts.RevokeManagedAsync(context,organization,session,ct)));
            customers.MapPost("/accounts/{account:guid}/suspend",async (HttpContext context,Guid organization,Guid account,CancellationToken ct)=>
                Session(await customerAccounts.SuspendAsync(context,organization,account,ct)));

            admins.MapPost("/sessions/issue",async (HttpContext context,CancellationToken ct)=>
                AdminSession(await administratorSessions.IssueAsync(context,ct)));
            admins.MapPost("/sessions/resolve",async (HttpContext context,CancellationToken ct)=>
                AdminSession(await administratorSessions.ResolveAsync(context,ct)));
            admins.MapPost("/sessions/logout",async (HttpContext context,CancellationToken ct)=>
                AdminSession(await administratorSessions.RevokeAsync(context,ct)));
            admins.MapGet("/sessions",async (HttpContext context,CancellationToken ct)=>
                Session(await administratorManagement.ListAsync(context,ct)));
            admins.MapPost("/sessions/{session:guid}/revoke",async (HttpContext context,Guid session,CancellationToken ct)=>
                Session(await administratorManagement.RevokeAsync(context,session,ct)));
            admins.MapPost("/organizations/{organization:guid}/owner-authentication/{account:guid}/{request:guid}",
                async (HttpContext context,Guid organization,Guid account,Guid request,CancellationToken ct)=>
                {
                    var outcome=await ownerDesignation.DesignateAsync(context,request,organization,account,ct);
                    return outcome switch
                    {
                        OwnerDesignationOutcome.ProviderPolicyObserved=>Results.Ok(new{outcome="provider_policy_observed"}),
                        OwnerDesignationOutcome.LocalDesignationRecorded=>Results.Accepted(value:new{outcome="provider_policy_pending"}),
                        OwnerDesignationOutcome.Unavailable=>Results.StatusCode(503),
                        _=>Results.StatusCode(403)
                    };
                });

            // Existing scoped approver is the authorizer. Reservation and target
            // provider subject are server-generated; the request contains only
            // the organization and a workflow correlation UUID.
            customers.MapPost("/enrollments/{request:guid}/prepare",async (HttpContext context,Guid organization,Guid request,CancellationToken ct)=>
            {
                var result=await enrollment.PrepareAsync(context,request,organization,ct);
                return result.Ready?Results.Ok(new{outcome="ready_for_recipient"}):Results.Json(
                    new{step=result.Step.ToString(),outcome=result.Outcome},statusCode:result.Outcome=="Unavailable"?503:409);
            });
            customers.MapPost("/enrollments/{request:guid}/recipient-approval",async (HttpContext context,Guid organization,Guid request,ReviewedRecipient input,CancellationToken ct)=>
                Outcome(await enrollment.ApproveRecipientAsync(context,request,organization,input.ReviewedEmail,input.IndependentEvidence,ct)));
            customers.MapPost("/enrollments/{request:guid}/deliver",async (HttpContext context,Guid organization,Guid request,CancellationToken ct)=>
                Outcome(await enrollment.DeliverRecipientAsync(context,request,organization,ct)));
            customers.MapPost("/enrollments/{request:guid}/confirm",async (HttpContext context,Guid organization,Guid request,ReturnedCode input,CancellationToken ct)=>
            {
                using var code=ReadCode(input.Code);
                return code is null?Results.StatusCode(403):Outcome(await enrollment.ConfirmRecipientAsync(context,request,organization,code,ct));
            });
            customers.MapPost("/enrollments/{request:guid}/cancel",async (HttpContext context,Guid organization,Guid request,CancellationToken ct)=>
            {
                var result=await enrollment.CancelAsync(context,request,organization,ct);
                return result.Outcome==EnrollmentCancellationOutcome.Cancelled?Results.NoContent():
                    Results.StatusCode(result.Outcome==EnrollmentCancellationOutcome.Unavailable?503:403);
            });
            customers.MapPost("/enrollments/{request:guid}/private-setup/issue",
                async (HttpContext context,Guid organization,Guid request,CancellationToken ct)=>
                    Outcome(await recipientEnrollment.IssueAsync(context,request,organization,ct)));
            // Disposable loopback only. No bearer is accepted on the recipient
            // credential request: possession of the second, exact mailbox
            // challenge plus the separately captured verifier authorizes it.
            app.MapPost("/identity/recipient/{organization:guid}/{request:guid}/private-setup",
                async (HttpContext context,Guid organization,Guid request,PrivateRecipientSetup input,CancellationToken ct)=>
                {
                    if(context.Request.Headers.ContainsKey("Authorization")) return Results.StatusCode(403);
                    using var code=ReadCode(input.Code);
                    using var secret=ReadCode(input.Secret);
                    return code is null || secret is null?Results.StatusCode(403):
                        Outcome(await recipientEnrollment.RedeemAsync(request,organization,code,secret,ct));
                }).AllowAnonymous();
            customers.MapPost("/enrollments/{request:guid}/activate",
                async (HttpContext context,Guid organization,Guid request,CancellationToken ct)=>
                    Outcome(await recipientEnrollment.ActivateAsync(context,request,organization,ct)));

            admins.MapPost("/contacts/business/{candidate:guid}/{subject:guid}/approve",async (HttpContext context,Guid candidate,Guid subject,CancellationToken ct)=>
                Outcome(await businessContactApproval.ApproveAsync(context,candidate,subject.ToString("D"),ct)));
            admins.MapPost("/contacts/admin/{candidate:guid}/{subject:guid}/approve",async (HttpContext context,Guid candidate,Guid subject,CancellationToken ct)=>
                Outcome(await adminContactApproval.ApproveAsync(context,candidate,subject.ToString("D"),ct)));
            var businessContacts=app.MapGroup("/identity/business/contacts").RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
            businessContacts.MapPost("/{candidate:guid}/issue",async (HttpContext context,Guid candidate,CancellationToken ct)=>
                Outcome(await businessContactProof.IssueAsync(context,candidate,ct)));
            businessContacts.MapPost("/{candidate:guid}/confirm",async (HttpContext context,Guid candidate,ReturnedCode input,CancellationToken ct)=>
            {
                using var code=ReadCode(input.Code);
                return code is null?Results.StatusCode(403):Outcome(await businessContactProof.ConfirmAsync(context,candidate,code,ct));
            });
            admins.MapPost("/contacts/{candidate:guid}/issue",async (HttpContext context,Guid candidate,CancellationToken ct)=>
                Outcome(await adminContactProof.IssueAsync(context,candidate,ct)));
            admins.MapPost("/contacts/{candidate:guid}/confirm",async (HttpContext context,Guid candidate,ReturnedCode input,CancellationToken ct)=>
            {
                using var code=ReadCode(input.Code);
                return code is null?Results.StatusCode(403):Outcome(await adminContactProof.ConfirmAsync(context,candidate,code,ct));
            });

            // Scoped central fresh-MFA start, then a separate committed
            // worker and provider-side delivery permit. The target's own
            // fresh signed identity is mandatory for completion.
            admins.MapPost("/recovery/business/{recovery:guid}/{subject:guid}/begin",
                async (HttpContext context,Guid recovery,Guid subject,CancellationToken ct)=>
                    Outcome(await businessRecoveryStart.BeginAsync(context,recovery,subject.ToString("D"),ct)));
            admins.MapPost("/recovery/admin/{recovery:guid}/{subject:guid}/begin",
                async (HttpContext context,Guid recovery,Guid subject,CancellationToken ct)=>
                    Outcome(await adminRecoveryStart.BeginAsync(context,recovery,subject.ToString("D"),ct)));
            admins.MapPost("/recovery/{recovery:guid}/complete",
                async (HttpContext context,Guid recovery,CancellationToken ct)=>
                    Outcome(await adminRecoveryCompletion.CompleteAsync(context,recovery,ct)));
            var businessRecovery=app.MapGroup("/identity/business/recovery").RequireAuthorization(CustomerBearerAuthentication.IdentityOnlyPolicy);
            businessRecovery.MapPost("/{recovery:guid}/complete",
                async (HttpContext context,Guid recovery,CancellationToken ct)=>
                    Outcome(await businessRecoveryCompletion.CompleteAsync(context,recovery,ct)));

            // Only cryptographically verified provider logout is anonymous
            // at HTTP level. It is not a user auth or business permission.
            app.MapPost("/identity/callback/business/logout",async (HttpContext context,CancellationToken ct)=>
                Results.StatusCode(await businessCallback.HandleAsync(context.Request,ct))).AllowAnonymous();
            app.MapPost("/identity/callback/platform-admin/logout",async (HttpContext context,CancellationToken ct)=>
                Results.StatusCode(await adminCallback.HandleAsync(context.Request,ct))).AllowAnonymous();

            await app.RunAsync();
            return 0;
        }
        catch(Exception)
        {
            Console.Error.WriteLine("Disposable identity workflow host stopped: configuration or dependency failure.");
            return 2;
        }
    }

    // Request-body models contain no provider nonce, actor subject, target
    // session claim, passwords or token response. No body logging.
    public sealed record ReviewedRecipient(string ReviewedEmail,Guid IndependentEvidence);
    public sealed record ReturnedCode(string Code);
    public sealed class PrivateRecipientSetup
    {
        public string? Code {get;init;}
        public string? Secret {get;init;}
        public override string ToString()=>"[REDACTED]";
    }
    private static CredentialSetupTicket? ReadCode(string? text)
    {
        if(text is null || text.Length!=64 || !text.All(char.IsAsciiHexDigit)) return null;
        return new CredentialSetupTicket(Convert.FromHexString(text));
    }
    private static IResult Outcome(CredentialSetupOutcome outcome)=>outcome switch
    {
        CredentialSetupOutcome.Claimed or CredentialSetupOutcome.Issued or CredentialSetupOutcome.PasswordObserved=>Results.NoContent(),
        CredentialSetupOutcome.Unavailable=>Results.StatusCode(503),
        CredentialSetupOutcome.Conflict=>Results.StatusCode(409),
        _=>Results.StatusCode(403)
    };
    private static IResult Session(SessionManagementResult result)
    {
        if(result.Outcome!=CredentialSetupOutcome.Claimed) return Outcome(result.Outcome);
        if(result.SessionId is Guid session) return Results.Ok(new{sessionId=session});
        if(result.Sessions is { } rows) return Results.Ok(rows);
        return Results.NoContent();
    }
    private static IResult AdminSession(Guid? id)=>id is Guid session?Results.Ok(new{sessionId=session}):Results.StatusCode(403);
}
