using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Npgsql;
using NpgsqlTypes;

namespace Platform.Api.Modules.Identity;

// Explicit development maintenance only. Never assign a business permission
// or remove an MFA role. The exact account/issuer/subject is resolved from
// the authoritative local owner designation, not an operator's subject input.
internal sealed class OwnerProviderMfaProvisioner : IDisposable
{
    internal const string ClientId="platform-owner-mfa-provisioner";
    internal const string RoleName="shift-owner-mfa-required";
    private readonly string connection,authority,root;
    internal string Authority => authority;
    private readonly AuthenticationHeaderValue authorization;
    private readonly HttpClient http;

    internal OwnerProviderMfaProvisioner(string configuration,string issuer,string secret,HttpMessageHandler? handler=null)
    {
        var settings=new NpgsqlConnectionStringBuilder(configuration);
        if(settings.Database!="platform_control" || settings.Username!="platform_owner_mfa_policy_runtime" ||
           string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password) ||
           !Uri.TryCreate(issuer,UriKind.Absolute,out var uri) || uri.Scheme!="http" || uri.Host!="127.0.0.1" ||
           uri.AbsolutePath!="/realms/business" || uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 ||
           issuer.EndsWith('/') || secret.Length is <32 or >512 ||
           secret.Any(c=>!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.' or '~')))
            throw new InvalidOperationException("Dedicated owner MFA policy configuration required.");
        settings.Pooling=false;settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=10;settings.CommandTimeout=15;connection=settings.ConnectionString;
        authority=issuer;root=uri.GetLeftPart(UriPartial.Authority)+"/admin/realms/business";
        authorization=new("Basic",Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId+":"+secret)));
        http=new(handler??new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false})
        {Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=1024*1024};
    }

    internal Task<bool> EnforceAsync(Guid organization,Guid account,CancellationToken ct)=>ExecuteAsync(organization,account,false,ct);
    internal Task<bool> AuditAsync(Guid organization,Guid account,CancellationToken ct)=>ExecuteAsync(organization,account,true,ct);

    internal async Task<MaintenanceStep> AuditDueAsync(CancellationToken ct)
    {
        try
        {
            var due=new List<(Guid Organization,Guid Account)>();
            await using(var db=new NpgsqlConnection(connection))
            {
                await db.OpenAsync(ct);
                await using var q=new NpgsqlCommand("SELECT organization_id,account_id FROM control.list_due_owner_policy_audits(@iss)",db);
                q.Parameters.AddWithValue("iss",NpgsqlDbType.Text,authority);
                await using var rows=await q.ExecuteReaderAsync(ct);
                while(await rows.ReadAsync(ct))
                {
                    if(due.Count>=16) return MaintenanceStep.Pending;
                    due.Add((rows.GetGuid(0),rows.GetGuid(1)));
                }
            }
            if(due.Count==0) return MaintenanceStep.Empty;
            var failed=false;
            foreach(var target in due)
            {
                ct.ThrowIfCancellationRequested();
                if(!await AuditAsync(target.Organization,target.Account,ct)) failed=true;
            }
            return failed?MaintenanceStep.Pending:MaintenanceStep.Completed;
        }
        catch(Exception ex) when(ex is NpgsqlException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return MaintenanceStep.Pending;}
    }

    private async Task<bool> ExecuteAsync(Guid organization,Guid account,bool auditOnly,CancellationToken ct)
    {
        if(organization==Guid.Empty || account==Guid.Empty) return false;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(90));
        try
        {
            await using var db=new NpgsqlConnection(connection);
            await db.OpenAsync(limit.Token);
            // Serialize explicitly invoked owner policy workers for this account, without holding a transaction across HTTP.
            await using(var gate=new NpgsqlCommand("SELECT pg_advisory_lock(hashtextextended(@account::text,52448))",db))
            {
                gate.Parameters.AddWithValue("account",NpgsqlDbType.Uuid,account);
                await gate.ExecuteNonQueryAsync(limit.Token);
            }
            void Bind(NpgsqlCommand command)
            {
                command.Parameters.AddWithValue("org",NpgsqlDbType.Uuid,organization);
                command.Parameters.AddWithValue("account",NpgsqlDbType.Uuid,account);
                command.Parameters.AddWithValue("iss",NpgsqlDbType.Text,authority);
            }
            string subject;
            DateTimeOffset designation;
            await using(var preflight=new NpgsqlCommand("SELECT subject,designation_at FROM control.resolve_owner_provider_mfa_target(@org,@account,@iss)",db))
            {
                Bind(preflight);
                await using var reader=await preflight.ExecuteReaderAsync(limit.Token);
                if(!await reader.ReadAsync(limit.Token)) return false;
                subject=reader.GetString(0);designation=reader.GetFieldValue<DateTimeOffset>(1);
                if(await reader.ReadAsync(limit.Token) || !Guid.TryParseExact(subject,"D",out var id) || id==Guid.Empty) return false;
            }
            async Task<bool> Invalidate(string reason,CancellationToken cancellation)
            {
                await using var command=new NpgsqlCommand("SELECT control.invalidate_owner_provider_mfa_observation(@org,@account,@iss,@sub,@designation,@reason)",db);
                Bind(command);
                command.Parameters.AddWithValue("sub",NpgsqlDbType.Text,subject);
                command.Parameters.AddWithValue("designation",NpgsqlDbType.TimestampTz,designation.ToUniversalTime());
                command.Parameters.AddWithValue("reason",NpgsqlDbType.Text,reason);
                return await command.ExecuteScalarAsync(cancellation) is true;
            }
            // Never leave an old observation in force while re-enforcing a distributed policy.
            if(!auditOnly && !await Invalidate("policy_reenforcement",limit.Token)) return false;
            var accepted=false;
            try
            {
            using var login=new HttpRequestMessage(HttpMethod.Post,authority+"/protocol/openid-connect/token");
            login.Headers.Authorization=authorization;
            login.Content=new FormUrlEncodedContent(new Dictionary<string,string>{{"grant_type","client_credentials"},{"scope","kc-admin-api"}});
            using var response=await http.SendAsync(login,limit.Token);
            if(response.StatusCode!=HttpStatusCode.OK) return false;
            using var tokens=JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(limit.Token));
            if(!Text(tokens.RootElement,"access_token",out var bearer) || bearer.Length>16384 ||
               !Text(tokens.RootElement,"token_type",out var type) || type!="Bearer") return false;
            var userPath=root+"/users/"+subject;
            HttpRequestMessage Request(HttpMethod method,string path)
            {
                var message=new HttpRequestMessage(method,path);
                message.Headers.Authorization=new AuthenticationHeaderValue("Bearer",bearer);
                message.Headers.CacheControl=new CacheControlHeaderValue{NoStore=true};
                return message;
            }
            async Task<JsonDocument?> Read(string path)
            {
                using var request=Request(HttpMethod.Get,path);
                using var result=await http.SendAsync(request,limit.Token);
                if(result.StatusCode!=HttpStatusCode.OK || result.Content.Headers.ContentType?.MediaType!="application/json") return null;
                return JsonDocument.Parse(await result.Content.ReadAsByteArrayAsync(limit.Token));
            }
            if(!await VerifyBrowserPolicyAsync(root,Read)) return false;
            using var user=await Read(userPath);
            if(user is null || !Text(user.RootElement,"id",out var observedSubject) || observedSubject!=subject ||
               !Single(user.RootElement,"enabled",out var enabled) || enabled.ValueKind!=JsonValueKind.True) return false;
            using var role=await Read(root+"/roles/"+RoleName);
            if(role is null || !Text(role.RootElement,"name",out var roleName) || roleName!=RoleName ||
               !Text(role.RootElement,"id",out var roleId) || !Guid.TryParseExact(roleId,"D",out var roleUuid) || roleUuid==Guid.Empty ||
               !Single(role.RootElement,"composite",out var composite) || composite.ValueKind!=JsonValueKind.False ||
               !Single(role.RootElement,"clientRole",out var clientRole) || clientRole.ValueKind!=JsonValueKind.False) return false;
            // Direct role membership, not arbitrary effective/composite grants.
            async Task<bool?> HasDirectRole()
            {
                using var roles=await Read(userPath+"/role-mappings/realm");
                if(roles is null || roles.RootElement.ValueKind!=JsonValueKind.Array) return null;
                var matches=roles.RootElement.EnumerateArray().Where(x=>Text(x,"name",out var n)&&n==RoleName).ToArray();
                if(matches.Length==0) return false;
                return matches.Length==1 && Text(matches[0],"id",out var id)&&id==roleId ? true : null;
            }
            var present=await HasDirectRole();
            if(present is null) return false;
            if(auditOnly)
            {
                if(present!=true) return false;
                await using var existing=new NpgsqlCommand("SELECT control.record_owner_policy_audit(@org,@account,@iss,@sub,@designation,@role)",db);
                Bind(existing);
                existing.Parameters.AddWithValue("sub",NpgsqlDbType.Text,subject);
                existing.Parameters.AddWithValue("designation",NpgsqlDbType.TimestampTz,designation.ToUniversalTime());
                existing.Parameters.AddWithValue("role",NpgsqlDbType.Uuid,roleUuid);
                accepted=await existing.ExecuteScalarAsync(limit.Token) is true;
                return accepted;
            }
            if(present==false)
            {
                using var assign=Request(HttpMethod.Post,userPath+"/role-mappings/realm");
                assign.Content=new StringContent(JsonSerializer.Serialize(new[]{new{id=roleId,name=RoleName}}),Encoding.UTF8,"application/json");
                using var assigned=await http.SendAsync(assign,limit.Token);
                if(assigned.StatusCode!=HttpStatusCode.NoContent || await HasDirectRole()!=true) return false;
            }
            // Old provider SSO cookies and refresh sessions must not survive
            // the new provider requirement. A later fresh high-assurance
            // login is still required by the local owner issuance boundary.
            using(var logout=Request(HttpMethod.Post,userPath+"/logout"))
            using(var ended=await http.SendAsync(logout,limit.Token))
                if(ended.StatusCode!=HttpStatusCode.NoContent) return false;
            using var sessions=await Read(userPath+"/sessions");
            if(sessions is null || sessions.RootElement.ValueKind!=JsonValueKind.Array || sessions.RootElement.GetArrayLength()!=0 ||
               await HasDirectRole()!=true || !await VerifyBrowserPolicyAsync(root,Read)) return false;
            await using var observe=new NpgsqlCommand("SELECT control.record_owner_provider_mfa_observation(@org,@account,@iss,@sub,@designation,@role)",db);
            Bind(observe);
            observe.Parameters.AddWithValue("sub",NpgsqlDbType.Text,subject);
            observe.Parameters.AddWithValue("designation",NpgsqlDbType.TimestampTz,designation.ToUniversalTime());
            observe.Parameters.AddWithValue("role",NpgsqlDbType.Uuid,roleUuid);
            accepted=await observe.ExecuteScalarAsync(limit.Token) is true;
            return accepted;
            }
            finally
            {
                if(auditOnly && !accepted)
                {
                    // Independent bounded cleanup even if the HTTP/read attempt was cancelled.
                    using var cleanup=new CancellationTokenSource(TimeSpan.FromSeconds(15));
                    if(!await Invalidate("policy_drift_or_unavailable",cleanup.Token))
                        throw new InvalidOperationException("Owner policy denial could not be recorded.");
                }
            }
        }
        catch(Exception ex) when(ex is NpgsqlException or HttpRequestException or IOException or JsonException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return false;}
    }
    // Validate the active provider flow, not just the presence of the owner role.
    // Unknown or changed provider representations fail closed; this is a
    // point-in-time maintenance observation, not a continuous-monitor guarantee.
    private static async Task<bool> VerifyBrowserPolicyAsync(string root,Func<string,Task<JsonDocument?>> read)
    {
        static bool Eq(JsonElement obj,string name,string expected)=>Text(obj,name,out var value)&&value==expected;
        static bool Flag(JsonElement obj,string name,bool expected)=>Single(obj,name,out var value)&&value.ValueKind==(expected?JsonValueKind.True:JsonValueKind.False);
        static bool Number(JsonElement obj,string name,int expected)=>Single(obj,name,out var value)&&value.ValueKind==JsonValueKind.Number&&value.TryGetInt32(out var n)&&n==expected;
        using var realm=await read(root);
        if(realm is null || !Eq(realm.RootElement,"realm","business") || !Flag(realm.RootElement,"enabled",true) ||
           !Eq(realm.RootElement,"browserFlow","shift business browser") ||
           !Number(realm.RootElement,"accessTokenLifespan",300) || !Number(realm.RootElement,"ssoSessionMaxLifespan",43200) ||
           !Number(realm.RootElement,"ssoSessionIdleTimeout",43200) || !Number(realm.RootElement,"clientSessionMaxLifespan",43200) ||
           !Number(realm.RootElement,"clientSessionIdleTimeout",43200) || !Flag(realm.RootElement,"revokeRefreshToken",true) ||
           !Number(realm.RootElement,"refreshTokenMaxReuse",0) ||
           !Single(realm.RootElement,"attributes",out var realmAttrs) || !Text(realmAttrs,"acr.loa.map",out var map)) return false;
        using var acr=JsonDocument.Parse(map);
        if(!Number(acr.RootElement,"enrollment-mfa",2)) return false;
        using var clients=await read(root+"/clients?clientId=business-native");
        if(clients is null || clients.RootElement.ValueKind!=JsonValueKind.Array || clients.RootElement.GetArrayLength()!=1) return false;
        var client=clients.RootElement[0];
        if(!Eq(client,"clientId","business-native") || !Flag(client,"enabled",true) || !Flag(client,"publicClient",true) ||
           !Flag(client,"standardFlowEnabled",true) || !Flag(client,"implicitFlowEnabled",false) ||
           !Flag(client,"directAccessGrantsEnabled",false) || !Flag(client,"serviceAccountsEnabled",false) ||
           !Single(client,"attributes",out var attrs) || !Eq(attrs,"pkce.code.challenge.method","S256") ||
           (Single(client,"authenticationFlowBindingOverrides",out var overrides) &&
            (overrides.ValueKind!=JsonValueKind.Object || overrides.EnumerateObject().Any())) ||
           !Single(client,"redirectUris",out var redirects) || redirects.ValueKind!=JsonValueKind.Array ||
           redirects.GetArrayLength()!=1 || redirects[0].ValueKind!=JsonValueKind.String ||
           redirects[0].GetString()!="http://127.0.0.1:49152/callback") return false;
        var flows=new (string Alias,(string Name,string Requirement,bool Subflow,string? Config)[] Steps)[]
        {
            ("shift business browser",new[]{("shift browser authentication","REQUIRED",true,(string?)null),("shift reject owner without fresh otp","CONDITIONAL",true,(string?)null)}),
            ("shift browser authentication",new[]{("auth-cookie","ALTERNATIVE",false,(string?)null),("shift authentication forms","ALTERNATIVE",true,(string?)null)}),
            ("shift authentication forms",new[]{("shift password assurance","CONDITIONAL",true,(string?)null),("shift otp assurance","CONDITIONAL",true,(string?)null)}),
            ("shift password assurance",new[]{("conditional-level-of-authentication","REQUIRED",false,(string?)"shift-password-loa"),("auth-username-password-form","REQUIRED",false,(string?)null)}),
            ("shift otp assurance",new[]{("conditional-level-of-authentication","REQUIRED",false,(string?)"shift-otp-loa"),("auth-otp-form","REQUIRED",false,(string?)null)}),
            ("shift reject owner without fresh otp",new[]{("conditional-user-role","REQUIRED",false,(string?)"shift-owner-role"),("conditional-sub-flow-executed","REQUIRED",false,(string?)"shift-owner-otp-not-executed"),("deny-access-authenticator","REQUIRED",false,(string?)null)})
        };
        var configs=new Dictionary<string,Dictionary<string,string>>
        {
            ["shift-password-loa"]=new(){{"loa-condition-level","1"},{"loa-max-age","43200"}},
            ["shift-otp-loa"]=new(){{"loa-condition-level","2"},{"loa-max-age","0"}},
            ["shift-owner-role"]=new(){{"condUserRole",RoleName},{"negate","false"}},
            ["shift-owner-otp-not-executed"]=new(){{"flow_to_check","shift otp assurance"},{"check_result","not-executed"}}
        };
        foreach(var flow in flows)
        {
            using var executions=await read(root+"/authentication/flows/"+Uri.EscapeDataString(flow.Alias)+"/executions");
            if(executions is null || executions.RootElement.ValueKind!=JsonValueKind.Array) return false;
            var direct=executions.RootElement.EnumerateArray().Where(e=>Number(e,"level",0)).ToArray();
            if(direct.Length!=flow.Steps.Length) return false;
            for(var i=0;i<direct.Length;i++)
            {
                var step=flow.Steps[i];var observed=direct[i];
                if(!Number(observed,"index",i) || !Eq(observed,"requirement",step.Requirement) ||
                   !Flag(observed,"authenticationFlow",step.Subflow) ||
                   !Eq(observed,step.Subflow?"displayName":"providerId",step.Name)) return false;
                if(step.Config is null) continue;
                if(!Text(observed,"authenticationConfig",out var configId) ||
                   !Guid.TryParseExact(configId,"D",out var parsed) || parsed==Guid.Empty) return false;
                using var config=await read(root+"/authentication/config/"+configId);
                if(config is null || !Eq(config.RootElement,"alias",step.Config) ||
                   !Single(config.RootElement,"config",out var values) || values.ValueKind!=JsonValueKind.Object ||
                   !configs[step.Config].All(p=>Eq(values,p.Key,p.Value))) return false;
            }
        }
        return true;
    }
    private static bool Single(JsonElement obj,string name,out JsonElement value)
    {
        value=default;
        if(obj.ValueKind!=JsonValueKind.Object) return false;
        var found=obj.EnumerateObject().Where(p=>p.NameEquals(name)).ToArray();
        if(found.Length!=1) return false;
        value=found[0].Value;return true;
    }
    private static bool Text(JsonElement obj,string name,out string value)
    {
        value=Single(obj,name,out var item)&&item.ValueKind==JsonValueKind.String?item.GetString()??"":"";
        return !string.IsNullOrWhiteSpace(value);
    }
    public void Dispose()=>http.Dispose();
}
