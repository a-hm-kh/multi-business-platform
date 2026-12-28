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
        settings.Enlist=false;settings.IncludeErrorDetail=false;settings.PersistSecurityInfo=false;
        settings.Timeout=10;settings.CommandTimeout=15;connection=settings.ConnectionString;
        authority=issuer;root=uri.GetLeftPart(UriPartial.Authority)+"/admin/realms/business";
        authorization=new("Basic",Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId+":"+secret)));
        http=new(handler??new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false})
        {Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=1024*1024};
    }

    internal async Task<bool> EnforceAsync(Guid organization,Guid account,CancellationToken ct)
    {
        if(organization==Guid.Empty || account==Guid.Empty) return false;
        using var limit=CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(45));
        try
        {
            await using var db=new NpgsqlConnection(connection);
            await db.OpenAsync(limit.Token);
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
               await HasDirectRole()!=true) return false;
            await using var observe=new NpgsqlCommand("SELECT control.record_owner_provider_mfa_observation(@org,@account,@iss,@sub,@designation,@role)",db);
            Bind(observe);
            observe.Parameters.AddWithValue("sub",NpgsqlDbType.Text,subject);
            observe.Parameters.AddWithValue("designation",NpgsqlDbType.TimestampTz,designation.ToUniversalTime());
            observe.Parameters.AddWithValue("role",NpgsqlDbType.Uuid,roleUuid);
            return await observe.ExecuteScalarAsync(limit.Token) is true;
        }
        catch(Exception ex) when(ex is NpgsqlException or HttpRequestException or IOException or JsonException or TimeoutException or OperationCanceledException or InvalidOperationException)
        {return false;}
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
