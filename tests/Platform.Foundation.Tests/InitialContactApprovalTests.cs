using System.Net;
using System.Text;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class InitialContactApprovalTests
{
    private sealed class Handler(string profile, HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        internal int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            if (Calls == 1)
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.EndsWith("/protocol/openid-connect/token", request.RequestUri!.AbsolutePath);
                return Task.FromResult(Json(HttpStatusCode.OK, """{"access_token":"fixture","token_type":"Bearer"}"""));
            }
            Assert.Equal(2, Calls);
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Contains("/admin/realms/business/users/", request.RequestUri!.AbsolutePath);
            return Task.FromResult(Json(status, profile));
        }
        private static HttpResponseMessage Json(HttpStatusCode status, string body) => new(status)
        { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    [Theory]
    [InlineData(true,true,false,true)]
    [InlineData(false,true,false,false)]
    [InlineData(true,false,false,false)]
    [InlineData(true,true,true,false)]
    public async Task OnlyExactEnabledVerifiedProfileAccepted(bool enabled, bool verified, bool wrongSubject, bool expected)
    {
        var subject = Guid.NewGuid().ToString("D");
        var profile = System.Text.Json.JsonSerializer.Serialize(new
        { id = wrongSubject ? Guid.NewGuid().ToString("D") : subject, enabled, emailVerified = verified, email = "recipient@example.invalid" });
        using var handler = new Handler(profile);
        using var reader = new ProviderSecurityContactReader("http://127.0.0.1:5081/realms/business", new string('a',64), handler);
        Assert.Equal(expected ? "recipient@example.invalid" : null, await reader.ReadAsync(reader.Authority,subject,default));
        Assert.Equal(2,handler.Calls);
    }

    [Fact]
    public async Task WrongRealmAndUnsafeSubjectNeverRead()
    {
        using var handler = new Handler("{}");
        using var reader = new ProviderSecurityContactReader("http://127.0.0.1:5081/realms/business", new string('a',64), handler);
        Assert.Null(await reader.ReadAsync("http://127.0.0.1:5081/realms/platform-admin", Guid.NewGuid().ToString("D"),default));
        Assert.Null(await reader.ReadAsync(reader.Authority,"../users",default));
        Assert.Equal(0,handler.Calls);
    }

    [Theory]
    [InlineData("platform_runtime")]
    [InlineData("platform_recovery_start_runtime")]
    [InlineData("platform_contact_proof_runtime")]
    public void ApprovalRequiresIndependentRuntime(string role)
    {
        using var reader = new ProviderSecurityContactReader("http://127.0.0.1:5081/realms/business", new string('a',64));
        using var introspection = ProviderTokenIntrospection.ForAdministrator("http://127.0.0.1:5081/realms/platform-admin",new string('b',64));
        Assert.Throws<InvalidOperationException>(() => new VerifiedInitialContactApproval(
            $"Host=127.0.0.1;Database=platform_control;Username={role};Password=fixture",reader,introspection));
    }
}
