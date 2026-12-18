using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Platform.Api.Modules.Authentication;
using Platform.Api.Modules.Identity;

namespace Platform.LiveIdentity.Probe;

internal static class LogoutProbe
{
    internal static async Task RunAsync()
    {
        string Required(string name) => Environment.GetEnvironmentVariable(name)
            ?? throw new InvalidOperationException("Missing logout probe input.");
        var authority = Required("PROBE_AUTHORITY");
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri) ||
            uri.Scheme != "http" || uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != "/realms/business" || uri.Query.Length != 0 ||
            uri.Fragment.Length != 0 || uri.UserInfo.Length != 0)
            throw new InvalidOperationException("Unexpected fixture authority.");
        using var http = new HttpClient(new HttpClientHandler
        {
            UseProxy = false, AllowAutoRedirect = false
        }) { Timeout = TimeSpan.FromSeconds(15) };
        var manager = new ConfigurationManager<OpenIdConnectConfiguration>(
            authority + "/.well-known/openid-configuration",
            new OpenIdConnectConfigurationRetriever(),
            new HttpDocumentRetriever(http) { RequireHttps = false });
        var config = await manager.GetConfigurationAsync(CancellationToken.None);
        if (config.Issuer != authority)
            throw new InvalidOperationException("Unexpected discovery issuer.");
        var token = Required("PROBE_LOGOUT_TOKEN");
        async Task<VerifiedProviderLogout?> Validate(string value)
            => await ProviderLogoutValidator.ValidateAsync(value, authority, config.SigningKeys, TimeProvider.System);

        var verified = await Validate(token);
        if (verified is null || verified.Issuer != authority ||
            verified.Subject != Required("PROBE_EXPECTED_SUBJECT") ||
            verified.ProviderSessionId != Required("PROBE_EXPECTED_SID"))
            throw new InvalidOperationException("Live provider logout validation failed.");
        var parts = token.Split('.');
        parts[2] = (parts[2][0] == 'A' ? "B" : "A") + parts[2][1..];
        if (await Validate(string.Join('.', parts)) is not null ||
            await Validate(Required("PROBE_ACCESS_TOKEN")) is not null ||
            await Validate(Required("PROBE_ID_TOKEN")) is not null)
            throw new InvalidOperationException("Invalid logout substitution accepted.");
        Console.WriteLine("PASS: live Keycloak logout event validated using live discovery keys; tampered/access/ID tokens denied");
        // Use the narrow fixture login, not migration/bootstrap/runtime credentials.
        // Four separate concurrent transactions must converge on one receipt.
        var writer = new ProviderLogoutReceiptWriter(Required("PROBE_LOGOUT_CONNECTION"));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = Enumerable.Range(0, 4).Select(async _ =>
        {
            await gate.Task.WaitAsync(deadline.Token);
            return await writer.ApplyAsync(verified, deadline.Token);
        }).ToArray();
        gate.SetResult();
        var results = await Task.WhenAll(attempts);
        if (results.Any(result => !result) || !await writer.ApplyAsync(verified, deadline.Token))
            throw new InvalidOperationException("Concurrent or repeated verified logout receipt failed.");
        Console.WriteLine("PASS: actual verified logout applied by scoped writer with concurrent and repeated delivery");
    }
}
