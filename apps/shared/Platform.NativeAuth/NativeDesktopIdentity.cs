using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Text;

namespace Platform.NativeAuth;

// Desktop composition of the actual PKCE flow, signed-token verifier and
// rotating session coordinator. No embedded browser, password collection,
// persisted credentials or authentication-driven financial shift mutations.
// Mobile operating-system callback registration remains a separate release gate.
public enum NativeIdentityRealm { Business, BusinessHighAssurance, PlatformAdministrator }

public sealed class NativeDesktopIdentity : IDisposable
{
    private static readonly Uri Redirect = new("http://127.0.0.1:49152/callback");
    private readonly NativeOidcTokenVerifier verifier;
    private readonly OidcRefreshExchange refresh;
    private readonly NativeSession session;
    private readonly NativeAuthorizationCodeFlow flow;
    private readonly object sync = new();
    private CancellationTokenSource? active;
    private bool disposed;
    private bool logoutInProgress;

    public NativeDesktopIdentity(string issuer, NativeIdentityRealm realm, bool allowDisposableLoopback = false)
    {
        if (!Enum.IsDefined(realm) || !Uri.TryCreate(issuer, UriKind.Absolute, out var authority) ||
            authority.AbsolutePath != (realm == NativeIdentityRealm.PlatformAdministrator ? "/realms/platform-admin" : "/realms/business"))
            throw new ArgumentException("Expected exact trusted identity realm.");
        var administrator = realm == NativeIdentityRealm.PlatformAdministrator;
        var client = administrator ? "platform-admin-native" : "business-native";
        var audience = administrator ? "platform-admin-api" : "platform-business-api";
        var assurance = realm == NativeIdentityRealm.Business ? null : "enrollment-mfa";
        verifier = new(issuer, client, audience, allowDisposableLoopback);
        refresh = new(issuer, client, verifier, allowDisposableLoopback);
        session = new(issuer, client, assurance, refresh);
        flow = new(issuer, client, Redirect, assurance, session, verifier, allowDisposableLoopback);
    }

    // Only one browser attempt at a time; bind the registered loopback port
    // before launch. A busy port, callback mismatch, cancellation or ambiguous
    // response leaves no local session. No callback URL is displayed or logged.
    public async Task<bool> SignInAsync(CancellationToken cancellationToken = default)
    {
        CancellationTokenSource attempt;
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (active is not null || logoutInProgress) return false;
            active = attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(TimeSpan.FromMinutes(5));
        }
        var completed = false;
        using var listener = new HttpListener();
        try
        {
            listener.Prefixes.Add("http://127.0.0.1:49152/");
            listener.Start();
            NativeAuthorizationRequest request;
            lock (sync)
            {
                if (disposed || attempt.IsCancellationRequested) return false;
                request = flow.Begin();
                // Use the system browser; do not start a command shell or
                // pass credentials or the callback URI on the command line.
                using var launched = Process.Start(new ProcessStartInfo
                {
                    FileName = request.BrowserUri.AbsoluteUri,
                    UseShellExecute = true
                });
            }
            while (!attempt.IsCancellationRequested)
            {
                var context = await listener.GetContextAsync().WaitAsync(attempt.Token);
                var incoming = context.Request;
                var raw = incoming.RawUrl;
                var callback = incoming.Url;
                if (incoming.HttpMethod != "GET" || incoming.RemoteEndPoint is not { } remote ||
                    !IPAddress.IsLoopback(remote.Address) || incoming.UserHostName != "127.0.0.1:49152" ||
                    callback is null || callback.GetLeftPart(UriPartial.Path) != Redirect.AbsoluteUri ||
                    raw is null || !raw.StartsWith("/callback?", StringComparison.Ordinal) || raw.Length > 8192)
                {
                    Reply(context.Response, 404, "Not found.");
                    continue;
                }
                // The authorization coordinator consumes the exact callback
                // state and code once and verifies both signed tokens.
                completed = await flow.CompleteAsync(callback, attempt.Token);
                Reply(context.Response, completed ? 200 : 400,
                    completed ? "Sign-in completed. Return to the application." :
                                "Sign-in could not be completed. Return to the application.");
                return completed;
            }
            return false;
        }
        catch (Exception ex) when (ex is HttpListenerException or Win32Exception or IOException or
            OperationCanceledException or InvalidOperationException or UnauthorizedAccessException)
        { return false; }
        finally
        {
            try { listener.Close(); }
            catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException) { }
            lock (sync)
            {
                if (!completed) flow.Cancel();
                if (ReferenceEquals(active, attempt)) active = null;
                attempt.Dispose();
            }
        }
    }

    public Task<NativeAccess?> GetAccessAsync(CancellationToken cancellationToken = default)
    {
        lock (sync)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            return session.GetAccessAsync(cancellationToken);
        }
    }

    // Clear local eligibility synchronously, then attempt the configured
    // server denial and provider end-session. The result distinguishes each
    // acknowledgement; it never claims provider readback/receipt success.
    public async Task<NativeSignOutResult> SignOutAsync(NativeIdentityLogoutClient logout,Guid? organization,
        CancellationToken cancellationToken=default)
    {
        ArgumentNullException.ThrowIfNull(logout);
        NativeLogoutMaterial? material;
        lock(sync)
        {
            ObjectDisposedException.ThrowIf(disposed,this);
            if(logoutInProgress) return new(false,false,false);
            active?.Cancel();
            material=session.DetachForLogout();
            flow.Cancel();
            if(material is null) return new(false,false,false);
            logoutInProgress=true;
        }
        try { return await logout.SignOutAsync(material,organization,cancellationToken); }
        finally { lock(sync) logoutInProgress=false; }
    }

    // Immediate local denial on logout, account switch or server revocation.
    // The calling application must separately invoke verified server/provider
    // logout; clearing memory alone is not proof of upstream session removal.
    public void InvalidateLocal()
    {
        lock (sync)
        {
            if (disposed) return;
            active?.Cancel();
            flow.Cancel();
        }
    }

    private static void Reply(HttpListenerResponse response, int status, string message)
    {
        try
        {
            var bytes = Encoding.UTF8.GetBytes(message);
            response.StatusCode = status;
            response.ContentType = "text/plain; charset=utf-8";
            response.Headers["Cache-Control"] = "no-store";
            response.Headers["Referrer-Policy"] = "no-referrer";
            response.Headers["X-Content-Type-Options"] = "nosniff";
            response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
            response.ContentLength64 = bytes.Length;
            response.OutputStream.Write(bytes);
        }
        catch (Exception ex) when (ex is IOException or HttpListenerException or ObjectDisposedException) { }
        finally
        {
            try { response.Close(); }
            catch (Exception ex) when (ex is IOException or HttpListenerException or ObjectDisposedException) { }
        }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            active?.Cancel();
            flow.Dispose();
            refresh.Dispose();
            verifier.Dispose();
        }
    }
}
