using Platform.NativeAuth;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class NativeSessionTests
{
    private const string Issuer = "https://identity.example.invalid/realms/business";
    private const string Client = "business-native";
    private static readonly DateTimeOffset Original = DateTimeOffset.FromUnixTimeSeconds(1800000000);
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }
    private sealed class Exchange(Func<string, CancellationToken, Task<VerifiedNativeTokens?>> send) : INativeRefreshExchange
    {
        internal int Calls;
        public Task<VerifiedNativeTokens?> RefreshAsync(string refreshToken, CancellationToken ct)
        { Interlocked.Increment(ref Calls); return send(refreshToken, ct); }
    }
    private static VerifiedNativeTokens Tokens(DateTimeOffset issued, string refresh, string subject = "owner",
        string sid = "device", string? acr = "enrollment-mfa", DateTimeOffset? auth = null)
        => new(Issuer, Client, subject, sid, acr, auth ?? Original, issued, issued.AddMinutes(5), "access-" + refresh, refresh);

    [Fact]
    public async Task ConcurrentRefreshIsSingleFlightAndDeadlineDoesNotExtend()
    {
        var clock = new Clock(Original);
        var exchange = new Exchange(async (old, ct) =>
        {
            Assert.Equal("one", old);
            await Task.Delay(20, ct);
            return Tokens(clock.Now, "two");
        });
        var session = new NativeSession(Issuer, Client, "enrollment-mfa", exchange, clock);
        Assert.True(session.Start(Tokens(Original, "one")));
        clock.Now = Original.AddMinutes(4);
        Assert.Equal("access-one", (await session.GetAccessAsync())?.Token);
        Assert.Equal(0, exchange.Calls);
        clock.Now = Original.AddSeconds(271);
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => session.GetAccessAsync()));
        Assert.All(results, result =>
        {
            Assert.Equal("access-two", result?.Token);
            Assert.Equal(Original.AddHours(12), result?.AbsoluteDeadline);
        });
        Assert.Equal(1, exchange.Calls);
        clock.Now = Original.AddHours(12);
        Assert.Null(await session.GetAccessAsync());
        Assert.Equal(1, exchange.Calls);
    }

    [Theory]
    [InlineData("reuse")]
    [InlineData("subject")]
    [InlineData("sid")]
    [InlineData("auth")]
    [InlineData("acr")]
    [InlineData("null")]
    [InlineData("outage")]
    public async Task AmbiguousOrChangedRotationRequiresInteractiveLogin(string failure)
    {
        var clock = new Clock(Original);
        var exchange = new Exchange((_, _) => failure switch
        {
            "reuse" => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "one")),
            "subject" => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "two", subject: "other")),
            "sid" => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "two", sid: "other")),
            "auth" => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "two", auth: clock.Now)),
            "acr" => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "two", acr: "1")),
            "outage" => Task.FromException<VerifiedNativeTokens?>(new HttpRequestException("fixture outage")),
            _ => Task.FromResult<VerifiedNativeTokens?>(null)
        });
        var session = new NativeSession(Issuer, Client, "enrollment-mfa", exchange, clock);
        Assert.True(session.Start(Tokens(Original, "one")));
        clock.Now = Original.AddMinutes(5);
        Assert.Null(await session.GetAccessAsync());
        Assert.Null(await session.GetAccessAsync());
        Assert.Equal(1, exchange.Calls);
    }

    [Fact]
    public async Task LogoutDuringRefreshCannotResurrectSession()
    {
        var clock = new Clock(Original);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<VerifiedNativeTokens?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var exchange = new Exchange((_, _) => { entered.SetResult(); return release.Task; });
        var session = new NativeSession(Issuer, Client, null, exchange, clock);
        Assert.True(session.Start(Tokens(Original, "one")));
        clock.Now = Original.AddMinutes(5);
        var pending = session.GetAccessAsync();
        await entered.Task;
        session.Invalidate();
        release.SetResult(Tokens(clock.Now, "two"));
        Assert.Null(await pending);
        Assert.Null(await session.GetAccessAsync());
    }

    [Fact]
    public async Task NoIdleTimeoutAndNoRefreshAtAbsoluteBoundary()
    {
        var clock = new Clock(Original);
        var exchange = new Exchange((_, _) => Task.FromResult<VerifiedNativeTokens?>(Tokens(clock.Now, "two")));
        var session = new NativeSession(Issuer, Client, null, exchange, clock);
        Assert.True(session.Start(Tokens(Original, "one")));
        clock.Now = Original.AddHours(11).AddMinutes(59);
        Assert.NotNull(await session.GetAccessAsync());
        Assert.Equal(1, exchange.Calls);
        clock.Now = Original.AddHours(12);
        Assert.Null(await session.GetAccessAsync());
    }
}
