using System.Text;
using Microsoft.AspNetCore.Http;
using Platform.Api.Modules.Authentication;
using Xunit;

namespace Platform.Foundation.Tests;

public sealed class ProviderLogoutCallbackTests
{
    private static readonly VerifiedProviderLogout Event = new("issuer", "subject", "session", "event");

    private static HttpRequest Request(string body, string method = "POST",
        string? contentType = "application/x-www-form-urlencoded", bool declareLength = true)
    {
        var request = new DefaultHttpContext().Request;
        request.Method = method;
        request.ContentType = contentType;
        var bytes = Encoding.UTF8.GetBytes(body);
        request.Body = new MemoryStream(bytes);
        if (declareLength) request.ContentLength = bytes.Length;
        return request;
    }

    [Theory]
    [InlineData("GET", "application/x-www-form-urlencoded", "logout_token=x", 405)]
    [InlineData("POST", "application/json", "logout_token=x", 415)]
    [InlineData("POST", "multipart/form-data; boundary=x", "logout_token=x", 415)]
    [InlineData("POST", "application/x-www-form-urlencoded; charset=iso-8859-1", "logout_token=x", 415)]
    [InlineData("POST", null, "logout_token=x", 415)]
    [InlineData("POST", "application/x-www-form-urlencoded", "", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "logout_token=", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "logout_token=+", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "logout_token=x&logout_token=y", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "logout_token=x&other=y", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "other=x", 400)]
    [InlineData("POST", "application/x-www-form-urlencoded", "logout_token=é", 400)]
    public async Task InvalidRequestsNeverReachValidationOrStorage(string method, string? contentType, string body, int expected)
    {
        var handler = new ProviderLogoutCallback(
            (_, _) => throw new InvalidOperationException("Unexpected validation"),
            (_, _) => throw new InvalidOperationException("Unexpected persistence"));
        Assert.Equal(expected, await handler.HandleAsync(Request(body, method, contentType), CancellationToken.None));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OversizeBodiesAreRejectedEvenWithoutContentLength(bool declareLength)
    {
        var handler = new ProviderLogoutCallback(
            (_, _) => throw new InvalidOperationException("Unexpected validation"),
            (_, _) => throw new InvalidOperationException("Unexpected persistence"));
        Assert.Equal(413, await handler.HandleAsync(
            Request("logout_token=" + new string('x', 32768), declareLength: declareLength),
            CancellationToken.None));
    }

    [Fact]
    public async Task OversizeTokenIsRejectedBeforeValidation()
    {
        var handler = new ProviderLogoutCallback(
            (_, _) => throw new InvalidOperationException("Unexpected validation"),
            (_, _) => throw new InvalidOperationException("Unexpected persistence"));
        Assert.Equal(400, await handler.HandleAsync(Request("logout_token=" + new string('x', 16385)), CancellationToken.None));
    }

    [Fact]
    public async Task InvalidSignatureNeverReachesStorage()
    {
        var handler = new ProviderLogoutCallback((_, _) => Task.FromResult<VerifiedProviderLogout?>(null),
            (_, _) => throw new InvalidOperationException("Unexpected persistence"));
        Assert.Equal(400, await handler.HandleAsync(Request("logout_token=x"), CancellationToken.None));
    }

    [Theory]
    [InlineData(true, 200)]
    [InlineData(false, 400)]
    public async Task AcknowledgementDependsOnCompletedPersistence(bool accepted, int expected)
    {
        var pending = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new ProviderLogoutCallback((token, _) =>
        {
            Assert.Equal("a.b.c", token);
            return Task.FromResult<VerifiedProviderLogout?>(Event);
        }, (verified, _) =>
        {
            Assert.Same(Event, verified);
            return pending.Task;
        });
        var result = handler.HandleAsync(Request("logout_token=a%2Eb.c"), CancellationToken.None);
        Assert.False(result.IsCompleted);
        pending.SetResult(accepted);
        Assert.Equal(expected, await result);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DependencyFailureIsNotAcknowledged(bool validationFailure)
    {
        var handler = new ProviderLogoutCallback((_, _) => validationFailure
            ? Task.FromException<VerifiedProviderLogout?>(new IOException("fixture"))
            : Task.FromResult<VerifiedProviderLogout?>(Event),
            (_, _) => Task.FromException<bool>(new IOException("fixture")));
        Assert.Equal(503, await handler.HandleAsync(Request("logout_token=x"), CancellationToken.None));
    }

    [Fact]
    public async Task CancellationIsNotAcknowledged()
    {
        using var source = new CancellationTokenSource();
        var handler = new ProviderLogoutCallback((_, _) => Task.FromResult<VerifiedProviderLogout?>(Event),
            (_, ct) =>
            {
                source.Cancel();
                return Task.FromCanceled<bool>(ct);
            });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            handler.HandleAsync(Request("logout_token=x"), source.Token));
    }
}
