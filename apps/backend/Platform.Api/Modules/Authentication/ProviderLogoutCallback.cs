using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Net.Http.Headers;

namespace Platform.Api.Modules.Authentication;

// Not mapped into the application yet. An acknowledgement is safe only after
// signature validation and durable database commit. No token or claim logging.
internal sealed class ProviderLogoutCallback(
    Func<string, CancellationToken, Task<VerifiedProviderLogout?>> validate,
    Func<VerifiedProviderLogout, CancellationToken, Task<bool>> persist)
{
    internal const int MaximumBodyBytes = 32768;

    internal async Task<int> HandleAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        if (!HttpMethods.IsPost(request.Method))
            return StatusCodes.Status405MethodNotAllowed;
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var type) ||
            !string.Equals(type.MediaType.Value, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ||
            (type.Charset.HasValue && !string.Equals(type.Charset.Value, "utf-8", StringComparison.OrdinalIgnoreCase)))
            return StatusCodes.Status415UnsupportedMediaType;
        if (request.ContentLength is > MaximumBodyBytes)
            return StatusCodes.Status413PayloadTooLarge;

        string token;
        try
        {
            using var buffer = new MemoryStream();
            var bytes = new byte[4096];
            while (true)
            {
                var count = await request.Body.ReadAsync(bytes.AsMemory(), cancellationToken);
                if (count == 0) break;
                if (buffer.Length + count > MaximumBodyBytes)
                    return StatusCodes.Status413PayloadTooLarge;
                buffer.Write(bytes, 0, count);
            }
            // JWTs and URL-encoded form bodies use ASCII. Reject ambiguous input.
            var raw = buffer.ToArray();
            if (raw.Any(b => b > 127 || b < 32))
                return StatusCodes.Status400BadRequest;
            var text = Encoding.ASCII.GetString(raw);
            var pair = text.Split('&');
            if (pair.Length != 1 || !pair[0].StartsWith("logout_token=", StringComparison.Ordinal))
                return StatusCodes.Status400BadRequest;
            var fields = QueryHelpers.ParseQuery("?" + text);
            if (fields.Count != 1 || !fields.TryGetValue("logout_token", out var value) ||
                value.Count != 1 || string.IsNullOrWhiteSpace(value[0]) || value[0]!.Length > 16384)
                return StatusCodes.Status400BadRequest;
            token = value[0]!;
        }
        catch (IOException)
        {
            return StatusCodes.Status400BadRequest;
        }
        catch (FormatException)
        {
            return StatusCodes.Status400BadRequest;
        }

        try
        {
            var verified = await validate(token, cancellationToken);
            if (verified is null) return StatusCodes.Status400BadRequest;
            return await persist(verified, cancellationToken)
                ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // No acknowledgement on dependency failures, including unknown
            // commit outcome. Exact event replay is safe. Retry/reconciliation
            // and sanitized metrics are deployment prerequisites.
            return StatusCodes.Status503ServiceUnavailable;
        }
    }
}
