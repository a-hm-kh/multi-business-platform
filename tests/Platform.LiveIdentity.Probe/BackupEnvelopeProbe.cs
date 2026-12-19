using System.Security.Cryptography;

namespace Platform.LiveIdentity.Probe;

// Test-only bounded envelope, not a production backup format or key manager.
// Binary input/output via pipes; no plaintext or key in command-line arguments.
internal static class BackupEnvelopeProbe
{
    private static readonly byte[] Header = "PLATFORM-FIXTURE-BACKUP-1"u8.ToArray();
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int MaximumPlaintext = 16 * 1024 * 1024;

    internal static async Task RunAsync(bool encrypt)
    {
        byte[]? key = null;
        byte[]? input = null;
        byte[]? output = null;
        try
        {
            key = Convert.FromHexString(Environment.GetEnvironmentVariable("PROBE_BACKUP_KEY") ?? "");
            if (key.Length != 32)
                throw new CryptographicException();
            using var source = Console.OpenStandardInput();
            using var memory = new MemoryStream();
            var chunk = new byte[8192];
            int count;
            while ((count = await source.ReadAsync(chunk)) != 0)
            {
                if (memory.Length + count > MaximumPlaintext + Header.Length + NonceLength + TagLength)
                    throw new CryptographicException();
                memory.Write(chunk, 0, count);
            }
            input = memory.ToArray();
            CryptographicOperations.ZeroMemory(chunk);
            CryptographicOperations.ZeroMemory(memory.GetBuffer());
            using var cipher = new AesGcm(key, TagLength);
            var overhead = Header.Length + NonceLength + TagLength;
            if (encrypt)
            {
                if (input.Length is 0 or > MaximumPlaintext) throw new CryptographicException();
                output = new byte[overhead + input.Length];
                Header.CopyTo(output, 0);
                RandomNumberGenerator.Fill(output.AsSpan(Header.Length, NonceLength));
                cipher.Encrypt(output.AsSpan(Header.Length, NonceLength), input,
                    output.AsSpan(overhead), output.AsSpan(Header.Length + NonceLength, TagLength), Header);
            }
            else
            {
                if (input.Length <= overhead || !input.AsSpan(0, Header.Length).SequenceEqual(Header))
                    throw new CryptographicException();
                output = new byte[input.Length - overhead];
                cipher.Decrypt(input.AsSpan(Header.Length, NonceLength), input.AsSpan(overhead),
                    input.AsSpan(Header.Length + NonceLength, TagLength), output, Header);
            }
            // Never emit any plaintext before authentication completes.
            using var destination = Console.OpenStandardOutput();
            await destination.WriteAsync(output);
            await destination.FlushAsync();
        }
        catch (Exception error) when (error is CryptographicException or FormatException or IOException)
        {
            Console.Error.WriteLine("Backup fixture operation rejected.");
            Environment.ExitCode = 1;
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (input is not null) CryptographicOperations.ZeroMemory(input);
            if (output is not null) CryptographicOperations.ZeroMemory(output);
        }
    }
}
