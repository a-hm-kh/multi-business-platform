using Npgsql;

namespace Platform.Api.Foundation;

public static class ControlConnection
{
    public static string Validate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new InvalidOperationException("Control database configuration is required.");

        NpgsqlConnectionStringBuilder settings;
        try { settings = new NpgsqlConnectionStringBuilder(value); }
        catch (ArgumentException)
        {
            // Do not echo configuration or inner exception, which may contain secrets.
            throw new InvalidOperationException("Invalid control database configuration.");
        }

        if (settings.Database != "platform_control" || settings.Username != "platform_runtime" ||
            string.IsNullOrWhiteSpace(settings.Host) || string.IsNullOrWhiteSpace(settings.Password))
            throw new InvalidOperationException("A dedicated platform runtime identity is required.");

        settings.Timeout = 3;
        settings.CommandTimeout = 3;
        settings.IncludeErrorDetail = false;
        settings.PersistSecurityInfo = false;
        return settings.ConnectionString;
    }
}
