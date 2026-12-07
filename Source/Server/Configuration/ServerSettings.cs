namespace OpenGate.Server.Configuration
{
    internal sealed class ServerSettings
    {
        public LimitSettings Limits { get; set; } = new();

        public ReadFilePermissionSettings ReadFile { get; set; } = new();
    }
}
