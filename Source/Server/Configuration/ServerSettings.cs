namespace OpenGate.Server.Configuration
{
    internal sealed class ServerSettings
    {
        public LimitSettings Limits { get; set; } = new();
    }
}
