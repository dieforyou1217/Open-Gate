namespace OpenGate.Server.Configuration
{
    internal sealed class ServerSettings
    {
        public List<WorkspaceEntry> Workspaces { get; set; } = [];
        public PolicySettings SensitivePolicy { get; set; } = new();
        public LimitSettings Limits { get; set; } = new();
    }
}
