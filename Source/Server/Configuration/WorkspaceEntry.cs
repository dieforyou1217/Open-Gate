namespace OpenGate.Server.Configuration
{
    internal sealed class WorkspaceEntry
    {
        public string WorkspaceID { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public string RootPath { get; set; } = string.Empty;

        public bool Enabled { get; set; }
    }
}
