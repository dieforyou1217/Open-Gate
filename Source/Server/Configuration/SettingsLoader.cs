using System.Runtime.InteropServices;
using System.Text.Json;

namespace OpenGate.Server.Configuration
{
    internal static class SettingsLoader
    {
        internal static string GetConfigDirectory()
        {
            string Text = Environment.GetFolderPath(Environment.SpecialFolder.Personal);
            if (string.IsNullOrWhiteSpace(Text))
            {
                Text = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    "Documents"
                );
            }
            return Path.Combine(Text, "Open-Gate");
        }

        internal static string GetConfigPath()
        {
            return Path.Combine(GetConfigDirectory(), "Workspace.json");
        }

        internal static ServerSettings LoadOrCreate()
        {
            try
            {
                _ = Directory.CreateDirectory(GetConfigDirectory());
                string ConfigPath = GetConfigPath();
                if (!File.Exists(ConfigPath))
                {
                    ServerSettings ServerSettings = CreateDefaultSettings();
                    string Contents = JsonSerializer.Serialize(ServerSettings, CreateJsonOptions());
                    File.WriteAllText(ConfigPath, Contents);
                    return ServerSettings;
                }
                return NormalizeSettings(
                    JsonSerializer.Deserialize<ServerSettings>(
                        File.ReadAllText(ConfigPath),
                        CreateJsonOptions()
                    ) ?? CreateDefaultSettings()
                );
            }
            catch (Exception Ex)
                when (Ex is IOException or UnauthorizedAccessException or JsonException)
            {
                return CreateDefaultSettings();
            }
        }

        internal static WorkspaceEntry? ResolveWorkspace(ServerSettings Settings, string? WorkspaceID)
        {
            List<WorkspaceEntry> EnabledWorkspaces = GetEnabledWorkspaces(Settings);
            return !string.IsNullOrWhiteSpace(WorkspaceID)
                ? EnabledWorkspaces.FirstOrDefault(
                    Workspace => string.Equals(
                            Workspace.WorkspaceID,
                            WorkspaceID,
                            StringComparison.OrdinalIgnoreCase
                        )
                )
                : EnabledWorkspaces.Count == 1 ? EnabledWorkspaces[0] : null;
        }

        internal static List<WorkspaceEntry> GetEnabledWorkspaces(ServerSettings Settings)
        {
            return [.. (Settings.Workspaces ?? []).Where(Workspace => Workspace?.Enabled ?? false)];
        }

        private static ServerSettings NormalizeSettings(ServerSettings Settings)
        {
            Settings.Workspaces = Settings
                .Workspaces?.Where(Workspace => Workspace != null)
                .ToList()
                ?? [];
            ServerSettings ServerSettings = Settings;
            PolicySettings PolicySettings;
            if (ServerSettings.SensitivePolicy == null)
            {
                PolicySettings = ServerSettings.SensitivePolicy = new PolicySettings();
            }
            PolicySettings = Settings.SensitivePolicy;
            if (PolicySettings.BlockedPatterns == null)
            {
                List<string> List =
                    PolicySettings.BlockedPatterns = new PolicySettings().BlockedPatterns
                ;
            }
            ServerSettings = Settings;
            if (ServerSettings.Limits == null)
            {
                LimitSettings LimitSettings = ServerSettings.Limits = new LimitSettings();
            }
            return Settings;
        }

        private static ServerSettings CreateDefaultSettings()
        {
            ServerSettings ServerSettings = new();
            int Num = 1;
            List<WorkspaceEntry> List = new(Num);
            CollectionsMarshal.SetCount(List, Num);
            CollectionsMarshal.AsSpan(List)[0] = new WorkspaceEntry
            {
                WorkspaceID = "MainWorkspace",
                DisplayName = "Main Workspace",
                RootPath = "C:\\Path\\To\\Your\\Workspace",
                Enabled = false,
            };
            ServerSettings.Workspaces = List;
            ServerSettings.SensitivePolicy = new PolicySettings();
            ServerSettings.Limits = new LimitSettings();
            return ServerSettings;
        }

        private static JsonSerializerOptions CreateJsonOptions()
        {
            return new JsonSerializerOptions
            {
                PropertyNamingPolicy = null,
                WriteIndented = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            };
        }
    }
}
