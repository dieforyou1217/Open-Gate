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

        private static ServerSettings NormalizeSettings(ServerSettings Settings)
        {
            Settings.Limits ??= new LimitSettings();
            return Settings;
        }

        private static ServerSettings CreateDefaultSettings()
        {
            return new ServerSettings { Limits = new LimitSettings() };
        }

        private static JsonSerializerOptions CreateJsonOptions()
        {
            return new JsonSerializerOptions
            {
                PropertyNamingPolicy = null,
                PropertyNameCaseInsensitive = true,
                WriteIndented = true,
                ReadCommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            };
        }
    }
}
