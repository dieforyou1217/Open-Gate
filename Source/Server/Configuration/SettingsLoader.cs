using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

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
            if (string.IsNullOrWhiteSpace(Text) || !Path.IsPathRooted(Text))
            {
                throw new InvalidOperationException(
                    "Could not determine the user documents folder for local configuration."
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
                    Save(ServerSettings);
                    return ServerSettings;
                }
                string Contents = File.ReadAllText(ConfigPath);
                using JsonDocument Document = JsonDocument.Parse(Contents);
                EnsureNoDuplicateProperties(Document.RootElement);
                bool Migrated = TryStripLegacyLimitKeys(Contents, out string EffectiveContents);
                ServerSettings? Deserialized = JsonSerializer.Deserialize<ServerSettings>(
                    EffectiveContents,
                    CreateJSONOptions()
                );
                if (Deserialized == null)
                {
                    throw new JsonException("Configuration file must contain a JSON object.");
                }
                ServerSettings Normalized = NormalizeSettings(Deserialized);
                if (Migrated)
                {
                    Save(Normalized);
                }
                return Normalized;
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or JsonException
                    or ArgumentException
                    or NotSupportedException)
            {
                throw new InvalidOperationException("Local configuration could not be loaded.", Ex);
            }
        }

        internal static void Save(ServerSettings Settings)
        {
            _ = Directory.CreateDirectory(GetConfigDirectory());
            string ConfigPath = GetConfigPath();
            string TemporaryPath = ConfigPath + ".tmp";
            string Contents = JsonSerializer.Serialize(Settings, CreateJSONOptions());
            Exception? LastException = null;
            for (int Attempt = 1; Attempt <= 5; Attempt++)
            {
                try
                {
                    if (Attempt % 2 == 1)
                    {
                        File.WriteAllText(TemporaryPath, Contents);
                        File.Move(TemporaryPath, ConfigPath, overwrite: true);
                    }
                    else
                    {
                        // The destination can be held open by a reader that
                        // denies deletion, which defeats the atomic move but
                        // still allows in-place writes. Verify the result so
                        // a partial write never passes as a successful save.
                        File.WriteAllText(ConfigPath, Contents);
                        using JsonDocument Document = JsonDocument.Parse(
                            File.ReadAllText(ConfigPath)
                        );
                    }
                    try
                    {
                        File.Delete(TemporaryPath);
                    }
                    catch (Exception) { }
                    return;
                }
                catch (Exception Ex)
                    when (Ex is IOException or UnauthorizedAccessException or JsonException)
                {
                    LastException = Ex;
                    if (Attempt < 5)
                    {
                        Thread.Sleep(50);
                    }
                }
            }
            throw LastException!;
        }

        private static ServerSettings NormalizeSettings(ServerSettings Settings)
        {
            if (Settings.Limits == null || Settings.ReadFile == null)
            {
                throw new JsonException(
                    "Configuration sections Limits and ReadFile must be objects, not null."
                );
            }
            ValidateLimits(Settings.Limits);
            return Settings;
        }

        private static void ValidateLimits(LimitSettings Limits)
        {
            // Only the defaults are validated: caller-facing maximums were
            // removed (Processor keeps very high anti-crash ceilings), and
            // legacy Max* keys are stripped by the load-time migration.
            RequirePositive(Limits.DefaultLineCount, nameof(LimitSettings.DefaultLineCount));
            RequirePositive(Limits.DefaultByteCount, nameof(LimitSettings.DefaultByteCount));
            RequirePositive(
                Limits.DefaultMaxScanBytes,
                nameof(LimitSettings.DefaultMaxScanBytes)
            );
            RequirePositive(
                Limits.DefaultMaxOutputCharacters,
                nameof(LimitSettings.DefaultMaxOutputCharacters)
            );
            RequirePositive(Limits.DefaultMaxMatches, nameof(LimitSettings.DefaultMaxMatches));
        }

        private static void RequirePositive(int Value, string FieldName)
        {
            if (Value < 1)
            {
                throw new JsonException(FieldName + " must be at least 1.");
            }
        }

        private static readonly string[] LegacyLimitKeys =
        [
            "MaxLineCount",
            "MaxByteCount",
            "MaxScanBytes",
            "MaxOutputCharacters",
            "MaxMatches",
            "SearchContextMaxLines",
        ];

        private static bool TryStripLegacyLimitKeys(string Contents, out string EffectiveContents)
        {
            EffectiveContents = Contents;
            JsonNode? Node = JsonNode.Parse(Contents);
            JsonObject? LimitsNode = null;
            if (Node is JsonObject Root)
            {
                foreach (KeyValuePair<string, JsonNode?> Property in Root)
                {
                    if (
                        string.Equals(Property.Key, "Limits", StringComparison.OrdinalIgnoreCase)
                        && Property.Value is JsonObject LimitsObject
                    )
                    {
                        LimitsNode = LimitsObject;
                        break;
                    }
                }
            }
            if (LimitsNode == null)
            {
                return false;
            }
            List<string> KeysToRemove = [];
            foreach (KeyValuePair<string, JsonNode?> Property in LimitsNode)
            {
                foreach (string LegacyName in LegacyLimitKeys)
                {
                    if (
                        string.Equals(Property.Key, LegacyName, StringComparison.OrdinalIgnoreCase)
                    )
                    {
                        KeysToRemove.Add(Property.Key);
                        break;
                    }
                }
            }
            if (KeysToRemove.Count == 0)
            {
                return false;
            }
            foreach (string Key in KeysToRemove)
            {
                _ = LimitsNode.Remove(Key);
            }
            EffectiveContents = Node!.ToJsonString();
            return true;
        }

        private static void EnsureNoDuplicateProperties(JsonElement Element)
        {
            if (Element.ValueKind == JsonValueKind.Object)
            {
                HashSet<string> Seen = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty Property in Element.EnumerateObject())
                {
                    if (!Seen.Add(Property.Name))
                    {
                        throw new JsonException(
                            "Configuration contains the duplicate property '" + Property.Name + "'."
                        );
                    }
                    EnsureNoDuplicateProperties(Property.Value);
                }
            }
            else if (Element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement Item in Element.EnumerateArray())
                {
                    EnsureNoDuplicateProperties(Item);
                }
            }
        }

        private static ServerSettings CreateDefaultSettings()
        {
            return new ServerSettings { Limits = new LimitSettings() };
        }

        private static JsonSerializerOptions CreateJSONOptions()
        {
            return new JsonSerializerOptions
            {
                PropertyNamingPolicy = null,
                PropertyNameCaseInsensitive = true,
                WriteIndented = true,
                UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            };
        }
    }
}
