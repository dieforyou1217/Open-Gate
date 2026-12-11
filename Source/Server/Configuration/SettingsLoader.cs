using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using OpenGate.Server.Security;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace OpenGate.Server.Configuration
{
    internal enum SettingsLoadStatus
    {
        Loaded,
        Created,
        Invalid,
    }

    internal sealed class SettingsLoadResult
    {
        internal SettingsLoadResult(
            SettingsLoadStatus Status,
            ServerSettings? Settings,
            string? ErrorMessage,
            string ConfigPath,
            Exception? LoadException = null
        )
        {
            this.Status = Status;
            this.Settings = Settings;
            this.ErrorMessage = ErrorMessage;
            this.ConfigPath = ConfigPath;
            this.LoadException = LoadException;
        }

        internal SettingsLoadStatus Status { get; }
        internal ServerSettings? Settings { get; }
        internal string? ErrorMessage { get; }
        internal string ConfigPath { get; }
        internal Exception? LoadException { get; }
        internal bool IsUsable => Settings != null && Status != SettingsLoadStatus.Invalid;
    }

    internal enum SettingsUpdateStatus
    {
        Updated,
        AlreadyValid,
        InvalidConfiguration,
        SaveFailed,
    }

    internal sealed class SettingsUpdateResult
    {
        internal SettingsUpdateResult(
            SettingsUpdateStatus Status,
            ServerSettings? Settings,
            string? ErrorMessage,
            string? BackupPath = null
        )
        {
            this.Status = Status;
            this.Settings = Settings;
            this.ErrorMessage = ErrorMessage;
            this.BackupPath = BackupPath;
        }

        internal SettingsUpdateStatus Status { get; }
        internal ServerSettings? Settings { get; }
        internal string? ErrorMessage { get; }
        internal string? BackupPath { get; }
    }

    internal static partial class SettingsLoader
    {
        private static readonly object SettingsSyncLock = new();
        private static Mutex? SettingsMutex;
        private const string ConfigFileName = "Configuration.json";
        private const string PreviousConfigFileName = "config.json";
        private const string LegacyWorkspaceFileName = "Workspace.json";
        private static readonly object ConfigMigrationLock = new();
        private static bool ConfigMigrationChecked;

        internal static string GetConfigDirectory()
        {
            string DirectoryPath = ResolveConfigDirectory();
            EnsureConfigMigrated(DirectoryPath);
            return DirectoryPath;
        }

        private static string ResolveConfigDirectory()
        {
            string? OverrideDirectory = Environment.GetEnvironmentVariable(
                "OPEN_GATE_CONFIG_DIRECTORY"
            );
            if (!string.IsNullOrWhiteSpace(OverrideDirectory))
            {
                if (!Path.IsPathRooted(OverrideDirectory))
                {
                    throw new InvalidOperationException(
                        "OPEN_GATE_CONFIG_DIRECTORY must be an absolute path."
                    );
                }
                return OverrideDirectory;
            }
            string Text = Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData
            );
            if (string.IsNullOrWhiteSpace(Text) || !Path.IsPathRooted(Text))
            {
                throw new InvalidOperationException(
                    "Could not determine the machine-wide app data folder for local configuration."
                );
            }
            return Path.Combine(Text, "Open-Gate");
        }

        private static List<string> GetConfigMigrationCandidates(string DirectoryPath)
        {
            if (
                !string.IsNullOrWhiteSpace(
                    Environment.GetEnvironmentVariable("OPEN_GATE_CONFIG_DIRECTORY")
                )
            )
            {
                return [
                    Path.Combine(DirectoryPath, PreviousConfigFileName),
                    Path.Combine(DirectoryPath, LegacyWorkspaceFileName),
                ];
            }
            List<string> Candidates = [Path.Combine(DirectoryPath, PreviousConfigFileName)];
            string LocalAppData = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData
            );
            if (!string.IsNullOrWhiteSpace(LocalAppData) && Path.IsPathRooted(LocalAppData))
            {
                Candidates.Add(Path.Combine(LocalAppData, "Open-Gate", ConfigFileName));
            }
            string Personal = Environment.GetFolderPath(Environment.SpecialFolder.Personal);
            if (string.IsNullOrWhiteSpace(Personal))
            {
                Personal = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    "Documents"
                );
            }
            if (!string.IsNullOrWhiteSpace(Personal) && Path.IsPathRooted(Personal))
            {
                Candidates.Add(Path.Combine(Personal, "Open-Gate", LegacyWorkspaceFileName));
            }
            return Candidates;
        }

        private static void TryDeleteEmptyDirectory(string? DirectoryPath)
        {
            if (string.IsNullOrEmpty(DirectoryPath) || !Directory.Exists(DirectoryPath))
            {
                return;
            }
            try
            {
                Directory.Delete(DirectoryPath, recursive: false);
            }
            catch (Exception Ex) when (Ex is IOException or UnauthorizedAccessException) { }
        }

        private static void TryDeleteFileAndEmptyDirectory(string PathToDelete)
        {
            try
            {
                if (File.Exists(PathToDelete))
                {
                    File.Delete(PathToDelete);
                }
            }
            catch (Exception Ex) when (Ex is IOException or UnauthorizedAccessException) { }
            TryDeleteEmptyDirectory(Path.GetDirectoryName(PathToDelete));
        }

        // One-time migration to the machine-global configuration file
        // (%ProgramData%\Open-Gate\Configuration.json): an existing
        // global file wins and any previous-name/per-user/legacy
        // leftovers are removed; otherwise the first existing previous
        // config (same folder's old name, then per-user app data, then
        // the legacy Documents file) is copied through a flushed temp
        // file, moved into place, directory-flushed, and its source
        // removed. Any failure leaves the source in place and
        // GetConfigPath falls back to it.

        private static void EnsureConfigMigrated(string DirectoryPath)
        {
            lock (ConfigMigrationLock)
            {
                if (ConfigMigrationChecked)
                {
                    return;
                }
                ConfigMigrationChecked = true;
                try
                {
                    string ActivePath = Path.Combine(DirectoryPath, ConfigFileName);
                    List<string> Candidates = GetConfigMigrationCandidates(DirectoryPath);
                    if (File.Exists(ActivePath))
                    {
                        foreach (string Candidate in Candidates)
                        {
                            if (
                                !string.Equals(
                                    Candidate,
                                    ActivePath,
                                    StringComparison.OrdinalIgnoreCase
                                )
                            )
                            {
                                TryDeleteFileAndEmptyDirectory(Candidate);
                            }
                        }
                        return;
                    }
                    string? SourcePath = Candidates.FirstOrDefault(File.Exists);
                    if (SourcePath == null)
                    {
                        foreach (string Candidate in Candidates)
                        {
                            TryDeleteEmptyDirectory(Path.GetDirectoryName(Candidate));
                        }
                        return;
                    }
                    Directory.CreateDirectory(DirectoryPath);
                    string TempPath = ActivePath + ".migrate-" + Guid.NewGuid().ToString("N");
                    using (FileStream TempStream = new(TempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        using FileStream SourceStream = new(
                            SourcePath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.ReadWrite
                        );
                        SourceStream.CopyTo(TempStream);
                        TempStream.Flush(flushToDisk: true);
                    }
                    File.Move(TempPath, ActivePath, overwrite: false);
                    FlushConfigDirectoryDurable(ActivePath);
                    bool MigratedUsable = false;
                    try
                    {
                        string MigratedContents = File.ReadAllText(ActivePath);
                        ServerSettings ParsedSettings = ParseSettings(
                            MigratedContents,
                            out _
                        );
                        MigratedUsable = true;
                        string CanonicalContents = SerializeSettings(ParsedSettings);
                        if (
                            !string.Equals(
                                MigratedContents,
                                CanonicalContents,
                                StringComparison.Ordinal
                            )
                        )
                        {
                            string NormalizedTempPath =
                                ActivePath + ".migrate-" + Guid.NewGuid().ToString("N") + ".tmp";
                            using (FileStream NormalizedStream = new(
                                NormalizedTempPath,
                                FileMode.CreateNew,
                                FileAccess.Write,
                                FileShare.None
                            ))
                            {
                                byte[] CanonicalBytes = Encoding.UTF8.GetBytes(CanonicalContents);
                                NormalizedStream.Write(
                                    CanonicalBytes,
                                    0,
                                    CanonicalBytes.Length
                                );
                                NormalizedStream.Flush(flushToDisk: true);
                            }
                            File.Move(
                                NormalizedTempPath,
                                ActivePath,
                                overwrite: true
                            );
                            FlushConfigDirectoryDurable(ActivePath);
                        }
                    }
                    catch (Exception Ex)
                        when (Ex is IOException
                            or UnauthorizedAccessException
                            or JsonException
                            or ArgumentException)
                    { }
                    // Legacy sources are deleted only when the migrated
                    // copy demonstrably parses; deleting them after a
                    // failed parse would destroy the only recoverable
                    // originals and leave an invalid authoritative file.

                    if (MigratedUsable)
                    {
                        foreach (string Candidate in Candidates)
                        {
                            if (
                                !string.Equals(
                                    Candidate,
                                    ActivePath,
                                    StringComparison.OrdinalIgnoreCase
                                )
                            )
                            {
                                TryDeleteFileAndEmptyDirectory(Candidate);
                            }
                        }
                    }
                }
                catch (Exception Ex)
                    when (Ex is IOException or UnauthorizedAccessException or ArgumentException)
                { }
            }
        }

        internal static string GetConfigPath()
        {
            string DirectoryPath = GetConfigDirectory();
            string ActivePath = Path.Combine(DirectoryPath, ConfigFileName);
            if (File.Exists(ActivePath))
            {
                return ActivePath;
            }
            foreach (string Candidate in GetConfigMigrationCandidates(DirectoryPath))
            {
                if (File.Exists(Candidate))
                {
                    return Candidate;
                }
            }
            return ActivePath;
        }

        internal static ServerSettings LoadOrCreate()
        {
            SettingsLoadResult Result = LoadOrCreateDetailed();
            if (!Result.IsUsable)
            {
                throw new InvalidOperationException(
                    "Local configuration could not be loaded.",
                    Result.LoadException
                );
            }
            return Result.Settings!;
        }

        internal static SettingsLoadResult LoadOrCreateDetailed()
        {
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return new SettingsLoadResult(
                        SettingsLoadStatus.Invalid,
                        null,
                        "Local configuration recovery is busy.",
                        TryGetConfigPathOrEmpty()
                    );
                }
                try
                {
                    JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(
                        out string? RecoveryError,
                        out _
                    );
                    if (
                        RecoveryStatus is JournalRecoveryStatus.Blocked
                        or JournalRecoveryStatus.Corrupt
                    )
                    {
                        return new SettingsLoadResult(
                            SettingsLoadStatus.Invalid,
                            null,
                            RecoveryError ?? "Local configuration recovery is unresolved.",
                            TryGetConfigPathOrEmpty()
                        );
                    }
                    SettingsLoadResult Result = LoadDetailed(
                        CreateIfMissing: true,
                        out _,
                        out bool Migrated
                    );
                    if (Result.IsUsable && Migrated)
                    {
                        TryStripLegacyKeysOnDisk(Result.ConfigPath);
                    }
                    return Result;
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        internal static SettingsLoadResult LoadExistingDetailed()
        {
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return new SettingsLoadResult(
                        SettingsLoadStatus.Invalid,
                        null,
                        "Local configuration recovery is busy.",
                        TryGetConfigPathOrEmpty()
                    );
                }
                try
                {
                    JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(
                        out string? RecoveryError,
                        out _
                    );
                    if (
                        RecoveryStatus is JournalRecoveryStatus.Blocked
                        or JournalRecoveryStatus.Corrupt
                    )
                    {
                        return new SettingsLoadResult(
                            SettingsLoadStatus.Invalid,
                            null,
                            RecoveryError ?? "Local configuration recovery is unresolved.",
                            TryGetConfigPathOrEmpty()
                        );
                    }
                    return LoadDetailed(CreateIfMissing: false, out _, out _);
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        private static string TryGetConfigPathOrEmpty()
        {
            try
            {
                return GetConfigPath();
            }
            catch (Exception)
            {
                return string.Empty;
            }
        }

        private static SettingsLoadResult LoadDetailed(
            bool CreateIfMissing,
            out string? ContentsSnapshot,
            out bool Migrated
        )
        {
            ContentsSnapshot = null;
            Migrated = false;
            string ConfigPath;
            try
            {
                ConfigPath = GetConfigPath();
            }
            catch (Exception Ex)
            {
                return new SettingsLoadResult(
                    SettingsLoadStatus.Invalid,
                    null,
                    Ex.Message,
                    string.Empty,
                    Ex
                );
            }
            Exception? LastException = null;
            for (int Attempt = 1; Attempt <= 5; Attempt++)
            {
                try
                {
                    _ = Directory.CreateDirectory(GetConfigDirectory());
                    if (!File.Exists(ConfigPath))
                    {
                        if (!CreateIfMissing)
                        {
                            // A cooperative writer replacing the file can
                            // leave a brief instant where the destination
                            // path does not exist; retry before declaring
                            // the configuration missing.

                            LastException = new FileNotFoundException(
                                "Local configuration is missing."
                            );
                            if (Attempt >= 5)
                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigPath,
                                    LastException
                                );
                            }
                            Thread.Sleep(30);
                            continue;
                        }
                        if (File.Exists(GetJournalPath(ConfigPath)))
                        {
                            // A recovery journal appeared after the gate
                            // check: never fall through to first-run
                            // creation while recovery is unresolved.

                            LastException = new IOException(
                                "Local configuration recovery is pending."
                            );
                            if (Attempt >= 5)
                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigPath,
                                    LastException
                                );
                            }
                            Thread.Sleep(30);
                            continue;
                        }
                        ServerSettings CreatedSettings = CreateDefaultSettings();
                        if (!TryCreateSettings(CreatedSettings))
                        {
                            // Another writer created the file first; retry
                            // the load so the existing file is read instead
                            // of being overwritten with defaults.

                            LastException = new IOException(
                                "Local configuration was created by another writer."
                            );
                            if (Attempt >= 5)
                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigPath,
                                    LastException
                                );
                            }
                            Thread.Sleep(30);
                            continue;
                        }
                        ContentsSnapshot = SerializeSettings(CreatedSettings);
                        return new SettingsLoadResult(
                            SettingsLoadStatus.Created,
                            CreatedSettings,
                            null,
                            ConfigPath
                        );
                    }
                    string Contents = ReadConfigContents(ConfigPath);
                    ServerSettings ParsedSettings = ParseSettings(Contents, out Migrated);
                    ContentsSnapshot = Contents;
                    return new SettingsLoadResult(
                        SettingsLoadStatus.Loaded,
                        ParsedSettings,
                        null,
                        ConfigPath
                    );
                }
                catch (Exception Ex)
                    when (Ex is IOException
                        or UnauthorizedAccessException
                        or JsonException
                        or ArgumentException
                        or NotSupportedException)
                {
                    LastException = Ex;
                    if (Attempt >= 5)
                    {
                        return new SettingsLoadResult(
                            SettingsLoadStatus.Invalid,
                            null,
                            Ex.Message,
                            ConfigPath,
                            Ex
                        );
                    }
                    // The file is rewritten by the settings UI and read on
                    // every tool call; a lock or partial write observed here
                    // is usually transient, so retry briefly before failing
                    // closed.

                    Thread.Sleep(30);
                }
            }
            return new SettingsLoadResult(
                SettingsLoadStatus.Invalid,
                null,
                LastException?.Message ?? "Local configuration could not be loaded.",
                ConfigPath,
                LastException
            );
        }

        private static string ReadConfigContents(string ConfigPath)
        {
            using FileStream ConfigStream = new(
                ConfigPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete
            );
            using StreamReader Reader = new(ConfigStream);
            return Reader.ReadToEnd();
        }

        private static ServerSettings ParseSettings(string Contents, out bool Migrated)
        {
            using JsonDocument Document = JsonDocument.Parse(Contents);
            EnsureNoDuplicateProperties(Document.RootElement);
            EnsureRequiredSections(Document.RootElement);
            Migrated = TryStripLegacyLimitKeys(Contents, out string EffectiveContents);
            ServerSettings? Deserialized = JsonSerializer.Deserialize<ServerSettings>(
                EffectiveContents,
                CreateJSONOptions()
            );
            if (Deserialized == null)
            {
                throw new JsonException("Configuration file must contain a JSON object.");
            }
            return NormalizeSettings(Deserialized);
        }

        private static bool TryCreateSettings(ServerSettings Settings)
        {
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return false;
                }
                try
                {
                    _ = Directory.CreateDirectory(GetConfigDirectory());
                    string ConfigPath = GetConfigPath();
                    if (File.Exists(ConfigPath))
                    {
                        return false;
                    }
                    string Contents = SerializeSettings(Settings);
                    string TemporaryPath =
                        ConfigPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                    try
                    {
                        WriteTemporaryContents(TemporaryPath, Contents);
                        // No-overwrite move: fails instead of replacing a
                        // configuration another writer created first.

                        File.Move(TemporaryPath, ConfigPath, overwrite: false);
                        FlushConfigDirectoryDurable(ConfigPath);
                        return true;
                    }
                    catch (Exception Ex)
                        when (Ex is IOException or UnauthorizedAccessException)
                    {
                        try
                        {
                            File.Delete(TemporaryPath);
                        }
                        catch (Exception) { }
                        return false;
                    }
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        private static void TryStripLegacyKeysOnDisk(string ConfigPath)
        {
            JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(out _, out _);
            if (
                RecoveryStatus is JournalRecoveryStatus.Blocked
                or JournalRecoveryStatus.Corrupt
            )
            {
                return;
            }
            // Migration rewrites the latest on-disk contents with legacy
            // keys removed (rather than saving a loaded snapshot), under a
            // deny-write guard held while the snapshot is read and the
            // replacement prepared, with verification after the replace,
            // so a concurrent external edit is re-read and re-stripped
            // instead of being overwritten.

            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return;
                }
                try
                {
                    for (int Attempt = 1; Attempt <= 5; Attempt++)
                    {
                        try
                        {
                            using ConfigGuardHandle? Guard = TryAcquireConfigGuard(
                                ConfigPath
                            );
                            if (Guard == null)
                            {
                                Thread.Sleep(50);
                                continue;
                            }
                            string LatestContents = Guard.ReadSnapshot();
                            if (
                                !TryStripLegacyLimitKeys(
                                    LatestContents,
                                    out string EffectiveContents
                                )
                            )
                            {
                                return;
                            }
                            string ContentsToWrite = EffectiveContents;
                            try
                            {
                                ServerSettings ParsedSettings = ParseSettings(
                                    EffectiveContents,
                                    out _
                                );
                                ContentsToWrite = SerializeSettings(ParsedSettings);
                            }
                            catch (Exception Ex)
                                when (Ex is JsonException
                                    or IOException
                                    or ArgumentException
                                    or NotSupportedException)
                            { }
                            if (
                                !TryWriteContentsGuarded(
                                    Guard,
                                    ConfigPath,
                                    ContentsToWrite,
                                    out string JournalError,
                                    out _
                                )
                            )
                            {
                                throw new IOException(JournalError);
                            }
                            return;
                        }
                        catch (Exception Ex)
                            when (Ex is IOException
                                or UnauthorizedAccessException
                                or JsonException)
                        {
                            if (Attempt >= 5)
                            {
                                // The normalized settings remain valid in
                                // memory and the strip is retried on the
                                // next load, so a failed migration rewrite
                                // never invalidates this load.

                                return;
                            }
                            Thread.Sleep(50);
                        }
                    }
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        internal static SettingsUpdateResult UpdateSettings(Action<ServerSettings> Mutator)
        {
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return new SettingsUpdateResult(
                        SettingsUpdateStatus.SaveFailed,
                        null,
                        "Timed out waiting to update local configuration."
                    );
                }
                try
                {
                    string? PendingIntendedContents = null;
                    string? PendingTransactionId = null;
                    for (int Attempt = 1; Attempt <= 5; Attempt++)
                    {
                        JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(
                            out string? RecoveryError,
                            out string? RecoveredTransactionID
                        );
                        if (
                            RecoveryStatus is JournalRecoveryStatus.Blocked
                            or JournalRecoveryStatus.Corrupt
                        )
                        {
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.InvalidConfiguration,
                                null,
                                RecoveryError
                                    ?? "Local configuration recovery is unresolved."
                            );
                        }
                        SettingsLoadResult Current = LoadDetailed(
                            CreateIfMissing: false,
                            out string? ContentsSnapshot,
                            out _
                        );
                        if (!Current.IsUsable)
                        {
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.InvalidConfiguration,
                                null,
                                Current.ErrorMessage
                                    ?? "Local configuration could not be loaded."
                            );
                        }
                        if (
                            PendingIntendedContents != null
                            && RecoveryStatus == JournalRecoveryStatus.Recovered
                            && string.Equals(
                                ContentsSnapshot,
                                PendingIntendedContents,
                                StringComparison.Ordinal
                            )
                            && (
                                string.IsNullOrEmpty(RecoveredTransactionID)
                                || string.Equals(
                                    RecoveredTransactionID,
                                    PendingTransactionId,
                                    StringComparison.Ordinal
                                )
                            )
                        )
                        {
                            // The previous attempt's journal was replayed by
                            // the recovery gate above, so its mutation is
                            // already applied exactly once; do not reapply.

                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.Updated,
                                Current.Settings,
                                null
                            );
                        }
                        ServerSettings UpdatedSettings = Current.Settings!;
                        try
                        {
                            Mutator(UpdatedSettings);
                            _ = NormalizeSettings(UpdatedSettings);
                        }
                        catch (Exception Ex)
                        {
                            // A faulty mutation must fail the save closed
                            // (file untouched) rather than crash the UI.

                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.SaveFailed,
                                null,
                                Ex.Message
                            );
                        }
                        string IntendedContents = SerializeSettings(UpdatedSettings);
                        PendingIntendedContents = IntendedContents;
                        string AttemptTransactionID = string.Empty;
                        try
                        {
                            // Hold a deny-write guard on the destination
                            // across snapshot comparison, the write itself,
                            // and verification. The write goes through the
                            // guarded handle (the same file object), so
                            // identity, hard links, and metadata are
                            // preserved by construction, no pathname
                            // operation occurs after the guard is taken,
                            // and non-cooperating writers are share-denied
                            // for the whole update. Readers opening the
                            // file during the brief guarded write retry
                            // and then observe the complete new contents.

                            using ConfigGuardHandle? Guard = TryAcquireConfigGuard(
                                Current.ConfigPath
                            );
                            if (Guard == null)
                            {
                                if (Attempt >= 5)
                                {
                                    return new SettingsUpdateResult(
                                        SettingsUpdateStatus.SaveFailed,
                                        null,
                                        "Local configuration is busy."
                                    );
                                }
                                Thread.Sleep(50);
                                continue;
                            }
                            string LatestContents;
                            try
                            {
                                LatestContents = Guard.ReadSnapshot();
                            }
                            catch (Exception Ex)
                                when (Ex is IOException or UnauthorizedAccessException)
                            {
                                if (Attempt >= 5)
                                {
                                    return new SettingsUpdateResult(
                                        SettingsUpdateStatus.SaveFailed,
                                        null,
                                        Ex.Message
                                    );
                                }
                                Thread.Sleep(50);
                                continue;
                            }
                            if (
                                !string.Equals(
                                    LatestContents,
                                    ContentsSnapshot,
                                    StringComparison.Ordinal
                                )
                            )
                            {
                                continue;
                            }
                            bool GuardedWriteOk = TryWriteContentsGuarded(
                                Guard,
                                Current.ConfigPath,
                                IntendedContents,
                                out string JournalError,
                                out AttemptTransactionID
                            );
                            if (AttemptTransactionID.Length > 0)
                            {
                                PendingTransactionId = AttemptTransactionID;
                            }
                            if (!GuardedWriteOk)
                            {
                                throw new IOException(JournalError);
                            }
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.Updated,
                                UpdatedSettings,
                                null
                            );
                        }
                        catch (Exception Ex)
                            when (Ex is IOException or UnauthorizedAccessException)
                        {
                            if (AttemptTransactionID.Length > 0)
                            {
                                PendingTransactionId = AttemptTransactionID;
                            }
                            if (Attempt >= 5)
                            {
                                return new SettingsUpdateResult(
                                    SettingsUpdateStatus.SaveFailed,
                                    null,
                                    Ex.Message
                                );
                            }
                            Thread.Sleep(50);
                        }
                    }
                    return new SettingsUpdateResult(
                        SettingsUpdateStatus.SaveFailed,
                        null,
                        "Local configuration changed repeatedly during update."
                    );
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        internal static SettingsUpdateResult ResetToRestrictiveDefaults()
        {
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    return new SettingsUpdateResult(
                        SettingsUpdateStatus.SaveFailed,
                        null,
                        "Timed out waiting to reset local configuration."
                    );
                }
                try
                {
                    for (int Attempt = 1; Attempt <= 5; Attempt++)
                    {
                        SettingsLoadResult Current = LoadExistingDetailed();
                        if (Current.IsUsable)
                        {
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.AlreadyValid,
                                Current.Settings,
                                null
                            );
                        }
                        string ConfigPath = Current.ConfigPath;
                        if (string.IsNullOrWhiteSpace(ConfigPath))
                        {
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.SaveFailed,
                                null,
                                Current.ErrorMessage
                                    ?? "Local configuration path could not be determined."
                            );
                        }
                        ServerSettings RestrictiveSettings = CreateRestrictiveSettings();
                        string IntendedContents = SerializeSettings(RestrictiveSettings);
                        string TemporaryPath =
                            ConfigPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                        string? AttemptBackupPath = null;
                        try
                        {
                            _ = Directory.CreateDirectory(GetConfigDirectory());
                            if (!File.Exists(ConfigPath))
                            {
                                ResolvePendingJournalForReset(ConfigPath);
                                if (!TryWriteJournal(ConfigPath, IntendedContents, out _))
                                {
                                    throw new IOException(
                                        "Local configuration journal could not be written."
                                    );
                                }
                                WriteTemporaryContents(TemporaryPath, IntendedContents);
                                try
                                {
                                    File.Move(TemporaryPath, ConfigPath, overwrite: false);
                                }
                                catch (Exception Ex)
                                    when (Ex is IOException
                                        or UnauthorizedAccessException)
                                {
                                    try
                                    {
                                        File.Delete(TemporaryPath);
                                    }
                                    catch (Exception) { }
                                    if (Attempt >= 5)
                                    {
                                        return new SettingsUpdateResult(
                                            SettingsUpdateStatus.SaveFailed,
                                            null,
                                            Ex.Message,
                                            AttemptBackupPath
                                        );
                                    }
                                    Thread.Sleep(50);
                                    continue;
                                }
                                string VerifiedMissingContents = ReadConfigContents(
                                    ConfigPath
                                );
                                if (
                                    string.Equals(
                                        VerifiedMissingContents,
                                        IntendedContents,
                                        StringComparison.Ordinal
                                    )
                                )
                                {
                                    try
                                    {
                                        File.Delete(GetJournalPath(ConfigPath));
                                    }
                                    catch (Exception) { }
                                    return new SettingsUpdateResult(
                                        SettingsUpdateStatus.Updated,
                                        RestrictiveSettings,
                                        null,
                                        AttemptBackupPath
                                    );
                                }
                                continue;
                            }
                            using ConfigGuardHandle? Guard = TryAcquireConfigGuard(
                                ConfigPath
                            );
                            if (Guard == null)
                            {
                                if (Attempt >= 5)
                                {
                                    return new SettingsUpdateResult(
                                        SettingsUpdateStatus.SaveFailed,
                                        null,
                                        "Local configuration is busy.",
                                        AttemptBackupPath
                                    );
                                }
                                Thread.Sleep(50);
                                continue;
                            }
                            byte[] SnapshotBytes = Guard.ReadSnapshotBytes();
                            string SnapshotContents = Encoding.UTF8.GetString(
                                SnapshotBytes
                            );
                            try
                            {
                                ServerSettings RepairedSettings = ParseSettings(
                                    SnapshotContents,
                                    out _
                                );
                                ResolvePendingJournalForReset(ConfigPath);
                                return new SettingsUpdateResult(
                                    SettingsUpdateStatus.AlreadyValid,
                                    RepairedSettings,
                                    null,
                                    AttemptBackupPath
                                );
                            }
                            catch (Exception Ex)
                                when (Ex is IOException
                                    or UnauthorizedAccessException
                                    or JsonException
                                    or ArgumentException
                                    or NotSupportedException)
                            {
                                // Still invalid under the guard; proceed
                                // with the explicit reset below.
                            }
                            // The backup is taken per attempt from the
                            // exact guarded snapshot bytes being replaced,
                            // so a retry after an external change backs up
                            // the contents that attempt actually overwrites.

                            AttemptBackupPath = CreateBackupPath(ConfigPath);
                            using (
                                FileStream BackupStream = new(
                                    AttemptBackupPath,
                                    FileMode.CreateNew,
                                    FileAccess.Write,
                                    FileShare.None
                                )
                            )
                            {
                                BackupStream.Write(
                                    SnapshotBytes,
                                    0,
                                    SnapshotBytes.Length
                                );
                                BackupStream.Flush(flushToDisk: true);
                            }
                            byte[] BackupVerifiedBytes = File.ReadAllBytes(
                                AttemptBackupPath
                            );
                            if (!BackupVerifiedBytes.SequenceEqual(SnapshotBytes))
                            {
                                try
                                {
                                    File.Delete(AttemptBackupPath);
                                }
                                catch (Exception) { }
                                throw new IOException(
                                    "Local configuration backup verification failed."
                                );
                            }
                            ResolvePendingJournalForReset(ConfigPath);
                            if (
                                !TryWriteContentsGuarded(
                                    Guard,
                                    ConfigPath,
                                    IntendedContents,
                                    out string JournalError,
                                    out _
                                )
                            )
                            {
                                throw new IOException(JournalError);
                            }
                            return new SettingsUpdateResult(
                                SettingsUpdateStatus.Updated,
                                RestrictiveSettings,
                                null,
                                AttemptBackupPath
                            );
                        }
                        catch (Exception Ex)
                            when (Ex is IOException
                                or UnauthorizedAccessException
                                or ArgumentException
                                or NotSupportedException)
                        {
                            try
                            {
                                File.Delete(TemporaryPath);
                            }
                            catch (Exception) { }
                            if (Attempt >= 5)
                            {
                                return new SettingsUpdateResult(
                                    SettingsUpdateStatus.SaveFailed,
                                    null,
                                    Ex.Message,
                                    AttemptBackupPath
                                );
                            }
                            Thread.Sleep(50);
                        }
                    }
                    return new SettingsUpdateResult(
                        SettingsUpdateStatus.SaveFailed,
                        null,
                        "Local configuration changed repeatedly during reset."
                    );
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        private static string CreateBackupPath(string ConfigPath)
        {
            string Timestamp = DateTime.UtcNow.ToString(
                "yyyyMMddHHmmssfff",
                CultureInfo.InvariantCulture
            );
            string BackupPath = ConfigPath + ".corrupt-" + Timestamp;
            if (!File.Exists(BackupPath))
            {
                return BackupPath;
            }
            return BackupPath + "-" + Guid.NewGuid().ToString("N");
        }

        private static void WriteTemporaryContents(string TemporaryPath, string Contents)
        {
            using (
                FileStream TemporaryStream = new(
                    TemporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                )
            )
            {
                using StreamWriter Writer = new(TemporaryStream);
                Writer.Write(Contents);
                Writer.Flush();
                // StreamWriter.Flush only reaches the OS; force the
                // file data durable before the temp file is moved into
                // place, so a crash cannot leave an empty/partial
                // Configuration.json behind a surviving directory entry.

                TemporaryStream.Flush(flushToDisk: true);
            }
        }

        private enum JournalRecoveryStatus
        {
            NoPendingJournal,
            Recovered,
            Blocked,
            Corrupt,
        }

        private enum JournalReadStatus
        {
            Valid,
            Invalid,
            Missing,
            Unreadable,
        }

        private static string GetJournalPath(string ConfigPath)
        {
            return ConfigPath + ".journal";
        }

        private static bool IsConfigDirectoryTrusted(string ConfigPath)
        {
            try
            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigPath);
                if (string.IsNullOrEmpty(DirectoryPath) || !Directory.Exists(DirectoryPath))
                {
                    return false;
                }
                FileAttributes Attributes = File.GetAttributes(DirectoryPath);
                return (Attributes & FileAttributes.ReparsePoint) == 0;
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or ArgumentException
                    or NotSupportedException)
            {
                return false;
            }
        }

        private static bool IsOrphanedTemporaryConfigFile(string FilePath)
        {
            string FileName = Path.GetFileName(FilePath);
            const string Prefix = ConfigFileName + ".";
            if (!FileName.StartsWith(Prefix, StringComparison.Ordinal))
            {
                return false;
            }
            string Remainder = FileName[Prefix.Length..];
            string? Middle = null;
            if (Remainder.EndsWith(".tmp", StringComparison.Ordinal))
            {
                Middle = Remainder[..^4];
            }
            else if (Remainder.EndsWith(".bak", StringComparison.Ordinal))
            {
                Middle = Remainder[..^4];
            }
            return Middle != null && Guid.TryParseExact(Middle, "N", out _);
        }

        private static bool HasOrphanedTemporaryFiles(string ConfigPath)
        {
            try
            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigPath);
                if (string.IsNullOrEmpty(DirectoryPath) || !Directory.Exists(DirectoryPath))
                {
                    return false;
                }
                return Directory
                    .EnumerateFiles(DirectoryPath, ConfigFileName + ".*")
                    .Any(IsOrphanedTemporaryConfigFile);
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or ArgumentException
                    or NotSupportedException)
            {
                return false;
            }
        }

        private static void CleanupOrphanedTemporaryFiles(string ConfigPath)
        {
            try
            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigPath);
                if (string.IsNullOrEmpty(DirectoryPath) || !Directory.Exists(DirectoryPath))
                {
                    return;
                }
                foreach (
                    string Candidate in Directory.EnumerateFiles(
                        DirectoryPath,
                        ConfigFileName + ".*"
                    )
                )
                {
                    if (!IsOrphanedTemporaryConfigFile(Candidate))
                    {
                        continue;
                    }
                    try
                    {
                        File.Delete(Candidate);
                    }
                    catch (Exception) { }
                }
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or ArgumentException
                    or NotSupportedException)
            { }
        }

        private static string GetJournalKeyPath(string ConfigPath)
        {
            return ConfigPath + ".journalkey";
        }

        // DPAPI (CurrentUser) byte[] helpers mirroring the owner-secret
        // protection in Authentication/Service.cs, which keeps its own
        // private P/Invokes. System.Security.Cryptography.ProtectedData
        // is not referenced by this project.

        private const uint CryptProtectUiForbidden = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public uint CbData;
            public nint PbData;
        }

        private static byte[]? DPAPIProtect(byte[] PlainBytes)
        {
            nint PlainPtr = Marshal.AllocHGlobal(PlainBytes.Length);
            try
            {
                Marshal.Copy(PlainBytes, 0, PlainPtr, PlainBytes.Length);
                DataBlob Input = new() { CbData = (uint)PlainBytes.Length, PbData = PlainPtr };
                if (
                    !CryptProtectData(
                        ref Input,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        CryptProtectUiForbidden,
                        out DataBlob Output
                    )
                )
                {
                    return null;
                }
                try
                {
                    byte[] Buffer = new byte[Output.CbData];
                    Marshal.Copy(Output.PbData, Buffer, 0, Buffer.Length);
                    return Buffer;
                }
                finally
                {
                    _ = LocalFree(Output.PbData);
                }
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(PlainPtr);
            }
        }

        private static byte[]? DPAPIUnprotect(byte[] ProtectedBytes)
        {
            nint ProtectedPtr = Marshal.AllocHGlobal(ProtectedBytes.Length);
            try
            {
                Marshal.Copy(ProtectedBytes, 0, ProtectedPtr, ProtectedBytes.Length);
                DataBlob Input =
                    new() { CbData = (uint)ProtectedBytes.Length, PbData = ProtectedPtr };
                if (
                    !CryptUnprotectData(
                        ref Input,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        nint.Zero,
                        CryptProtectUiForbidden,
                        out DataBlob Output
                    )
                )
                {
                    return null;
                }
                try
                {
                    byte[] Buffer = new byte[Output.CbData];
                    Marshal.Copy(Output.PbData, Buffer, 0, Buffer.Length);
                    return Buffer;
                }
                finally
                {
                    _ = LocalFree(Output.PbData);
                }
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(ProtectedPtr);
            }
        }

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptProtectData(
            ref DataBlob PDataIn,
            nint SzDataDescr,
            nint POptionalEntropy,
            nint PvReserved,
            nint PPromptStruct,
            uint DFlags,
            out DataBlob PDataOut
        );

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptUnprotectData(
            ref DataBlob PDataIn,
            nint SzDataDescr,
            nint POptionalEntropy,
            nint PvReserved,
            nint PPromptStruct,
            uint DFlags,
            out DataBlob PDataOut
        );

        [LibraryImport("kernel32.dll")]
        private static partial nint LocalFree(nint HMem);

        // Loads the DPAPI-protected journal HMAC key (CurrentUser):
        // journal integrity is keyed, not a bare SHA-256 anyone who can
        // create files in this directory could forge. Returns null when
        // the key is missing, unreadable, or not decryptable by this
        // user — callers then refuse the journal (fail closed).

        private static byte[]? LoadJournalKey(string ConfigPath)
        {
            try
            {
                string KeyPath = GetJournalKeyPath(ConfigPath);
                if (!File.Exists(KeyPath))
                {
                    return null;
                }
                byte[]? Key = DPAPIUnprotect(File.ReadAllBytes(KeyPath));
                return Key != null && Key.Length == 32 ? Key : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static byte[]? GetOrCreateJournalKey(string ConfigPath)
        {
            byte[]? Existing = LoadJournalKey(ConfigPath);
            if (Existing != null)
            {
                return Existing;
            }
            try
            {
                string KeyPath = GetJournalKeyPath(ConfigPath);
                byte[] NewKey = RandomNumberGenerator.GetBytes(32);
                byte[]? ProtectedNew = DPAPIProtect(NewKey);
                if (ProtectedNew == null)
                {
                    return null;
                }
                string TempPath = KeyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    using FileStream Stream = new(
                        TempPath,
                        FileMode.CreateNew,
                        FileAccess.Write,
                        FileShare.None
                    );
                    Stream.Write(ProtectedNew, 0, ProtectedNew.Length);
                    Stream.Flush(flushToDisk: true);
                }
                catch (Exception)
                {
                    try
                    {
                        File.Delete(TempPath);
                    }
                    catch (Exception) { }
                    throw;
                }
                try
                {
                    File.Move(TempPath, KeyPath, overwrite: false);
                }
                catch (IOException)
                {
                    // Lost a creation race: another process installed
                    // its key first; clean up and load theirs below.

                    try
                    {
                        File.Delete(TempPath);
                    }
                    catch (Exception) { }
                }
                FlushConfigDirectoryDurable(ConfigPath);
                return LoadJournalKey(ConfigPath);
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static bool TryWriteJournal(
            string ConfigPath,
            string IntendedContents,
            out string TransactionID
        )
        {
            TransactionID = Guid.NewGuid().ToString("N");
            if (!IsConfigDirectoryTrusted(ConfigPath))
            {
                return false;
            }
            string JournalPath = GetJournalPath(ConfigPath);
            byte[] Payload = new UTF8Encoding(false).GetBytes(IntendedContents);
            byte[]? JournalKey = GetOrCreateJournalKey(ConfigPath);
            if (JournalKey == null)
            {
                return false;
            }
            string JournalMac;
            using (HMACSHA256 Hmac = new(JournalKey))
            {
                JournalMac = Convert.ToHexStringLower(Hmac.ComputeHash(Payload));
            }
            string Header =
                "OPEN-GATE-JOURNAL-v1\nHMACSHA256:"
                + JournalMac
                + "\nLENGTH:"
                + Payload.Length.ToString(CultureInfo.InvariantCulture)
                + "\nTXN:"
                + TransactionID
                + "\n";
            byte[] HeaderBytes = Encoding.ASCII.GetBytes(Header);
            try
            {
                // CreateNew never truncates or follows an existing journal:
                // a pending recovery record must be resolved (by recovery
                // or by the explicit reset evidence path), never silently
                // replaced by a new transaction.

                using FileStream JournalStream = new(
                    JournalPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                );
                JournalStream.Write(HeaderBytes, 0, HeaderBytes.Length);
                JournalStream.Write(Payload, 0, Payload.Length);
                JournalStream.Flush(flushToDisk: true);
            }
            catch (Exception Ex)
                when (Ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
            bool Verified =
                TryReadValidJournal(
                    JournalPath,
                    out byte[] VerifiedPayload,
                    out string VerifiedTransactionID
                ) == JournalReadStatus.Valid
                && string.Equals(
                    VerifiedTransactionID,
                    TransactionID,
                    StringComparison.Ordinal
                )
                && VerifiedPayload.SequenceEqual(Payload);
            if (Verified)
            {
                FlushConfigDirectoryDurable(ConfigPath);
            }
            return Verified;
        }

        private static JournalReadStatus TryReadValidJournal(
            string JournalPath,
            out byte[] PayloadBytes,
            out string TransactionID
        )
        {
            PayloadBytes = [];
            TransactionID = string.Empty;
            // Open with FILE_FLAG_OPEN_REPARSE_POINT so a planted symlink
            // or junction at the journal path is observed as itself (and
            // rejected below) instead of being silently followed to its
            // target. Regular files are unaffected by the flag.

            nint Handle = CreateFileW(
                JournalPath,
                0x80000000,
                (uint)(FileShare.ReadWrite | FileShare.Delete),
                nint.Zero,
                3,
                0x00200000,
                nint.Zero
            );
            if (Handle == 0 || Handle == -1)
            {
                int Error = Marshal.GetLastWin32Error();
                return Error is 2 or 3
                    ? JournalReadStatus.Missing
                    : JournalReadStatus.Unreadable;
            }
            using FileStream JournalStream = new(
                new Microsoft.Win32.SafeHandles.SafeFileHandle(Handle, ownsHandle: true),
                FileAccess.Read
            );
            using (JournalStream)
            {
                if (
                    !PolicyGuard.TryGetFileLinkInfo(
                        JournalStream,
                        out uint Attributes,
                        out int LinkCount
                    )
                )
                {
                    return JournalReadStatus.Unreadable;
                }
                // A journal is trusted only as a plain single-link file:
                // a reparse point or hard-link alias means the bytes at
                // this pathname are not necessarily our recovery record.

                if ((Attributes & 0x00000400) != 0 || LinkCount != 1)
                {
                    return JournalReadStatus.Invalid;
                }
                byte[] Raw;
                try
                {
                    JournalStream.Seek(0, SeekOrigin.Begin);
                    using MemoryStream Copy = new();
                    JournalStream.CopyTo(Copy);
                    Raw = Copy.ToArray();
                }
                catch (Exception Ex)
                    when (Ex is IOException
                        or UnauthorizedAccessException
                        or ArgumentException
                        or NotSupportedException)
                {
                    return JournalReadStatus.Unreadable;
                }
                List<int> NewlinePositions = [];
                for (
                    int Index = 0;
                    Index < Raw.Length && NewlinePositions.Count < 4;
                    Index++
                )
                {
                    if (Raw[Index] == (byte)'\n')
                    {
                        NewlinePositions.Add(Index);
                    }
                }
                if (NewlinePositions.Count < 3)
                {
                    return JournalReadStatus.Invalid;
                }
                int HeaderEnd = NewlinePositions[2];
                string[] HeaderLines = Encoding.ASCII.GetString(Raw, 0, HeaderEnd).Split('\n');
                if (HeaderLines.Length != 3 || HeaderLines[0] != "OPEN-GATE-JOURNAL-v1")
                {
                    return JournalReadStatus.Invalid;
                }
                if (!HeaderLines[1].StartsWith("HMACSHA256:", StringComparison.Ordinal))
                {
                    return JournalReadStatus.Invalid;
                }
                string ExpectedMac = HeaderLines[1]["HMACSHA256:".Length..].Trim();
                if (!HeaderLines[2].StartsWith("LENGTH:", StringComparison.Ordinal))
                {
                    return JournalReadStatus.Invalid;
                }
                if (
                    !int.TryParse(
                        HeaderLines[2]["LENGTH:".Length..],
                        NumberStyles.None,
                        CultureInfo.InvariantCulture,
                        out int PayloadLength
                    )
                )
                {
                    return JournalReadStatus.Invalid;
                }
                if (NewlinePositions.Count >= 4)
                {
                    string FourthLine = Encoding.ASCII.GetString(
                        Raw,
                        NewlinePositions[2] + 1,
                        NewlinePositions[3] - NewlinePositions[2] - 1
                    );
                    if (!FourthLine.StartsWith("TXN:", StringComparison.Ordinal))
                    {
                        return JournalReadStatus.Invalid;
                    }
                    TransactionID = FourthLine["TXN:".Length..].Trim();
                    HeaderEnd = NewlinePositions[3];
                }
                if (PayloadLength < 0 || HeaderEnd + 1 + PayloadLength != Raw.Length)
                {
                    return JournalReadStatus.Invalid;
                }
                PayloadBytes = Raw[(HeaderEnd + 1)..];
                string ConfigPathFromJournal = JournalPath[..^".journal".Length];
                byte[]? JournalKey = LoadJournalKey(ConfigPathFromJournal);
                if (JournalKey == null)
                {
                    return JournalReadStatus.Invalid;
                }
                byte[] ExpectedMacBytes;
                try
                {
                    ExpectedMacBytes = Convert.FromHexString(ExpectedMac);
                }
                catch (Exception)
                {
                    return JournalReadStatus.Invalid;
                }
                byte[] ActualMacBytes;
                using (HMACSHA256 Hmac = new(JournalKey))
                {
                    ActualMacBytes = Hmac.ComputeHash(PayloadBytes);
                }
                return CryptographicOperations.FixedTimeEquals(
                    ActualMacBytes,
                    ExpectedMacBytes
                )
                    ? JournalReadStatus.Valid
                    : JournalReadStatus.Invalid;
            }
        }

        private static string PreserveJournalEvidence(string JournalPath, string ConfigPath)
        {
            byte[] JournalBytes;
            using (
                FileStream JournalStream = new(
                    JournalPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete
                )
            )
            {
                using MemoryStream Copy = new();
                JournalStream.CopyTo(Copy);
                JournalBytes = Copy.ToArray();
            }
            string Timestamp = DateTime.UtcNow.ToString(
                "yyyyMMddHHmmssfff",
                CultureInfo.InvariantCulture
            );
            string EvidencePath = ConfigPath + ".journal-corrupt-" + Timestamp;
            if (File.Exists(EvidencePath))
            {
                EvidencePath += "-" + Guid.NewGuid().ToString("N");
            }
            using (
                FileStream EvidenceStream = new(
                    EvidencePath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                )
            )
            {
                EvidenceStream.Write(JournalBytes, 0, JournalBytes.Length);
                EvidenceStream.Flush(flushToDisk: true);
            }
            byte[] VerifiedBytes = File.ReadAllBytes(EvidencePath);
            if (!VerifiedBytes.SequenceEqual(JournalBytes))
            {
                throw new IOException("Journal evidence preservation verification failed.");
            }
            return EvidencePath;
        }

        private static void ResolvePendingJournalForReset(string ConfigPath)
        {
            string JournalPath = GetJournalPath(ConfigPath);
            if (!File.Exists(JournalPath))
            {
                return;
            }
            _ = PreserveJournalEvidence(JournalPath, ConfigPath);
            File.Delete(JournalPath);
        }

        private static JournalRecoveryStatus TryRecoverJournal(
            out string? ErrorMessage,
            out string? RecoveredTransactionID
        )
        {
            ErrorMessage = null;
            RecoveredTransactionID = null;
            string ConfigPath;
            try
            {
                ConfigPath = GetConfigPath();
            }
            catch (Exception Ex)
            {
                ErrorMessage = Ex.Message;
                return JournalRecoveryStatus.Blocked;
            }
            string JournalPath = GetJournalPath(ConfigPath);
            JournalReadStatus ProbeStatus = TryReadValidJournal(JournalPath, out _, out _);
            if (ProbeStatus == JournalReadStatus.Missing && !HasOrphanedTemporaryFiles(ConfigPath))
            {
                return JournalRecoveryStatus.NoPendingJournal;
            }
            lock (SettingsSyncLock)
            {
                if (!TryEnterSettingsMutex())
                {
                    if (ProbeStatus == JournalReadStatus.Missing)
                    {
                        return JournalRecoveryStatus.NoPendingJournal;
                    }
                    ErrorMessage = "Local configuration recovery is busy.";
                    return JournalRecoveryStatus.Blocked;
                }
                try
                {
                    CleanupOrphanedTemporaryFiles(ConfigPath);
                    JournalReadStatus ReadStatus = TryReadValidJournal(
                        JournalPath,
                        out byte[] PayloadBytes,
                        out string JournalTransactionID
                    );
                    if (ReadStatus == JournalReadStatus.Missing)
                    {
                        return JournalRecoveryStatus.NoPendingJournal;
                    }
                    if (ReadStatus == JournalReadStatus.Unreadable)
                    {
                        ErrorMessage =
                            "Local configuration recovery journal could not be read.";
                        return JournalRecoveryStatus.Blocked;
                    }
                    if (ReadStatus == JournalReadStatus.Invalid)
                    {
                        // Preserve the journal as evidence and fail closed:
                        // an invalid journal cannot establish whether the
                        // destination was modified, so the destination is
                        // never trusted on this path. Only the explicit
                        // reset flow resolves a corrupt journal (after
                        // preserving it as evidence).

                        ErrorMessage =
                            "Local configuration recovery journal is invalid.";
                        return JournalRecoveryStatus.Corrupt;
                    }
                    if (!IsConfigDirectoryTrusted(ConfigPath))
                    {
                        ErrorMessage =
                            "Local configuration directory is not trusted.";
                        return JournalRecoveryStatus.Blocked;
                    }
                    string IntendedContents = Encoding.UTF8.GetString(PayloadBytes);
                    // A journal whose payload is not parseable settings
                    // is never installed (defense in depth behind the
                    // HMAC check): treat it as corrupt evidence.

                    try
                    {
                        _ = ParseSettings(IntendedContents, out _);
                    }
                    catch (Exception Ex)
                        when (Ex
                            is JsonException
                                or ArgumentException
                                or InvalidOperationException)
                    {
                        ErrorMessage =
                            "Local configuration recovery journal payload is invalid.";
                        return JournalRecoveryStatus.Corrupt;
                    }
                    // Stale-journal guard: when the destination was
                    // legitimately written after this journal (e.g. a
                    // successful save whose journal delete failed, then
                    // a later edit), the newer config wins and the
                    // journal is discarded instead of overwriting it.

                    if (File.Exists(ConfigPath))
                    {
                        try
                        {
                            DateTime JournalTime = File.GetLastWriteTimeUtc(JournalPath);
                            DateTime ConfigTime = File.GetLastWriteTimeUtc(ConfigPath);
                            if (ConfigTime > JournalTime)
                            {
                                try
                                {
                                    File.Delete(JournalPath);
                                }
                                catch (Exception) { }
                                return JournalRecoveryStatus.NoPendingJournal;
                            }
                        }
                        catch (Exception) { }
                    }
                    if (!File.Exists(ConfigPath))
                    {
                        string TemporaryPath =
                            ConfigPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                        try
                        {
                            using (
                                FileStream TemporaryStream = new(
                                    TemporaryPath,
                                    FileMode.CreateNew,
                                    FileAccess.Write,
                                    FileShare.None
                                )
                            )
                            {
                                TemporaryStream.Write(
                                    PayloadBytes,
                                    0,
                                    PayloadBytes.Length
                                );
                                TemporaryStream.Flush(flushToDisk: true);
                            }
                            File.Move(TemporaryPath, ConfigPath, overwrite: false);
                            string VerifiedMissingContents = ReadConfigContents(
                                ConfigPath
                            );
                            if (
                                !string.Equals(
                                    VerifiedMissingContents,
                                    IntendedContents,
                                    StringComparison.Ordinal
                                )
                            )
                            {
                                ErrorMessage =
                                    "Local configuration recovery verification failed.";
                                return JournalRecoveryStatus.Blocked;
                            }
                        }
                        catch (Exception Ex)
                            when (Ex is IOException or UnauthorizedAccessException)
                        {
                            try
                            {
                                File.Delete(TemporaryPath);
                            }
                            catch (Exception) { }
                            ErrorMessage = Ex.Message;
                            return JournalRecoveryStatus.Blocked;
                        }
                        RecoveredTransactionID =
                            JournalTransactionID.Length > 0 ? JournalTransactionID : null;
                        try
                        {
                            File.Delete(JournalPath);
                        }
                        catch (Exception Ex)
                            when (Ex is IOException or UnauthorizedAccessException)
                        {
                            ErrorMessage = Ex.Message;
                            return JournalRecoveryStatus.Blocked;
                        }
                        FlushConfigDirectoryDurable(ConfigPath);
                        return JournalRecoveryStatus.Recovered;
                    }
                    using ConfigGuardHandle? Guard = TryAcquireConfigGuard(ConfigPath);
                    if (Guard == null)
                    {
                        ErrorMessage = "Local configuration is busy.";
                        return JournalRecoveryStatus.Blocked;
                    }
                    try
                    {
                        Guard.WriteContents(IntendedContents);
                        if (
                            !string.Equals(
                                Guard.ReadSnapshot(),
                                IntendedContents,
                                StringComparison.Ordinal
                            )
                        )
                        {
                            ErrorMessage =
                                "Local configuration recovery verification failed.";
                            return JournalRecoveryStatus.Blocked;
                        }
                    }
                    catch (Exception Ex)
                        when (Ex is IOException or UnauthorizedAccessException)
                    {
                        ErrorMessage = Ex.Message;
                        return JournalRecoveryStatus.Blocked;
                    }
                    RecoveredTransactionID =
                        JournalTransactionID.Length > 0 ? JournalTransactionID : null;
                    try
                    {
                        File.Delete(JournalPath);
                    }
                    catch (Exception Ex)
                        when (Ex is IOException or UnauthorizedAccessException)
                    {
                        ErrorMessage = Ex.Message;
                        return JournalRecoveryStatus.Blocked;
                    }
                    FlushConfigDirectoryDurable(ConfigPath);
                    return JournalRecoveryStatus.Recovered;
                }
                finally
                {
                    ExitSettingsMutex();
                }
            }
        }

        private static bool TryWriteContentsGuarded(
            ConfigGuardHandle Guard,
            string ConfigPath,
            string IntendedContents,
            out string ErrorMessage,
            out string TransactionID
        )
        {
            ErrorMessage = string.Empty;
            if (!TryWriteJournal(ConfigPath, IntendedContents, out TransactionID))
            {
                ErrorMessage = "Local configuration journal could not be written.";
                return false;
            }
            Guard.WriteContents(IntendedContents);
            string VerifiedContents = Guard.ReadSnapshot();
            if (
                !string.Equals(
                    VerifiedContents,
                    IntendedContents,
                    StringComparison.Ordinal
                )
            )
            {
                ErrorMessage = "Local configuration verification failed after save.";
                return false;
            }
            // Best-effort with retries: a transient lock should not
            // strand the journal; recovery's stale-journal guard covers
            // the residual case where deletion ultimately fails.

            for (int Attempt = 0; Attempt < 5; Attempt++)
            {
                try
                {
                    File.Delete(GetJournalPath(ConfigPath));
                    break;
                }
                catch (Exception)
                {
                    if (Attempt < 4)
                    {
                        Thread.Sleep(100);
                    }
                }
            }
            FlushConfigDirectoryDurable(ConfigPath);
            return true;
        }

        private static void FlushConfigDirectoryDurable(string ConfigPath)
        {
            try
            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigPath);
                if (string.IsNullOrEmpty(DirectoryPath))
                {
                    return;
                }
                nint Handle = CreateFileW(
                    DirectoryPath,
                    0x80000000,
                    (uint)(FileShare.ReadWrite | FileShare.Delete),
                    nint.Zero,
                    3,
                    0x02000000,
                    nint.Zero
                );
                if (Handle == 0 || Handle == -1)
                {
                    return;
                }
                try
                {
                    _ = FlushFileBuffers(Handle);
                }
                finally
                {
                    _ = CloseHandle(Handle);
                }
            }
            catch (Exception) { }
        }

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        private static partial nint CreateFileW(
            string FileName,
            uint DesiredAccess,
            uint ShareMode,
            nint SecurityAttributes,
            uint CreationDisposition,
            uint FlagsAndAttributes,
            nint TemplateFile
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool FlushFileBuffers(nint FileHandle);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseHandle(nint ObjectHandle);

        private sealed class ConfigGuardHandle : IDisposable
        {
            private readonly FileStream Stream;

            internal ConfigGuardHandle(FileStream Stream)
            {
                this.Stream = Stream;
            }

            internal string ReadSnapshot()
            {
                Stream.Seek(0, SeekOrigin.Begin);
                using StreamReader Reader = new(
                    Stream,
                    Encoding.UTF8,
                    detectEncodingFromByteOrderMarks: true,
                    bufferSize: 1024,
                    leaveOpen: true
                );
                return Reader.ReadToEnd();
            }

            internal byte[] ReadSnapshotBytes()
            {
                Stream.Seek(0, SeekOrigin.Begin);
                using MemoryStream Copy = new();
                Stream.CopyTo(Copy);
                return Copy.ToArray();
            }

            internal void WriteContents(string Contents)
            {
                byte[] Bytes = new UTF8Encoding(false).GetBytes(Contents);
                Stream.Seek(0, SeekOrigin.Begin);
                Stream.Write(Bytes, 0, Bytes.Length);
                Stream.SetLength(Bytes.Length);
                Stream.Flush(flushToDisk: true);
            }

            public void Dispose()
            {
                Stream.Dispose();
            }
        }

        // The guard shares Read only: other processes may read, but write,
        // delete, and rename of the destination are denied for the whole
        // guarded operation. FileShare.None would also exclude readers,
        // but it can never be acquired while ubiquitous reader/watcher
        // handles (for example file indexing or sync engines) hold the
        // configuration open, so Read is the compatible exclusion mode;
        // our own readers retry across the brief guarded write.

        private static ConfigGuardHandle? TryAcquireConfigGuard(string ConfigPath)
        {
            try
            {
                FileStream Stream = new(
                    ConfigPath,
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.Read
                );
                return new ConfigGuardHandle(Stream);
            }
            catch (Exception Ex)
                when (Ex is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        private static bool TryEnterSettingsMutex()
        {
            try
            {
                if (SettingsMutex == null)
                {
                    try
                    {
                        SettingsMutex = new Mutex(false, @"Global\OpenGate.SettingsSave");
                    }
                    catch (UnauthorizedAccessException)
                    {
                        SettingsMutex = new Mutex(false, @"Local\OpenGate.SettingsSave");
                    }
                }
                return SettingsMutex.WaitOne(TimeSpan.FromSeconds(5));
            }
            catch (AbandonedMutexException)
            {
                return true;
            }
            catch (Exception Ex)
                when (Ex is UnauthorizedAccessException or IOException or ObjectDisposedException)
            {
                return false;
            }
        }

        private static void ExitSettingsMutex()
        {
            try
            {
                SettingsMutex?.ReleaseMutex();
            }
            catch (Exception) { }
        }

        private static void EnsureRequiredSections(JsonElement RootElement)
        {
            if (RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new JsonException("Configuration file must contain a JSON object.");
            }
            HashSet<string> SectionNames = new(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty Property in RootElement.EnumerateObject())
            {
                _ = SectionNames.Add(Property.Name);
            }
            foreach (string RequiredSection in new[] { "Limits", "ReadFile", "Tools" })
            {
                if (!SectionNames.Contains(RequiredSection))
                {
                    throw new JsonException(
                        "Configuration section " + RequiredSection + " is required."
                    );
                }
            }
        }

        private static ServerSettings NormalizeSettings(ServerSettings Settings)
        {
            if (
                Settings.Limits == null
                || Settings.ReadFile == null
                || Settings.EditFile == null
                || Settings.Tools == null
                || Settings.Auth == null
            )
            {
                throw new JsonException(
                    "Configuration sections Limits, ReadFile, EditFile and Tools must be objects, not null."
                );
            }
            if (Settings.Port < 1 || Settings.Port > 65535)
            {
                throw new JsonException("Port must be between 1 and 65535.");
            }
            ValidateLimits(Settings.Limits);
            // Malformed/hand-edited configs can carry null or client-id-less
            // records; filtering here keeps every consumer fail-closed
            // instead of dereferencing null records in request handlers.

            if (Settings.Auth.Clients == null)
            {
                Settings.Auth.Clients = [];
            }
            else
            {
                Settings.Auth.Clients = Settings.Auth.Clients
                    .Where(Entry => Entry != null && !string.IsNullOrWhiteSpace(Entry.ClientID))
                    .ToList();
            }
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
            JsonObject? ToolsNode = null;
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
                    }
                    else if (
                        string.Equals(Property.Key, "Tools", StringComparison.OrdinalIgnoreCase)
                        && Property.Value is JsonObject ToolsObject
                    )
                    {
                        ToolsNode = ToolsObject;
                    }
                }
            }
            bool RemovedAny = false;
            if (LimitsNode != null)
            {
                List<string> KeysToRemove = [];
                foreach (KeyValuePair<string, JsonNode?> Property in LimitsNode)
                {
                    foreach (string LegacyName in LegacyLimitKeys)
                    {
                        if (
                            string.Equals(
                                Property.Key,
                                LegacyName,
                                StringComparison.OrdinalIgnoreCase
                            )
                        )
                        {
                            KeysToRemove.Add(Property.Key);
                            break;
                        }
                    }
                }
                foreach (string Key in KeysToRemove)
                {
                    _ = LimitsNode.Remove(Key);
                }
                RemovedAny = KeysToRemove.Count > 0;
            }
            if (ToolsNode != null)
            {
                // Tools.GlobalAccess was removed: unrestricted access is
                // the default defined by the ReadFile permission values
                // themselves, so the legacy key is simply stripped.

                List<string> ToolsKeysToRemove = [];
                foreach (KeyValuePair<string, JsonNode?> Property in ToolsNode)
                {
                    if (
                        string.Equals(
                            Property.Key,
                            "GlobalAccess",
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {
                        ToolsKeysToRemove.Add(Property.Key);
                    }
                }
                foreach (string Key in ToolsKeysToRemove)
                {
                    _ = ToolsNode.Remove(Key);
                }
                RemovedAny = RemovedAny || ToolsKeysToRemove.Count > 0;
            }
            if (!RemovedAny)
            {
                return false;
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

        private static ServerSettings CreateRestrictiveSettings()
        {
            return new ServerSettings
            {
                Port = ServerSettings.DefaultPort,
                Limits = new LimitSettings(),
                ReadFile = new ReadFilePermissionSettings
                {
                    AllowSearch = false,
                    AllowSHA256 = false,
                    AllowTailMode = false,
                    AllowTextMode = false,
                    AllowByteReads = false,
                    AllowLinesMode = false,
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    AllowRegex = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                Tools = new ToolSettings { ReadFile = false },
                EditFile = new EditFilePermissionSettings
                {
                    AllowReplaceFile = false,
                    AllowReplaceText = false,
                    AllowInsertText = false,
                    AllowAppendPrepend = false,
                    AllowDeleteText = false,
                    AllowLineEdits = false,
                    AllowRangeEdits = false,
                    AllowRegexEdits = false,
                    AllowPatchEdits = false,
                    AllowMultiOperation = false,
                    AllowByteEdits = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
            };
        }

        private static string SerializeSettings(ServerSettings Settings)
        {
            string Json = JsonSerializer.Serialize(Settings, CreateJSONOptions());
            return InsertBlankLinesBetweenTopLevelSections(Json);
        }

        // Configuration files are written with a blank line between
        // top-level sections (Port, Limits, ReadFile, EditFile, Tools, Auth) so
        // the file stays scannable by eye. Top-level properties are
        // exactly the lines indented by two spaces; nested lines use
        // four or more.

        private static string InsertBlankLinesBetweenTopLevelSections(string Json)
        {
            List<string> OutputLines = [];
            bool SeenTopLevelProperty = false;
            foreach (string Line in Json.Replace("\r\n", "\n").Split('\n'))
            {
                bool IsTopLevelProperty =
                    Line.Length > 3
                    && Line[0] == ' '
                    && Line[1] == ' '
                    && Line[2] == '"';
                if (IsTopLevelProperty)
                {
                    if (SeenTopLevelProperty)
                    {
                        OutputLines.Add(string.Empty);
                    }
                    SeenTopLevelProperty = true;
                }
                OutputLines.Add(Line);
            }
            return string.Join(Environment.NewLine, OutputLines);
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
