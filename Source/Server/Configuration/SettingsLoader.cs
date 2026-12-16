using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

using OpenGate.Server.Security;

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
            string ConfigurationPath,
            Exception? LoadException = null
        )

        {
            this.Status = Status;
            this.Settings = Settings;
            this.ErrorMessage = ErrorMessage;
            this.ConfigurationPath = ConfigurationPath;
            this.LoadException = LoadException;

        }

        internal SettingsLoadStatus Status { get; }
        internal ServerSettings? Settings { get; }
        internal string? ErrorMessage { get; }
        internal string ConfigurationPath { get; }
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
        private static readonly Lazy<Mutex> SettingsMutex = new(() =>
        {
            try
            {

                return new Mutex(false, @"Global\OpenGate.SettingsSave");

            }
            catch (UnauthorizedAccessException)
            {

                return new Mutex(false, @"Local\OpenGate.SettingsSave");

            }

        });
        private static readonly Lock SettingsSyncLock = new();

        private const string ConfigurationFileName = "Configuration.json";
        private const string LegacyWorkspaceFileName = "Workspace.json";
        private const string PreviousConfigurationFileName = "config.json";
        private static readonly Lock ConfigurationMigrationLock = new();
        private static bool ConfigurationMigrationChecked;
        internal static string GetConfigurationDirectory()

        {
            string DirectoryPath = ResolveConfigurationDirectory();

            EnsureConfigurationMigrated(DirectoryPath);

            return DirectoryPath;

        }

        private static string ResolveConfigurationDirectory()

        {
            string? OverrideDirectory = Environment.GetEnvironmentVariable(
                "OPEN_GATE_CONFIG_DIRECTORY"
            );

            if (!string.IsNullOrWhiteSpace(OverrideDirectory))

            {
                return !Path.IsPathRooted(OverrideDirectory)
                    ? throw new InvalidOperationException(
                        "OPEN_GATE_CONFIG_DIRECTORY must be an absolute path."
                    )
                    : OverrideDirectory;

            }

            string Text = Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData
            );

            return string.IsNullOrWhiteSpace(Text) || !Path.IsPathRooted(Text)
                ? throw new InvalidOperationException(
                    "Could not determine the machine-wide app data folder for local configuration."
                )
                : Path.Combine(Text, "Open-Gate");

        }

        private static List<string> GetConfigurationMigrationCandidates(string DirectoryPath)

        {
            if (
                !string.IsNullOrWhiteSpace(
                    Environment.GetEnvironmentVariable("OPEN_GATE_CONFIG_DIRECTORY")
                )
            )

            {
                return [
                    Path.Combine(DirectoryPath, PreviousConfigurationFileName),
                    Path.Combine(DirectoryPath, LegacyWorkspaceFileName),
                ];

            }

            List<string> Candidates = [Path.Combine(DirectoryPath, PreviousConfigurationFileName)];
            string LocalAppData = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData
            );

            if (!string.IsNullOrWhiteSpace(LocalAppData) && Path.IsPathRooted(LocalAppData))

            {
                Candidates.Add(Path.Combine(LocalAppData, "Open-Gate", ConfigurationFileName));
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

        private static void EnsureConfigurationMigrated(string DirectoryPath)

        {
            if (!ConfigurationMigrationLock.TryEnter(TimeSpan.FromSeconds(2)))
            {

                return;

            }

            try

            {

                if (ConfigurationMigrationChecked)

                {

                    return;

                }

                if (!TryEnterSettingsMutex())

                {

                    return;

                }

                try
                {

                    string ActivePath = Path.Combine(DirectoryPath, ConfigurationFileName);
                    List<string> Candidates = GetConfigurationMigrationCandidates(DirectoryPath);

                    if (File.Exists(ActivePath))

                    {

                        bool ActiveUsable = false;

                        try
                        {

                            _ = ParseSettings(File.ReadAllText(ActivePath), out _);
                            ActiveUsable = true;

                        }
                        catch (Exception Ex)
                            when (Ex is IOException
                                or UnauthorizedAccessException
                                or JsonException
                                or ArgumentException
                                or InvalidOperationException)
                        { }

                        if (!ActiveUsable)

                        {

                            return;

                        }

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

                        ConfigurationMigrationChecked = true;

                        return;

                    }

                    string? SourcePath = Candidates.FirstOrDefault(File.Exists);

                    if (SourcePath == null)

                    {

                        foreach (string Candidate in Candidates)

                        {

                            TryDeleteEmptyDirectory(Path.GetDirectoryName(Candidate));

                        }

                        ConfigurationMigrationChecked = true;

                        return;

                    }

                    _ = Directory.CreateDirectory(DirectoryPath);

                    string TemporaryPath =
                        ActivePath + "." + Guid.NewGuid().ToString("N") + ".tmp";

                    using (FileStream TemporaryStream = new(TemporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))

                    {

                        using FileStream SourceStream = new(
                            SourcePath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.ReadWrite
                        );

                        SourceStream.CopyTo(TemporaryStream);
                        TemporaryStream.Flush(flushToDisk: true);

                    }

                    File.Move(TemporaryPath, ActivePath, overwrite: false);
                    FlushConfigurationDirectoryDurable(ActivePath);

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

                            string NormalizedTemporaryPath =
                                ActivePath + "." + Guid.NewGuid().ToString("N") + ".tmp";

                            using (FileStream NormalizedStream = new(
                                NormalizedTemporaryPath,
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

                            string CurrentActiveContents = File.ReadAllText(ActivePath);

                            if (
                                string.Equals(
                                    CurrentActiveContents,
                                    MigratedContents,
                                    StringComparison.Ordinal
                                )
                            )

                            {

                                File.Move(
                                    NormalizedTemporaryPath,
                                    ActivePath,
                                    overwrite: true
                                );
                                FlushConfigurationDirectoryDurable(ActivePath);

                            }
                            else
                            {

                                File.Delete(NormalizedTemporaryPath);

                            }

                        }

                    }
                    catch (Exception Ex)
                        when (Ex is IOException
                            or UnauthorizedAccessException
                            or JsonException
                            or ArgumentException)
                    { }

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

                        ConfigurationMigrationChecked = true;

                    }

                }
                catch (Exception Ex)
                    when (Ex is IOException or UnauthorizedAccessException or ArgumentException)
                { }
                finally
                {

                    ExitSettingsMutex();

                }

            }
            finally
            {

                ConfigurationMigrationLock.Exit();

            }

        }


        internal static string GetConfigurationPath()

        {
            string DirectoryPath = GetConfigurationDirectory();
            string ActivePath = Path.Combine(DirectoryPath, ConfigurationFileName);

            if (File.Exists(ActivePath))

            {
                return ActivePath;

            }

            foreach (string Candidate in GetConfigurationMigrationCandidates(DirectoryPath))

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

            return !Result.IsUsable
                ? throw new InvalidOperationException(
                    "Local configuration could not be loaded.",
                    Result.LoadException
                )
                : Result.Settings!;

        }

        internal static SettingsLoadResult LoadOrCreateDetailed()

        {
            using (SettingsSyncLock.EnterScope())

            {
                if (!TryEnterSettingsMutex())

                {
                    return new SettingsLoadResult(
                        SettingsLoadStatus.Invalid,
                        null,
                        "Local configuration recovery is busy.",
                        TryGetConfigurationPathOrEmpty()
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
                            TryGetConfigurationPathOrEmpty()
                        );

                    }

                    SettingsLoadResult Result = LoadDetailed(
                        CreateIfMissing: true,
                        out _,
                        out bool Migrated
                    );

                    if (Result.IsUsable && Migrated)

                    {
                        TryStripLegacyKeysOnDisk(Result.ConfigurationPath);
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
            using (SettingsSyncLock.EnterScope())

            {
                if (!TryEnterSettingsMutex())

                {
                    return new SettingsLoadResult(
                        SettingsLoadStatus.Invalid,
                        null,
                        "Local configuration recovery is busy.",
                        TryGetConfigurationPathOrEmpty()
                    );

                }

                try

                {
                    JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(
                        out string? RecoveryError,
                        out _
                    );

                    return RecoveryStatus is JournalRecoveryStatus.Blocked
                        or JournalRecoveryStatus.Corrupt
                        ? new SettingsLoadResult(
                            SettingsLoadStatus.Invalid,
                            null,
                            RecoveryError ?? "Local configuration recovery is unresolved.",
                            TryGetConfigurationPathOrEmpty()
                        )
                        : LoadDetailed(CreateIfMissing: false, out _, out _);

                }
                finally

                {
                    ExitSettingsMutex();
                }

            }

        }

        private static string TryGetConfigurationPathOrEmpty()

        {
            try

            {
                return GetConfigurationPath();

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

            string ConfigurationPath;

            try

            {
                ConfigurationPath = GetConfigurationPath();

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
                    _ = Directory.CreateDirectory(GetConfigurationDirectory());

                    try
                    {

                        ConfigurationPath = GetConfigurationPath();

                    }
                    catch (Exception) { }

                    if (!File.Exists(ConfigurationPath))

                    {
                        if (!CreateIfMissing)

                        {
                            LastException = new FileNotFoundException(
                                "Local configuration is missing."
                            );

                            if (Attempt >= 5)

                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigurationPath,
                                    LastException
                                );

                            }

                            Thread.Sleep(30);

                            continue;

                        }

                        if (File.Exists(GetJournalPath(ConfigurationPath)))

                        {
                            LastException = new IOException(
                                "Local configuration recovery is pending."
                            );

                            if (Attempt >= 5)

                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigurationPath,
                                    LastException
                                );

                            }

                            Thread.Sleep(30);

                            continue;

                        }

                        ServerSettings CreatedSettings = CreateDefaultSettings();

                        if (!TryCreateSettings(CreatedSettings))

                        {
                            LastException = new IOException(
                                "Local configuration was created by another writer."
                            );

                            if (Attempt >= 5)

                            {
                                return new SettingsLoadResult(
                                    SettingsLoadStatus.Invalid,
                                    null,
                                    LastException.Message,
                                    ConfigurationPath,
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
                            ConfigurationPath
                        );

                    }

                    string Contents = ReadConfigurationContents(ConfigurationPath);
                    ServerSettings ParsedSettings = ParseSettings(Contents, out Migrated);

                    ContentsSnapshot = Contents;

                    return new SettingsLoadResult(
                        SettingsLoadStatus.Loaded,
                        ParsedSettings,
                        null,
                        ConfigurationPath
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
                            ConfigurationPath,
                            Ex
                        );

                    }

                    Thread.Sleep(30);
                }

            }

            return new SettingsLoadResult(
                SettingsLoadStatus.Invalid,
                null,
                LastException?.Message ?? "Local configuration could not be loaded.",
                ConfigurationPath,
                LastException
            );

        }

        private static string ReadConfigurationContents(string ConfigurationPath)

        {
            using FileStream ConfigurationStream = new(
                ConfigurationPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete
            );
            using StreamReader Reader = new(ConfigurationStream);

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

            return Deserialized == null
                ? throw new JsonException("Configuration file must contain a JSON object.")
                : NormalizeSettings(Deserialized);

        }

        private static bool TryCreateSettings(ServerSettings Settings)

        {
            using (SettingsSyncLock.EnterScope())

            {
                if (!TryEnterSettingsMutex())

                {
                    return false;

                }

                try

                {
                    _ = Directory.CreateDirectory(GetConfigurationDirectory());

                    string ConfigurationPath = GetConfigurationPath();

                    if (File.Exists(ConfigurationPath))

                    {
                        return false;

                    }

                    string Contents = SerializeSettings(Settings);
                    string TemporaryPath =
                        ConfigurationPath + "." + Guid.NewGuid().ToString("N") + ".tmp";

                    try

                    {
                        WriteTemporaryContents(TemporaryPath, Contents);

                        File.Move(TemporaryPath, ConfigurationPath, overwrite: false);
                        FlushConfigurationDirectoryDurable(ConfigurationPath);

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

        private static void TryStripLegacyKeysOnDisk(string ConfigurationPath)

        {
            JournalRecoveryStatus RecoveryStatus = TryRecoverJournal(out _, out _);

            if (
                RecoveryStatus is JournalRecoveryStatus.Blocked
                or JournalRecoveryStatus.Corrupt
            )

            {
                return;

            }

            using (SettingsSyncLock.EnterScope())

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
                            using ConfigurationGuardHandle? Guard = TryAcquireConfigurationGuard(
                                ConfigurationPath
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
                                    ConfigurationPath,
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
            using (SettingsSyncLock.EnterScope())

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
                    string? PendingTransactionID = null;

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
                                    PendingTransactionID,
                                    StringComparison.Ordinal
                                )
                            )
                        )

                        {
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
                            using ConfigurationGuardHandle? Guard = TryAcquireConfigurationGuard(
                                Current.ConfigurationPath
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
                                Current.ConfigurationPath,
                                IntendedContents,
                                out string JournalError,
                                out AttemptTransactionID
                            );

                            if (AttemptTransactionID.Length > 0)

                            {
                                PendingTransactionID = AttemptTransactionID;

                            }

                            return !GuardedWriteOk
                                ? throw new IOException(JournalError)
                                : new SettingsUpdateResult(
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
                                PendingTransactionID = AttemptTransactionID;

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
            using (SettingsSyncLock.EnterScope())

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

                        string ConfigurationPath = Current.ConfigurationPath;

                        if (string.IsNullOrWhiteSpace(ConfigurationPath))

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
                            ConfigurationPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                        string? AttemptBackupPath = null;

                        try

                        {
                            _ = Directory.CreateDirectory(GetConfigurationDirectory());

                            if (!File.Exists(ConfigurationPath))

                            {
                                ResolvePendingJournalForReset(ConfigurationPath);

                                if (!TryWriteJournal(ConfigurationPath, IntendedContents, out _))

                                {
                                    throw new IOException(
                                        "Local configuration journal could not be written."
                                    );

                                }

                                WriteTemporaryContents(TemporaryPath, IntendedContents);

                                try

                                {
                                    File.Move(TemporaryPath, ConfigurationPath, overwrite: false);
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

                                string VerifiedMissingContents = ReadConfigurationContents(
                                    ConfigurationPath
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
                                        File.Delete(GetJournalPath(ConfigurationPath));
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

                            using ConfigurationGuardHandle? Guard = TryAcquireConfigurationGuard(
                                ConfigurationPath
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
                            ).TrimStart('\uFEFF');

                            try

                            {
                                ServerSettings RepairedSettings = ParseSettings(
                                    SnapshotContents,
                                    out _
                                );

                                ResolvePendingJournalForReset(ConfigurationPath);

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
                            }

                            AttemptBackupPath = CreateBackupPath(ConfigurationPath);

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

                            ResolvePendingJournalForReset(ConfigurationPath);

                            return !TryWriteContentsGuarded(
                                    Guard,
                                    ConfigurationPath,
                                    IntendedContents,
                                    out string JournalError,
                                    out _
                                )
                                ? throw new IOException(JournalError)
                                : new SettingsUpdateResult(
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

        private static string CreateBackupPath(string ConfigurationPath)

        {
            string Timestamp = DateTime.UtcNow.ToString(
                "yyyyMMddHHmmssfff",
                System.Globalization.CultureInfo.InvariantCulture
            );
            string BackupPath = ConfigurationPath + ".corrupt-" + Timestamp;

            return !File.Exists(BackupPath) ? BackupPath : BackupPath + "-" + Guid.NewGuid().ToString("N");

        }

        private static void WriteTemporaryContents(string TemporaryPath, string Contents)

        {
            using FileStream TemporaryStream = new(
                    TemporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None
                );
            using StreamWriter Writer = new(TemporaryStream);

            Writer.Write(Contents);
            Writer.Flush();

            TemporaryStream.Flush(flushToDisk: true);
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

        private static string GetJournalPath(string ConfigurationPath)

        {
            return ConfigurationPath + ".journal";

        }

        private static bool IsConfigurationDirectoryTrusted(string ConfigurationPath)

        {
            try

            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigurationPath);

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

        private static bool IsOrphanedTemporaryConfigurationFile(string FilePath)

        {
            string Core = Path.GetFileName(FilePath);

            if (Core.EndsWith(".tmp", StringComparison.Ordinal))
            {

                Core = Core[..^4];

            }
            else if (Core.EndsWith(".bak", StringComparison.Ordinal))
            {

                Core = Core[..^4];

            }

            const string JournalKeySegment = ".journalkey";
            int JournalKeyIndex = Core.LastIndexOf(JournalKeySegment, StringComparison.Ordinal);

            if (JournalKeyIndex >= 0)
            {

                Core =
                    Core[..JournalKeyIndex]
                    + Core[(JournalKeyIndex + JournalKeySegment.Length)..];

            }

            const string MigrateSegment = ".migrate-";
            int MigrateIndex = Core.LastIndexOf(MigrateSegment, StringComparison.Ordinal);

            if (MigrateIndex >= 0)
            {

                Core =
                    Core[..MigrateIndex]
                    + "."
                    + Core[(MigrateIndex + MigrateSegment.Length)..];

            }

            int LastDot = Core.LastIndexOf('.');

            if (LastDot <= 0)
            {

                return false;

            }

            string BaseName = Core[..LastDot];
            string GuidPart = Core[(LastDot + 1)..];

            return (
                BaseName.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
                || string.Equals(BaseName, "TokenKey.dpapi", StringComparison.OrdinalIgnoreCase)
            )
                && Guid.TryParseExact(GuidPart, "N", out _);

        }

        private static bool HasOrphanedTemporaryFiles(string ConfigurationPath)

        {
            try

            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigurationPath);

                return !string.IsNullOrEmpty(DirectoryPath) && Directory.Exists(DirectoryPath) && Directory
                    .EnumerateFiles(DirectoryPath, "*")
                    .Any(IsOrphanedTemporaryConfigurationFile);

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

        private static void CleanupOrphanedTemporaryFiles(string ConfigurationPath)

        {
            try

            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigurationPath);

                if (string.IsNullOrEmpty(DirectoryPath) || !Directory.Exists(DirectoryPath))

                {
                    return;

                }

                foreach (
                    string Candidate in Directory.EnumerateFiles(
                        DirectoryPath,
                        "*"
                    )
                )

                {
                    if (!IsOrphanedTemporaryConfigurationFile(Candidate))

                    {
                        continue;

                    }

                    try

                    {
                        if (
                            DateTime.UtcNow - File.GetLastWriteTimeUtc(Candidate)
                            < TimeSpan.FromSeconds(60)
                        )
                        {

                            continue;

                        }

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

        private static string GetJournalKeyPath(string ConfigurationPath)

        {
            return ConfigurationPath + ".journalkey";

        }

        private const uint CryptProtectUiForbidden = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob

        {
            public uint CbData;
            public nint PbData;
        }

        private static byte[]? DPAPIProtect(byte[] PlainBytes)

        {
            nint PlainPointer = Marshal.AllocHGlobal(PlainBytes.Length);

            try

            {
                Marshal.Copy(PlainBytes, 0, PlainPointer, PlainBytes.Length);

                DataBlob Input = new() { CbData = (uint)PlainBytes.Length, PbData = PlainPointer };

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
                Marshal.FreeHGlobal(PlainPointer);
            }

        }

        private static byte[]? DPAPIUnprotect(byte[] ProtectedBytes)

        {
            nint ProtectedPointer = Marshal.AllocHGlobal(ProtectedBytes.Length);

            try

            {
                Marshal.Copy(ProtectedBytes, 0, ProtectedPointer, ProtectedBytes.Length);

                DataBlob Input =
                    new() { CbData = (uint)ProtectedBytes.Length, PbData = ProtectedPointer };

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
                Marshal.FreeHGlobal(ProtectedPointer);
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

        private static byte[]? LoadJournalKey(string ConfigurationPath)

        {
            try

            {
                string KeyPath = GetJournalKeyPath(ConfigurationPath);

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

        private static byte[]? GetOrCreateJournalKey(string ConfigurationPath)

        {
            byte[]? Existing = LoadJournalKey(ConfigurationPath);

            if (Existing != null)

            {
                return Existing;

            }

            try

            {
                string KeyPath = GetJournalKeyPath(ConfigurationPath);
                byte[] NewKey = RandomNumberGenerator.GetBytes(32);
                byte[]? ProtectedNew = DPAPIProtect(NewKey);

                if (ProtectedNew == null)

                {
                    return null;

                }

                string TemporaryPath = KeyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";

                try

                {
                    using FileStream Stream = new(
                        TemporaryPath,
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
                        File.Delete(TemporaryPath);
                    }
                    catch (Exception) { }

                    throw;

                }

                try

                {
                    File.Move(TemporaryPath, KeyPath, overwrite: false);
                }
                catch (IOException)

                {
                    try

                    {
                        File.Delete(TemporaryPath);
                    }
                    catch (Exception) { }
                }

                FlushConfigurationDirectoryDurable(ConfigurationPath);

                return LoadJournalKey(ConfigurationPath);

            }
            catch (Exception)

            {
                return null;

            }

        }

        internal static byte[]? ProtectBytes(byte[] PlainBytes)

        {
            return DPAPIProtect(PlainBytes);
        }

        internal static byte[]? UnprotectBytes(byte[] ProtectedBytes)

        {
            return DPAPIUnprotect(ProtectedBytes);
        }

        private static string GetTokenKeyPath(string DirectoryPath)

        {
            return Path.Combine(DirectoryPath, "TokenKey.dpapi");
        }

        private static byte[]? CachedTokenKey;
        private static readonly Lock TokenKeyLock = new();

        internal static byte[]? GetOrCreateTokenKey()

        {
            using (TokenKeyLock.EnterScope())
            {
                if (CachedTokenKey != null)
                {
                    return CachedTokenKey;
                }

                try
                {
                    string DirectoryPath = GetConfigurationDirectory();
                    string KeyPath = GetTokenKeyPath(DirectoryPath);

                    if (File.Exists(KeyPath))
                    {
                        byte[]? Existing = DPAPIUnprotect(File.ReadAllBytes(KeyPath));

                        if (Existing != null && Existing.Length == 32)
                        {
                            CachedTokenKey = Existing;
                        }

                        return CachedTokenKey;
                    }

                    _ = Directory.CreateDirectory(DirectoryPath);
                    byte[] NewKey = RandomNumberGenerator.GetBytes(32);
                    byte[]? ProtectedNew = DPAPIProtect(NewKey);

                    if (ProtectedNew == null)
                    {
                        return null;
                    }

                    string TemporaryPath = KeyPath + "." + Guid.NewGuid().ToString("N") + ".tmp";

                    try
                    {
                        using FileStream Stream = new(
                            TemporaryPath,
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
                            File.Delete(TemporaryPath);
                        }
                        catch (Exception) { }

                        throw;
                    }

                    try
                    {
                        File.Move(TemporaryPath, KeyPath, overwrite: false);
                    }
                    catch (IOException)
                    {
                        try
                        {
                            File.Delete(TemporaryPath);
                        }
                        catch (Exception) { }
                    }

                    FlushConfigurationDirectoryDurable(
                        Path.Combine(DirectoryPath, "Configuration.json")
                    );
                    byte[]? Loaded = File.Exists(KeyPath)
                        ? DPAPIUnprotect(File.ReadAllBytes(KeyPath))
                        : null;

                    if (Loaded != null && Loaded.Length == 32)
                    {
                        CachedTokenKey = Loaded;
                    }

                    return CachedTokenKey;
                }
                catch (Exception)
                {
                    return null;
                }
            }
        }

        private static bool TryWriteJournal(
            string ConfigurationPath,
            string IntendedContents,
            out string TransactionID
        )

        {
            TransactionID = Guid.NewGuid().ToString("N");

            if (!IsConfigurationDirectoryTrusted(ConfigurationPath))

            {
                return false;

            }

            string JournalPath = GetJournalPath(ConfigurationPath);
            byte[] Payload = new UTF8Encoding(false).GetBytes(IntendedContents);
            byte[]? JournalKey = GetOrCreateJournalKey(ConfigurationPath);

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
                + Payload.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + "\nTXN:"
                + TransactionID
                + "\n";
            byte[] HeaderBytes = Encoding.ASCII.GetBytes(Header);

            try

            {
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
                FlushConfigurationDirectoryDurable(ConfigurationPath);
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

            nint Handle = CreateFileW(
                JournalPath,
                0x80000000,
                (uint)(FileShare.ReadWrite | FileShare.Delete),
                nint.Zero,
                3,
                0x00200000,
                nint.Zero
            );

            if (Handle is 0 or -1)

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

                if ((Attributes & 0x00000400) != 0 || LinkCount != 1)

                {
                    return JournalReadStatus.Invalid;

                }

                byte[] Raw;

                try

                {
                    _ = JournalStream.Seek(0, SeekOrigin.Begin);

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
                        System.Globalization.NumberStyles.None,
                        System.Globalization.CultureInfo.InvariantCulture,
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

                string ConfigurationPathFromJournal = JournalPath[..^".journal".Length];
                byte[]? JournalKey = LoadJournalKey(ConfigurationPathFromJournal);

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

        private static string PreserveJournalEvidence(string JournalPath, string ConfigurationPath)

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
                System.Globalization.CultureInfo.InvariantCulture
            );
            string EvidencePath = ConfigurationPath + ".journal-corrupt-" + Timestamp;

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

            return !VerifiedBytes.SequenceEqual(JournalBytes)
                ? throw new IOException("Journal evidence preservation verification failed.")
                : EvidencePath;

        }

        private static void ResolvePendingJournalForReset(string ConfigurationPath)

        {
            string JournalPath = GetJournalPath(ConfigurationPath);

            if (!File.Exists(JournalPath))

            {
                return;

            }

            _ = PreserveJournalEvidence(JournalPath, ConfigurationPath);

            File.Delete(JournalPath);
        }

        private static JournalRecoveryStatus TryRecoverJournal(
            out string? ErrorMessage,
            out string? RecoveredTransactionID
        )

        {
            ErrorMessage = null;
            RecoveredTransactionID = null;

            string ConfigurationPath;

            try

            {
                ConfigurationPath = GetConfigurationPath();

            }
            catch (Exception Ex)

            {
                ErrorMessage = Ex.Message;

                return JournalRecoveryStatus.Blocked;

            }

            string JournalPath = GetJournalPath(ConfigurationPath);
            JournalReadStatus ProbeStatus = TryReadValidJournal(JournalPath, out _, out _);

            if (ProbeStatus == JournalReadStatus.Missing && !HasOrphanedTemporaryFiles(ConfigurationPath))

            {
                return JournalRecoveryStatus.NoPendingJournal;

            }

            using (SettingsSyncLock.EnterScope())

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
                    CleanupOrphanedTemporaryFiles(ConfigurationPath);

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
                        ErrorMessage =
                            "Local configuration recovery journal is invalid.";

                        return JournalRecoveryStatus.Corrupt;

                    }

                    if (!IsConfigurationDirectoryTrusted(ConfigurationPath))

                    {
                        ErrorMessage =
                            "Local configuration directory is not trusted.";

                        return JournalRecoveryStatus.Blocked;

                    }

                    string IntendedContents = Encoding.UTF8.GetString(PayloadBytes);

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

                    if (File.Exists(ConfigurationPath))

                    {
                        try

                        {
                            string ExistingContents = ReadConfigurationContents(
                                ConfigurationPath
                            );

                            if (
                                string.Equals(
                                    ExistingContents,
                                    IntendedContents,
                                    StringComparison.Ordinal
                                )
                            )

                            {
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

                                FlushConfigurationDirectoryDurable(ConfigurationPath);

                                return JournalRecoveryStatus.Recovered;

                            }

                        }
                        catch (Exception) { }
                    }

                    if (!File.Exists(ConfigurationPath))

                    {
                        string TemporaryPath =
                            ConfigurationPath + "." + Guid.NewGuid().ToString("N") + ".tmp";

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

                            File.Move(TemporaryPath, ConfigurationPath, overwrite: false);

                            string VerifiedMissingContents = ReadConfigurationContents(
                                ConfigurationPath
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

                        FlushConfigurationDirectoryDurable(ConfigurationPath);

                        return JournalRecoveryStatus.Recovered;

                    }

                    using ConfigurationGuardHandle? Guard = TryAcquireConfigurationGuard(ConfigurationPath);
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

                    FlushConfigurationDirectoryDurable(ConfigurationPath);

                    return JournalRecoveryStatus.Recovered;

                }
                finally

                {
                    ExitSettingsMutex();
                }

            }

        }

        private static bool TryWriteContentsGuarded(
            ConfigurationGuardHandle Guard,
            string ConfigurationPath,
            string IntendedContents,
            out string ErrorMessage,
            out string TransactionID
        )

        {
            ErrorMessage = string.Empty;

            if (!TryWriteJournal(ConfigurationPath, IntendedContents, out TransactionID))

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

            for (int Attempt = 0; Attempt < 5; Attempt++)

            {
                try

                {
                    File.Delete(GetJournalPath(ConfigurationPath));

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

            FlushConfigurationDirectoryDurable(ConfigurationPath);

            return true;

        }

        private static void FlushConfigurationDirectoryDurable(string ConfigurationPath)

        {
            try

            {
                string? DirectoryPath = Path.GetDirectoryName(ConfigurationPath);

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

                if (Handle is 0 or -1)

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

        private sealed class ConfigurationGuardHandle : IDisposable

        {
            private readonly FileStream Stream;
            internal ConfigurationGuardHandle(FileStream Stream)

            {
                this.Stream = Stream;

            }

            internal string ReadSnapshot()

            {
                _ = Stream.Seek(0, SeekOrigin.Begin);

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
                _ = Stream.Seek(0, SeekOrigin.Begin);

                using MemoryStream Copy = new();

                Stream.CopyTo(Copy);

                return Copy.ToArray();

            }

            internal void WriteContents(string Contents)

            {
                byte[] Bytes = new UTF8Encoding(false).GetBytes(Contents);

                _ = Stream.Seek(0, SeekOrigin.Begin);

                Stream.Write(Bytes, 0, Bytes.Length);
                Stream.SetLength(Bytes.Length);
                Stream.Flush(flushToDisk: true);
            }

            public void Dispose()

            {
                Stream.Dispose();
            }

        }

        private static ConfigurationGuardHandle? TryAcquireConfigurationGuard(string ConfigurationPath)

        {
            try

            {
                FileStream Stream = new(
                    ConfigurationPath,
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.Read
                );

                return new ConfigurationGuardHandle(Stream);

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
                return SettingsMutex.Value.WaitOne(TimeSpan.FromSeconds(5));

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
                if (SettingsMutex.IsValueCreated)

                {
                    SettingsMutex.Value.ReleaseMutex();
                }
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
                || Settings.Authentication == null
            )

            {
                throw new JsonException(
                    "Configuration sections Limits, ReadFile, EditFile, Tools and Authentication must be objects, not null."
                );

            }

            Settings.ReadImage ??= new();
            Settings.ReadPdf ??= new();
            Settings.ReadNotebook ??= new();
            Settings.ReadStructured ??= new();
            Settings.EditNotebook ??= new();
            Settings.EditSymbol ??= new();
            Settings.UndoEdit ??= new();
            Settings.ListDirectory ??= new();
            Settings.Grep ??= new();
            Settings.WriteFile ??= new();
            Settings.MoveFile ??= new();
            Settings.RunCommand ??= new();
            Settings.DeleteFile ??= new();
            Settings.ManageProcess ??= new();
            Settings.TakeScreenshot ??= new();
            Settings.SendInput ??= new();
            Settings.CreateDirectory ??= new();
            Settings.LegacyPathPermissions = null;

            if (Settings.Port is < 1 or > 65535)

            {
                throw new JsonException("Port must be between 1 and 65535.");

            }

            ValidateLimits(Settings.Limits);

            Settings.Authentication.Clients = Settings.Authentication.Clients == null
                ? []
                : [.. Settings.Authentication.Clients.Where(Entry => Entry != null && !string.IsNullOrWhiteSpace(Entry.ClientID))];

            return Settings;

        }

        private static void ValidateLimits(LimitSettings Limits)

        {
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
            RequireMaximum(
                Limits.DefaultLineCount,
                1_000_000,
                nameof(LimitSettings.DefaultLineCount)
            );
            RequireMaximum(
                Limits.DefaultByteCount,
                8_388_608,
                nameof(LimitSettings.DefaultByteCount)
            );
            RequireMaximum(
                Limits.DefaultMaxScanBytes,
                536_870_912,
                nameof(LimitSettings.DefaultMaxScanBytes)
            );
            RequireMaximum(
                Limits.DefaultMaxOutputCharacters,
                8_000_000,
                nameof(LimitSettings.DefaultMaxOutputCharacters)
            );
            RequireMaximum(
                Limits.DefaultMaxMatches,
                100_000,
                nameof(LimitSettings.DefaultMaxMatches)
            );
            RequirePositive(Limits.DefaultListEntries, nameof(LimitSettings.DefaultListEntries));
            RequirePositive(
                Limits.DefaultListScanEntries,
                nameof(LimitSettings.DefaultListScanEntries)
            );
            RequirePositive(Limits.DefaultGrepMatches, nameof(LimitSettings.DefaultGrepMatches));
            RequirePositive(Limits.DefaultGrepFiles, nameof(LimitSettings.DefaultGrepFiles));
            RequirePositive(
                Limits.DefaultGrepMaxScanBytes,
                nameof(LimitSettings.DefaultGrepMaxScanBytes)
            );
            RequireMaximum(
                Limits.DefaultListEntries,
                100_000,
                nameof(LimitSettings.DefaultListEntries)
            );
            RequireMaximum(
                Limits.DefaultListScanEntries,
                1_000_000,
                nameof(LimitSettings.DefaultListScanEntries)
            );
            RequireMaximum(
                Limits.DefaultGrepMatches,
                100_000,
                nameof(LimitSettings.DefaultGrepMatches)
            );
            RequireMaximum(
                Limits.DefaultGrepFiles,
                100_000,
                nameof(LimitSettings.DefaultGrepFiles)
            );
            RequireMaximum(
                Limits.DefaultGrepMaxScanBytes,
                536_870_912,
                nameof(LimitSettings.DefaultGrepMaxScanBytes)
            );
            RequirePositive(
                Limits.DefaultWriteContentBytes,
                nameof(LimitSettings.DefaultWriteContentBytes)
            );
            RequireMaximum(
                Limits.DefaultWriteContentBytes,
                536_870_912,
                nameof(LimitSettings.DefaultWriteContentBytes)
            );
            RequirePositive(
                Limits.DefaultCommandTimeoutSeconds,
                nameof(LimitSettings.DefaultCommandTimeoutSeconds)
            );
            RequireMaximum(
                Limits.DefaultCommandTimeoutSeconds,
                600,
                nameof(LimitSettings.DefaultCommandTimeoutSeconds)
            );
            RequirePositive(
                Limits.DefaultCommandMaxOutputCharacters,
                nameof(LimitSettings.DefaultCommandMaxOutputCharacters)
            );
            RequireMaximum(
                Limits.DefaultCommandMaxOutputCharacters,
                8_000_000,
                nameof(LimitSettings.DefaultCommandMaxOutputCharacters)
            );
            RequirePositive(
                Limits.DefaultManagedMaxSessions,
                nameof(LimitSettings.DefaultManagedMaxSessions)
            );
            RequireMaximum(
                Limits.DefaultManagedMaxSessions,
                16,
                nameof(LimitSettings.DefaultManagedMaxSessions)
            );
            RequirePositive(
                Limits.DefaultManagedReadCharacters,
                nameof(LimitSettings.DefaultManagedReadCharacters)
            );
            RequireMaximum(
                Limits.DefaultManagedReadCharacters,
                8_000_000,
                nameof(LimitSettings.DefaultManagedReadCharacters)
            );
            RequirePositive(
                Limits.DefaultScreenshotMaxLongEdge,
                nameof(LimitSettings.DefaultScreenshotMaxLongEdge)
            );
            RequireMaximum(
                Limits.DefaultScreenshotMaxLongEdge,
                8192,
                nameof(LimitSettings.DefaultScreenshotMaxLongEdge)
            );
            RequirePositive(
                Limits.DefaultInputTextLength,
                nameof(LimitSettings.DefaultInputTextLength)
            );
            RequireMaximum(
                Limits.DefaultInputTextLength,
                10000,
                nameof(LimitSettings.DefaultInputTextLength)
            );
        }

        private static void RequirePositive(int Value, string FieldName)

        {
            if (Value < 1)

            {
                throw new JsonException(FieldName + " must be at least 1.");

            }

        }

        private static void RequireMaximum(int Value, int Maximum, string FieldName)

        {
            if (Value > Maximum)

            {
                throw new JsonException(FieldName + " must be at most " + Maximum + ".");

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
                ReadPdf = new ReadPdfPermissionSettings
                {
                    AllowPageRanges = false,
                    AllowNetworkPaths = false,
                    AllowTextExtraction = false,
                    AllowEmbeddedImages = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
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
                EditFile = new EditFilePermissionSettings
                {
                    AllowLineEdits = false,
                    AllowByteEdits = false,
                    AllowInsertText = false,
                    AllowDeleteText = false,
                    AllowRangeEdits = false,
                    AllowRegexEdits = false,
                    AllowPatchEdits = false,
                    AllowReplaceFile = false,
                    AllowReplaceText = false,
                    AllowNetworkPaths = false,
                    AllowAppendPrepend = false,
                    AllowMultiOperation = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                UndoEdit = new UndoEditPermissionSettings
                {
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                ReadImage = new ReadImagePermissionSettings
                {
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                EditSymbol = new EditSymbolPermissionSettings
                {
                    AllowLocate = false,
                    AllowRename = false,
                    AllowReplace = false,
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                ReadNotebook = new ReadNotebookPermissionSettings
                {
                    AllowOutputs = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                EditNotebook = new EditNotebookPermissionSettings
                {
                    AllowMetadata = false,
                    AllowInsertCell = false,
                    AllowDeleteCell = false,
                    AllowReplaceCell = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowCellTypeChange = false,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                ReadStructured = new ReadStructuredPermissionSettings
                {
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowPathExpressions = false,
                    AllowHiddenOrSystemFiles = false,
                    AllowFullDocument = false,
                    FollowLinks = false,
                },
                ListDirectory = new ListDirectoryPermissionSettings
                {
                    AllowRecursive = false,
                    AllowMetadata = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                Grep = new GrepPermissionSettings
                {
                    AllowRegex = false,
                    AllowMultiline = false,
                    AllowContext = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                WriteFile = new WriteFilePermissionSettings
                {
                    AllowOverwrite = false,
                    AllowParentCreation = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                MoveFile = new MoveFilePermissionSettings
                {
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                RunCommand = new RunCommandPermissionSettings
                {
                    AllowExecution = false,
                    AllowShell = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                DeleteFile = new DeleteFilePermissionSettings
                {
                    AllowRecycleBin = false,
                    AllowPermanentDelete = false,
                    AllowDirectoryDelete = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                ManageProcess = new ManageProcessPermissionSettings
                {
                    AllowStart = false,
                    AllowStandardInput = false,
                    AllowShell = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                TakeScreenshot = new ScreenshotPermissionSettings
                {
                    AllowWindowCapture = false,
                    AllowCursor = false,
                    AllowAllMonitors = false,
                },
                SendInput = new SendInputPermissionSettings
                {
                    AllowTyping = false,
                    AllowKeyPresses = false,
                    AllowMouse = false,
                },
                CreateDirectory = new CreateDirectoryPermissionSettings
                {
                    AllowParentCreation = false,
                    AllowNetworkPaths = false,
                    BlockSensitiveFiles = true,
                    AllowHiddenOrSystemFiles = false,
                    FollowLinks = false,
                },
                Tools = new ToolSettings
                {
                    ReadPdf = false,
                    ReadFile = false,
                    EditFile = false,
                    UndoEdit = false,
                    ReadImage = false,
                    EditSymbol = false,
                    ReadNotebook = false,
                    EditNotebook = false,
                    ReadStructured = false,
                    ListDirectory = false,
                    Grep = false,
                    WriteFile = false,
                    MoveFile = false,
                    RunCommand = false,
                    DeleteFile = false,
                    ManageProcess = false,
                    TakeScreenshot = false,
                    SendInput = false,
                    CreateDirectory = false,
                },
            };

        }

        private static string SerializeSettings(ServerSettings Settings)

        {
            string Json = JsonSerializer.Serialize(Settings, CreateJSONOptions());

            return InsertBlankLinesBetweenTopLevelSections(Json);

        }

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
