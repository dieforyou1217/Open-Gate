using System.Security.Cryptography;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.WriteFile

{

    internal static class Processor

    {

        private const long AbsoluteMaxWriteBytes = 512L * 1024 * 1024;
        private const int AbsoluteMaxOutputCharacters = 8_000_000;
        private static readonly string EmptySHA256 = Convert.ToHexStringLower(
            SHA256.HashData(Array.Empty<byte>())
        );

        private sealed class CommitLockEntry

        {

            internal readonly object Gate = new();

            internal int References;

        }

        private static readonly Lock CommitLocksGate = new();
        private static readonly Dictionary<string, CommitLockEntry> CommitLocksByPath = new(
            StringComparer.OrdinalIgnoreCase
        );

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            WriteFilePermissionSettings Permissions =
                Settings.WriteFile
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();

            if (Request.Overwrite && !Permissions.AllowOverwrite)

            {

                throw new InvalidOperationException(
                    "Overwriting existing files is disabled by local permissions."
                );

            }

            if (Request.CreateParentDirectories && !Permissions.AllowParentCreation)

            {

                throw new InvalidOperationException(
                    "Creating parent directories is disabled by local permissions."
                );

            }

            string EncodingName = NormalizeEnumValue(
                Request.Encoding,
                "Auto",
                ["Auto", "UTF8", "UTF16LE", "UTF16BE", "UTF32LE", "UTF32BE", "ASCII"],
                "Encoding must be one of: Auto, UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, ASCII."
            );
            string NewlineMode = NormalizeEnumValue(
                Request.NewlineMode,
                "Preserve",
                ["Preserve", "KeepText", "LF", "CRLF", "CR"],
                "NewlineMode must be one of: Preserve, KeepText, LF, CRLF, CR."
            );

            if (Request.MaxOutputCharacters is < 1 or > AbsoluteMaxOutputCharacters)

            {

                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );

            }

            string Content = Request.Content ?? string.Empty;
            long ContentLimit = Math.Min(
                (long)Limits.DefaultWriteContentBytes,
                AbsoluteMaxWriteBytes
            );

            if (Encoding.UTF8.GetByteCount(Content) > ContentLimit)

            {

                throw new InvalidOperationException(
                    $"Content exceeds the maximum write size of {ContentLimit} bytes."
                );

            }

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))

            {

                throw new InvalidOperationException(
                    "Requested path is a directory, not a file."
                );

            }

            bool FileExists = File.Exists(ResolvedPath);

            if (Permissions.BlockSensitiveFiles)

            {

                if (FileExists)
                {

                    PolicyGuard.EnsureFileAllowed(ResolvedPath);

                }
                else
                {

                    PolicyGuard.EnsureFileNameAllowed(ResolvedPath);

                }

            }

            if (FileExists && !Request.Overwrite)

            {

                throw new InvalidOperationException(
                    $"File already exists: {ResolvedPath}. Set Overwrite to true with ExpectedOriginalSHA256 to replace it, or use Edit-File for surgical edits."
                );

            }

            string ParentDirectory = Path.GetDirectoryName(ResolvedPath) ?? string.Empty;
            bool ParentExists = ParentDirectory.Length > 0 && Directory.Exists(ParentDirectory);

            if (!ParentExists && !Request.CreateParentDirectories)

            {

                throw new InvalidOperationException(
                    $"Parent directory does not exist: {ParentDirectory}. Set CreateParentDirectories to true to create it."
                );

            }

            byte[] OriginalBytes = [];
            string OriginalFinalPath = ResolvedPath;
            string? OriginalIdentity = null;
            DateTime OriginalMtime = default;
            bool OriginalIsReadOnly = false;
            long FileSizeBefore = 0;
            string DetectedEncodingName = "UTF8";
            int DetectedBOMLength = 0;

            if (FileExists)

            {

                using FileStream StreamObject = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );

                string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                    StreamObject,
                    Permissions.AllowNetworkPaths,
                    Permissions.AllowHiddenOrSystemFiles
                );

                if (!string.IsNullOrEmpty(FinalPath))
                {

                    OriginalFinalPath = FinalPath;

                }

                if (!Permissions.FollowLinks)

                {

                    PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);

                }

                if (Permissions.BlockSensitiveFiles)
                {

                    PolicyGuard.EnsureFileAllowed(OriginalFinalPath);

                }

                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "initial",
                        StreamObject,
                        out string FileIdentity,
                        out DateTime LastWriteUTC,
                        out int IdentityNativeError
                    )
                )
                {

                    throw new InvalidOperationException(
                        $"Could not establish the file identity (Win32 error {IdentityNativeError})."
                    );

                }

                OriginalIdentity = FileIdentity;
                OriginalMtime = LastWriteUTC;

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "initial",
                        StreamObject,
                        out long HandleSize,
                        out _,
                        out _,
                        out _,
                        out bool? HandleIsReadOnly,
                        out int MetadataNativeError,
                        out string? MetadataFailureDetail
                    )
                )
                {

                    throw new InvalidOperationException(
                        MetadataFailureDetail
                            ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                    );

                }

                OriginalIsReadOnly = HandleIsReadOnly == true;
                FileSizeBefore = HandleSize;

                if (FileSizeBefore > AbsoluteMaxWriteBytes)

                {

                    throw new InvalidOperationException(
                        $"File size {FileSizeBefore} bytes exceeds the maximum overwritable size of {AbsoluteMaxWriteBytes} bytes."
                    );

                }

                OriginalBytes = ReadAllBytes(StreamObject);
                (DetectedEncodingName, DetectedBOMLength) = DetectEncoding(OriginalBytes);

            }

            string SHA256Before = Convert.ToHexStringLower(SHA256.HashData(OriginalBytes));
            string OriginalText = FileExists
                ? DecodeForPreview(OriginalBytes, DetectedBOMLength, DetectedEncodingName)
                : string.Empty;
            string DetectedNewlineKind = FileExists ? DominantNewline(OriginalText) : "None";
            string EffectiveEncodingName =
                EncodingName == "Auto" ? DetectedEncodingName : EncodingName;
            Encoding EffectiveEncoding = ResolveEncoding(EffectiveEncodingName);
            bool WriteBOM = EffectiveEncodingName switch

            {

                "UTF16LE" or "UTF16BE" or "UTF32LE" or "UTF32BE" => true,
                "UTF8" => FileExists
                    && DetectedBOMLength > 0
                    && string.Equals(
                        EffectiveEncodingName,
                        DetectedEncodingName,
                        StringComparison.Ordinal
                    ),
                _ => false,

            };

            string PreparedContent;
            string AppliedNewline;

            switch (NewlineMode)

            {

                case "LF":
                case "CRLF":
                case "CR":
                    PreparedContent = NormalizeNewlines(Content, NewlineMode);
                    AppliedNewline = NewlineMode;
                    break;

                case "Preserve" when FileExists:
                    AppliedNewline = DetectedNewlineKind;
                    PreparedContent = NormalizeNewlines(Content, AppliedNewline);
                    break;

                default:
                    PreparedContent = Content;
                    AppliedNewline = "KeepText";
                    break;

            }

            byte[] EncodedContent = EncodeStrict(
                PreparedContent,
                EffectiveEncoding,
                EffectiveEncodingName
            );
            byte[] ProposedBytes = WriteBOM
                ? ConcatBytes(EffectiveEncoding.GetPreamble(), EncodedContent)
                : EncodedContent;

            if (ProposedBytes.Length > ContentLimit)

            {

                throw new InvalidOperationException(
                    $"Resulting file size {ProposedBytes.Length} bytes exceeds the maximum write size of {ContentLimit} bytes."
                );

            }

            string SHA256After = Convert.ToHexStringLower(SHA256.HashData(ProposedBytes));
            string? ExpectedHash = NormalizeExpectedHash(Request.ExpectedOriginalSHA256);
            List<string> Warnings = [];

            if (Request.DryRun)

            {

                if (ExpectedHash != null && ExpectedHash != SHA256Before)

                {

                    Warnings.Add(
                        "ExpectedOriginalSHA256 does not match the current file; a commit with it would be refused as stale."
                    );

                }

            }
            else
            {

                if (ExpectedHash == null)

                {

                    throw new InvalidOperationException(
                        "ExpectedOriginalSHA256 is required for commits (DryRun = false). Pass the SHA256Before from the dry-run preview (the empty-file hash for a new file)."
                    );

                }

                if (!string.Equals(ExpectedHash, SHA256Before, StringComparison.Ordinal))

                {

                    throw new InvalidOperationException(
                        $"Stale write refused: ExpectedOriginalSHA256 {ShortHash(ExpectedHash)} does not match the current file ({ShortHash(SHA256Before)}). Re-read the file and retry."
                    );

                }

            }

            string ParamsHash = ComputeParamsHash(
                OriginalFinalPath,
                SHA256After,
                EffectiveEncodingName,
                AppliedNewline,
                Request.Overwrite,
                Request.CreateParentDirectories,
                ProposedBytes.Length
            );

            if (!Request.DryRun && !string.IsNullOrEmpty(Request.PreviewToken))

            {

                (string Category, string Message)? PreviewError = TokenGuard.VerifyPreview(
                    Request.PreviewToken,
                    OriginalFinalPath,
                    OriginalIdentity ?? string.Empty,
                    SHA256Before,
                    SHA256After,
                    "WriteFile",
                    ParamsHash,
                    Consume: true
                );

                if (PreviewError != null)

                {

                    throw new InvalidOperationException(PreviewError.Value.Message);

                }

            }

            int PreviewLimit =
                Request.MaxOutputCharacters ?? Limits.DefaultMaxOutputCharacters;
            string? PreviewText = Request.IncludePreview
                ? BuildPreview(
                    ResolvedPath,
                    FileExists,
                    OriginalText,
                    PreparedContent,
                    PreviewLimit
                )
                : null;

            Result Result = new()
            {

                Path = ResolvedPath,
                Mode = "Write-File",
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                FileExistedBefore = FileExists,
                CreatedParents = !ParentExists,
                FileSizeBefore = FileSizeBefore,
                FileSizeAfter = ProposedBytes.Length,
                SHA256Before = SHA256Before,
                SHA256After = SHA256After,
                Encoding = EffectiveEncodingName,
                HadBOM = WriteBOM,
                NewlineMode = AppliedNewline,
                Preview = PreviewText,
                Warnings = Warnings,

            };

            if (Request.DryRun)

            {

                try
                {

                    Result.PreviewToken = TokenGuard.MintPreview(
                        OriginalFinalPath,
                        OriginalIdentity ?? string.Empty,
                        SHA256Before,
                        SHA256After,
                        "WriteFile",
                        ParamsHash
                    );

                }
                catch (Exception)
                {

                    Result.PreviewToken = null;

                }

                if (Request.IncludeMetadata && FileExists)

                {

                    Result.LastModifiedUTC = OriginalMtime.ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    );

                    try
                    {

                        Result.CreatedUTC = File.GetCreationTimeUtc(ResolvedPath).ToString(
                            "O",
                            System.Globalization.CultureInfo.InvariantCulture
                        );

                    }
                    catch (Exception) { }

                    Result.IsReadOnly = OriginalIsReadOnly;

                }

                Result.Content = FileExists
                    ? $"Preview: would overwrite {ResolvedPath} ({FileSizeBefore} -> {ProposedBytes.Length} bytes)."
                    : $"Preview: would create {ResolvedPath} ({ProposedBytes.Length} bytes).";

                return Result;

            }

            string? UndoToken = null;
            bool CreatedParents = false;
            CommitLockEntry HeldEntry = AcquireCommitLockEntry(OriginalFinalPath);

            Monitor.Enter(HeldEntry.Gate);

            try
            {

                if (Directory.Exists(ResolvedPath))

                {

                    throw new InvalidOperationException(
                        "Requested path is now a directory, not a file."
                    );

                }

                bool ExistsNow = File.Exists(ResolvedPath);

                if (ExistsNow)

                {

                    string CurrentHash;

                    using (
                        FileStream RecheckStream = new(
                            ResolvedPath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.Read
                        )
                    )
                    {

                        CurrentHash = HashStream(RecheckStream);

                    }

                    if (!string.Equals(CurrentHash, ExpectedHash, StringComparison.Ordinal))

                    {

                        throw new InvalidOperationException(
                            $"Stale write refused: the file changed after it was read (ExpectedOriginalSHA256 {ShortHash(ExpectedHash ?? string.Empty)}, current {ShortHash(CurrentHash)}). Re-read the file and retry."
                        );

                    }

                }
                else if (FileExists)
                {

                    throw new InvalidOperationException(
                        "Stale write refused: the file was removed after it was read. Re-read the path and retry."
                    );

                }

                if (Permissions.BlockSensitiveFiles)

                {

                    if (ExistsNow)
                    {

                        PolicyGuard.EnsureFileAllowed(ResolvedPath);

                    }
                    else
                    {

                        PolicyGuard.EnsureFileNameAllowed(ResolvedPath);

                    }

                }

                if (!Directory.Exists(ParentDirectory))

                {

                    if (!Request.CreateParentDirectories)

                    {

                        throw new InvalidOperationException(
                            $"Parent directory does not exist: {ParentDirectory}. Set CreateParentDirectories to true to create it."
                        );

                    }

                    _ = PathGuard.ResolveAndValidatePath(
                        ParentDirectory,
                        Permissions.FollowLinks,
                        Permissions.AllowNetworkPaths,
                        Permissions.AllowHiddenOrSystemFiles
                    );
                    Directory.CreateDirectory(ParentDirectory);
                    CreatedParents = true;

                }

                string FileName = Path.GetFileName(ResolvedPath);
                string TemporaryPath = Path.Combine(
                    ParentDirectory,
                    "." + FileName + ".write-" + Guid.NewGuid().ToString("N") + ".tmp"
                );
                string? BackupPath =
                    Request.Overwrite && ExistsNow
                        ? Path.Combine(
                            ParentDirectory,
                            "." + FileName + ".write-backup-" + Guid.NewGuid().ToString("N") + ".bak"
                        )
                        : null;
                bool TemporaryConsumed = false;
                bool PreserveArtifacts = false;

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

                        TemporaryStream.Write(ProposedBytes, 0, ProposedBytes.Length);
                        TemporaryStream.Flush(flushToDisk: true);

                    }

                    string TemporaryHash;

                    using (
                        FileStream TemporaryRead = new(
                            TemporaryPath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.Read
                        )
                    )
                    {

                        TemporaryHash = HashStream(TemporaryRead);

                    }

                    if (!string.Equals(TemporaryHash, SHA256After, StringComparison.Ordinal))

                    {

                        throw new InvalidOperationException(
                            "Temporary output verification failed (hash mismatch); the original file was not modified."
                        );

                    }

                    if (BackupPath != null)

                    {

                        FileAttributes OriginalAttributes = File.GetAttributes(ResolvedPath);
                        bool WasReadOnly =
                            (OriginalAttributes & FileAttributes.ReadOnly) != 0;

                        if (WasReadOnly)
                        {

                            File.SetAttributes(
                                ResolvedPath,
                                OriginalAttributes & ~FileAttributes.ReadOnly
                            );

                        }

                        try
                        {

                            File.Replace(TemporaryPath, ResolvedPath, BackupPath);

                        }
                        finally
                        {

                            TemporaryConsumed = true;
                            PreserveArtifacts = true;

                            if (WasReadOnly)
                            {

                                try
                                {

                                    File.SetAttributes(
                                        ResolvedPath,
                                        File.GetAttributes(ResolvedPath)
                                            | FileAttributes.ReadOnly
                                    );

                                }
                                catch (Exception) { }

                            }

                        }

                        string BackupHash = HashFile(BackupPath);

                        if (!string.Equals(BackupHash, SHA256Before, StringComparison.Ordinal))

                        {

                            throw new InvalidOperationException(
                                $"Overwrite backup verification failed (expected {ShortHash(SHA256Before)}, found {ShortHash(BackupHash)}). Recovery artifacts preserved at {BackupPath}; inspect them before retrying."
                            );

                        }

                        string DestinationHash = HashFile(ResolvedPath);

                        if (
                            !string.Equals(DestinationHash, SHA256After, StringComparison.Ordinal)
                        )
                        {

                            throw new InvalidOperationException(
                                $"Post-commit verification failed: the written file hash {ShortHash(DestinationHash)} does not match the intended content ({ShortHash(SHA256After)}). The previous content is preserved at {BackupPath}."
                            );

                        }

                        UndoToken = TryMintUndoToken(
                            ResolvedPath,
                            OriginalFinalPath,
                            OriginalBytes,
                            SHA256Before,
                            SHA256After,
                            FileSizeBefore,
                            OriginalMtime,
                            OriginalIsReadOnly,
                            EffectiveEncodingName,
                            DetectedNewlineKind,
                            DetectedBOMLength > 0,
                            Permissions.FollowLinks,
                            Warnings
                        );

                        try
                        {

                            File.Delete(BackupPath);

                        }
                        catch (Exception)
                        {

                            Warnings.Add(
                                $"Overwrite backup file could not be removed: {BackupPath}."
                            );

                        }

                        PreserveArtifacts = false;

                    }
                    else
                    {

                        File.Move(TemporaryPath, ResolvedPath, overwrite: false);
                        TemporaryConsumed = true;
                        string DestinationHash = HashFile(ResolvedPath);

                        if (
                            !string.Equals(DestinationHash, SHA256After, StringComparison.Ordinal)
                        )
                        {

                            throw new InvalidOperationException(
                                $"Post-commit verification failed: the written file hash {ShortHash(DestinationHash)} does not match the intended content ({ShortHash(SHA256After)}). The file may be in an unknown state."
                            );

                        }

                        Warnings.Add(
                            "No undo token was issued because this commit created the file."
                        );

                    }

                }
                finally
                {

                    if (!TemporaryConsumed && File.Exists(TemporaryPath))

                    {

                        try
                        {

                            File.Delete(TemporaryPath);

                        }
                        catch (Exception) { }

                    }

                    if (
                        !PreserveArtifacts
                        && BackupPath != null
                        && File.Exists(BackupPath)
                    )
                    {

                        try
                        {

                            File.Delete(BackupPath);

                        }
                        catch (Exception) { }

                    }

                }

            }
            finally
            {

                Monitor.Exit(HeldEntry.Gate);
                ReleaseCommitLockEntry(OriginalFinalPath, HeldEntry);

            }

            Result.BytesWritten = ProposedBytes.Length;
            Result.UndoToken = UndoToken;
            Result.CreatedParents = CreatedParents;

            if (Request.IncludeMetadata)

            {

                try
                {

                    Result.CreatedUTC = File.GetCreationTimeUtc(ResolvedPath).ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    );
                    Result.LastModifiedUTC = File.GetLastWriteTimeUtc(ResolvedPath).ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    );
                    Result.IsReadOnly =
                        (File.GetAttributes(ResolvedPath) & FileAttributes.ReadOnly) != 0;

                }
                catch (Exception) { }

            }

            Result.Content = FileExists
                ? $"Wrote {ResolvedPath} ({FileSizeBefore} -> {ProposedBytes.Length} bytes)."
                : $"Created {ResolvedPath} ({ProposedBytes.Length} bytes).";

            return Result;

        }

        private static string? TryMintUndoToken(

            string ResolvedPath,
            string OriginalFinalPath,
            byte[] OriginalBytes,
            string SHA256Before,
            string SHA256After,
            long FileSizeBefore,
            DateTime OriginalMtime,
            bool OriginalIsReadOnly,
            string EncodingName,
            string DetectedNewlineKind,
            bool HadBOM,
            bool FollowLinks,
            List<string> Warnings
        )

        {

            string ResultingIdentity = string.Empty;

            try
            {

                using FileStream ResultStream = PathGuard.OpenReadStream(
                    ResolvedPath,
                    FollowLinks
                );

                if (
                    PolicyGuard.TryGetHandleIdentity(
                        "postcommit",
                        ResultStream,
                        out string CapturedIdentity,
                        out _,
                        out _
                    )
                )
                {

                    ResultingIdentity = CapturedIdentity;

                }

            }
            catch (Exception) { }

            if (ResultingIdentity.Length == 0)

            {

                Warnings.Add("Undo token could not be issued (resulting identity unavailable).");

                return null;

            }

            string UndoID = Guid.NewGuid().ToString("N");
            TokenGuard.UndoMaterialMetadata UndoMetadata = new()
            {

                Path = OriginalFinalPath,
                ResultingIdentity = ResultingIdentity,
                PreviousSHA256 = SHA256Before,
                ResultSHA256 = SHA256After,
                PreviousSize = FileSizeBefore,
                PreviousMtimeTicks = OriginalMtime.Ticks,
                PreviousIsReadOnly = OriginalIsReadOnly,
                Encoding = EncodingName,
                NewlineMode = DetectedNewlineKind,
                HadBOM = HadBOM,
                CreatedUnixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),

            };

            if (!TokenGuard.TrySaveUndoMaterial(UndoID, OriginalBytes, UndoMetadata))

            {

                Warnings.Add(
                    "Undo recovery material could not be stored; no undo token was issued."
                );

                return null;

            }

            string? Token = null;

            try
            {

                Token = TokenGuard.MintUndo(
                    UndoID,
                    OriginalFinalPath,
                    ResultingIdentity,
                    SHA256Before,
                    SHA256After
                );

            }
            catch (Exception)
            {

                Token = null;

            }

            if (Token == null)

            {

                Warnings.Add("Undo token could not be issued.");

            }

            return Token;

        }

        private static string BuildPreview(
            string ResolvedPath,
            bool FileExists,
            string OriginalText,
            string PreparedContent,
            int Limit
        )

        {

            if (!FileExists)
            {

                return BoundText(PreparedContent, Limit);

            }

            string[] OldLines = SplitPreviewLines(OriginalText);
            string[] NewLines = SplitPreviewLines(PreparedContent);

            if ((long)OldLines.Length * NewLines.Length > 4_000_000)

            {

                return BoundText(
                    "(diff omitted: content too large to compare line-by-line)\n" + PreparedContent,
                    Limit
                );

            }

            int Rows = OldLines.Length;
            int Columns = NewLines.Length;
            int[,] Table = new int[Rows + 1, Columns + 1];

            for (int Row = Rows - 1; Row >= 0; Row--)
            {

                for (int Column = Columns - 1; Column >= 0; Column--)
                {

                    Table[Row, Column] =
                        string.Equals(OldLines[Row], NewLines[Column], StringComparison.Ordinal)
                            ? Table[Row + 1, Column + 1] + 1
                            : Math.Max(Table[Row + 1, Column], Table[Row, Column + 1]);

                }

            }

            List<(char Kind, string Line)> Operations = [];
            int OldIndex = 0;
            int NewIndex = 0;

            while (OldIndex < Rows && NewIndex < Columns)

            {

                if (
                    string.Equals(
                        OldLines[OldIndex],
                        NewLines[NewIndex],
                        StringComparison.Ordinal
                    )
                )
                {

                    Operations.Add((' ', OldLines[OldIndex]));
                    OldIndex++;
                    NewIndex++;

                }
                else if (Table[OldIndex + 1, NewIndex] >= Table[OldIndex, NewIndex + 1])
                {

                    Operations.Add(('-', OldLines[OldIndex]));
                    OldIndex++;

                }
                else
                {

                    Operations.Add(('+', NewLines[NewIndex]));
                    NewIndex++;

                }

            }

            while (OldIndex < Rows)
            {

                Operations.Add(('-', OldLines[OldIndex]));
                OldIndex++;

            }

            while (NewIndex < Columns)
            {

                Operations.Add(('+', NewLines[NewIndex]));
                NewIndex++;

            }

            List<int> ChangeIndexes = [];

            for (int Index = 0; Index < Operations.Count; Index++)
            {

                if (Operations[Index].Kind != ' ')
                {

                    ChangeIndexes.Add(Index);

                }

            }

            if (ChangeIndexes.Count == 0)
            {

                return BoundText("(no content changes)", Limit);

            }

            StringBuilder Builder = new();
            Builder.AppendLine("--- " + ResolvedPath + " (before)");
            Builder.AppendLine("+++ " + ResolvedPath + " (after)");
            int Cursor = 0;

            foreach (int ChangeIndex in ChangeIndexes)
            {

                if (ChangeIndex < Cursor)
                {

                    continue;

                }

                int HunkStart = Math.Max(0, ChangeIndex - 3);
                int HunkEnd = ChangeIndex;

                for (int Scan = ChangeIndex; Scan < Operations.Count; Scan++)
                {

                    if (Operations[Scan].Kind != ' ' && Scan > HunkEnd)
                    {

                        HunkEnd = Scan;

                    }

                }

                int ContextEnd = HunkEnd;
                while (
                    ContextEnd + 1 < Operations.Count
                    && ContextEnd - HunkStart < Operations.Count
                    && Operations[ContextEnd + 1].Kind == ' '
                    && ContextEnd + 1 - ChangeIndex <= 3
                )
                {

                    ContextEnd++;

                }

                int OldStart = 1;
                int NewStart = 1;

                for (int Index = 0; Index < HunkStart; Index++)
                {

                    if (Operations[Index].Kind != '+')
                    {

                        OldStart++;

                    }

                    if (Operations[Index].Kind != '-')
                    {

                        NewStart++;

                    }

                }

                int OldCount = 0;
                int NewCount = 0;

                for (int Index = HunkStart; Index <= ContextEnd && Index < Operations.Count; Index++)
                {

                    if (Operations[Index].Kind != '+')
                    {

                        OldCount++;

                    }

                    if (Operations[Index].Kind != '-')
                    {

                        NewCount++;

                    }

                }

                Builder.AppendLine(
                    $"@@ -{OldStart},{OldCount} +{NewStart},{NewCount} @@"
                );

                for (int Index = HunkStart; Index <= ContextEnd && Index < Operations.Count; Index++)
                {

                    Builder.Append(Operations[Index].Kind);
                    Builder.AppendLine(Operations[Index].Line);

                }

                Cursor = ContextEnd + 1;

            }

            return BoundText(Builder.ToString(), Limit);

        }

        private static string[] SplitPreviewLines(string Text)

        {

            string Unified = Text.Replace("\r\n", "\n").Replace('\r', '\n');
            string[] Lines = Unified.Split('\n');

            if (Lines.Length > 1 && Lines[^1].Length == 0)
            {

                Lines = Lines[..^1];

            }

            return Lines;

        }

        private static string BoundText(string Text, int Limit)

        {

            if (Text.Length <= Limit)
            {

                return Text;

            }

            return Text[..Limit] + $"\n… (truncated, {Text.Length} characters total)";

        }

        private static string NormalizeEnumValue(
            string? Value,
            string Fallback,
            string[] Allowed,
            string ErrorMessage
        )

        {

            string Candidate = string.IsNullOrWhiteSpace(Value) ? Fallback : Value.Trim();

            foreach (string Option in Allowed)
            {

                if (string.Equals(Option, Candidate, StringComparison.OrdinalIgnoreCase))
                {

                    return Option;

                }

            }

            throw new InvalidOperationException(ErrorMessage);

        }

        private static string? NormalizeExpectedHash(string? Value)

        {

            if (string.IsNullOrWhiteSpace(Value))
            {

                return null;

            }

            string Trimmed = Value.Trim();

            if (Trimmed.Length != 64 || !Trimmed.All(Uri.IsHexDigit))
            {

                throw new InvalidOperationException(
                    "ExpectedOriginalSHA256 must be 64 hexadecimal characters."
                );

            }

            return Trimmed.ToLowerInvariant();

        }

        private static string ShortHash(string Hash)

        {

            return Hash.Length <= 12 ? Hash : Hash[..12] + "…";

        }

        private static (string Name, int BOMLength) DetectEncoding(byte[] Bytes)

        {

            if (
                Bytes.Length >= 4
                && Bytes[0] == 0xFF
                && Bytes[1] == 0xFE
                && Bytes[2] == 0x00
                && Bytes[3] == 0x00
            )
            {

                return ("UTF32LE", 4);

            }

            if (
                Bytes.Length >= 4
                && Bytes[0] == 0x00
                && Bytes[1] == 0x00
                && Bytes[2] == 0xFE
                && Bytes[3] == 0xFF
            )
            {

                return ("UTF32BE", 4);

            }

            if (
                Bytes.Length >= 3
                && Bytes[0] == 0xEF
                && Bytes[1] == 0xBB
                && Bytes[2] == 0xBF
            )
            {

                return ("UTF8", 3);

            }

            if (Bytes.Length >= 2 && Bytes[0] == 0xFF && Bytes[1] == 0xFE)
            {

                return ("UTF16LE", 2);

            }

            if (Bytes.Length >= 2 && Bytes[0] == 0xFE && Bytes[1] == 0xFF)
            {

                return ("UTF16BE", 2);

            }

            return ("UTF8", 0);

        }

        private static Encoding ResolveEncoding(string Name)

        {

            return Name switch

            {

                "UTF16LE" => new UnicodeEncoding(false, true, true),
                "UTF16BE" => new UnicodeEncoding(true, true, true),
                "UTF32LE" => new UTF32Encoding(false, true, true),
                "UTF32BE" => new UTF32Encoding(true, true, true),
                "ASCII" => Encoding.GetEncoding(
                    "US-ASCII",
                    EncoderFallback.ExceptionFallback,
                    DecoderFallback.ExceptionFallback
                ),
                _ => new UTF8Encoding(true, true),

            };

        }

        private static byte[] EncodeStrict(string Text, Encoding EffectiveEncoding, string EncodingName)

        {

            try
            {

                return EffectiveEncoding.GetBytes(Text);

            }
            catch (EncoderFallbackException FallbackError)
            {

                throw new InvalidOperationException(
                    $"Content cannot be encoded as {EncodingName}: {FallbackError.Message}"
                );

            }

        }

        private static string DecodeForPreview(byte[] Bytes, int BOMLength, string EncodingName)

        {

            try
            {

                Encoding EffectiveEncoding = ResolveEncoding(EncodingName);

                return EffectiveEncoding.GetString(Bytes, BOMLength, Bytes.Length - BOMLength);

            }
            catch (DecoderFallbackException)
            {

                return Encoding.UTF8.GetString(Bytes);

            }

        }

        private static string NormalizeNewlines(string Text, string TargetKind)

        {

            string Unified = Text.Replace("\r\n", "\n").Replace('\r', '\n');

            return TargetKind switch

            {

                "CRLF" => Unified.Replace("\n", "\r\n"),
                "CR" => Unified.Replace('\n', '\r'),
                _ => Unified,

            };

        }

        private static string DominantNewline(string Text)

        {

            int CRLFCount = 0;
            int LFCount = 0;
            int CRCount = 0;

            for (int Index = 0; Index < Text.Length; Index++)
            {

                if (Text[Index] == '\r')
                {

                    if (Index + 1 < Text.Length && Text[Index + 1] == '\n')
                    {

                        CRLFCount++;
                        Index++;

                    }
                    else
                    {

                        CRCount++;

                    }

                }
                else if (Text[Index] == '\n')
                {

                    LFCount++;

                }

            }

            if (CRLFCount >= LFCount && CRLFCount >= CRCount && CRLFCount > 0)
            {

                return "CRLF";

            }

            if (CRCount > LFCount && CRCount > CRLFCount)
            {

                return "CR";

            }

            return "LF";

        }

        private static string ComputeParamsHash(
            string FinalPath,
            string SHA256After,
            string EncodingName,
            string AppliedNewline,
            bool Overwrite,
            bool CreateParentDirectories,
            long ProposedBytesLength
        )

        {

            string Material = string.Join(
                "\n",
                [
                    FinalPath,
                    SHA256After,
                    EncodingName,
                    AppliedNewline,
                    Overwrite.ToString(),
                    CreateParentDirectories.ToString(),
                    ProposedBytesLength.ToString(
                        System.Globalization.CultureInfo.InvariantCulture
                    ),
                ]
            );

            return Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Material)));

        }

        private static byte[] ReadAllBytes(Stream StreamObject)

        {

            using MemoryStream Copy = new();
            StreamObject.CopyTo(Copy);

            return Copy.ToArray();

        }

        private static string HashStream(Stream StreamObject)

        {

            return Convert.ToHexStringLower(SHA256.HashData(StreamObject));

        }

        private static string HashFile(string Path)

        {

            using FileStream StreamObject = new(
                Path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read
            );

            return HashStream(StreamObject);

        }

        private static byte[] ConcatBytes(byte[] First, byte[] Second)

        {

            byte[] Combined = new byte[First.Length + Second.Length];
            Buffer.BlockCopy(First, 0, Combined, 0, First.Length);
            Buffer.BlockCopy(Second, 0, Combined, First.Length, Second.Length);

            return Combined;

        }

        private static CommitLockEntry AcquireCommitLockEntry(string FinalPath)

        {

            using (CommitLocksGate.EnterScope())
            {

                if (!CommitLocksByPath.TryGetValue(FinalPath, out CommitLockEntry? Entry))
                {

                    Entry = new CommitLockEntry();
                    CommitLocksByPath[FinalPath] = Entry;

                }

                Entry.References++;

                return Entry;

            }

        }

        private static void ReleaseCommitLockEntry(string FinalPath, CommitLockEntry Entry)

        {

            using (CommitLocksGate.EnterScope())
            {

                Entry.References--;

                if (
                    Entry.References <= 0
                    && CommitLocksByPath.TryGetValue(FinalPath, out CommitLockEntry? Current)
                    && ReferenceEquals(Current, Entry)
                )
                {

                    _ = CommitLocksByPath.Remove(FinalPath);

                }

            }

        }

    }

}
