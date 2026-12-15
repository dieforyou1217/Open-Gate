using System.Security.Cryptography;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.MoveFile

{

    internal static class Processor

    {

        private const long AbsoluteMaxMoveBytes = 512L * 1024 * 1024;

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
            MoveFilePermissionSettings Permissions =
                Settings.MoveFile
                ?? throw new InvalidOperationException("Local configuration is invalid.");

            string ResolvedSource = PathGuard.ResolveAndValidatePath(
                Request.SourcePath,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );
            string ResolvedDestination = PathGuard.ResolveAndValidatePath(
                Request.DestinationPath,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedSource))

            {

                throw new InvalidOperationException(
                    "Source is a directory; Move-File moves regular files only in this version."
                );

            }

            if (!File.Exists(ResolvedSource))

            {

                throw new FileNotFoundException("Requested file was not found.");

            }

            bool CaseOnlyChange =
                string.Equals(
                    ResolvedSource,
                    ResolvedDestination,
                    StringComparison.OrdinalIgnoreCase
                )
                && !string.Equals(
                    ResolvedSource,
                    ResolvedDestination,
                    StringComparison.Ordinal
                );

            if (
                !CaseOnlyChange
                && string.Equals(
                    ResolvedSource,
                    ResolvedDestination,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {

                throw new InvalidOperationException(
                    "Source and destination are the same file."
                );

            }

            if (Permissions.BlockSensitiveFiles)

            {

                PolicyGuard.EnsureFileAllowed(ResolvedSource);
                PolicyGuard.EnsureFileNameAllowed(ResolvedDestination);

            }

            if (Directory.Exists(ResolvedDestination))

            {

                throw new InvalidOperationException(
                    $"Destination is an existing directory: {ResolvedDestination}. Move-File does not overwrite existing files or directories."
                );

            }

            if (File.Exists(ResolvedDestination) && !CaseOnlyChange)

            {

                throw new InvalidOperationException(
                    $"Destination already exists: {ResolvedDestination}. Move-File does not overwrite existing files."
                );

            }

            FileAttributes SourceAttributes = File.GetAttributes(ResolvedSource);

            if ((SourceAttributes & FileAttributes.ReparsePoint) != 0)

            {

                throw new InvalidOperationException(
                    "Source is a symbolic link or junction; moving links is not supported."
                );

            }

            if (
                Permissions.BlockSensitiveFiles
                && PolicyGuard.HasSensitiveHardlinkName(ResolvedSource)
            )
            {

                throw new InvalidOperationException(
                    "Access to this file is blocked by local permissions."
                );

            }

            string DestinationParent = Path.GetDirectoryName(ResolvedDestination) ?? string.Empty;
            bool ParentExists =
                DestinationParent.Length > 0 && Directory.Exists(DestinationParent);

            if (!ParentExists && !Request.CreateParentDirectories)

            {

                throw new InvalidOperationException(
                    $"Destination parent directory does not exist: {DestinationParent}. Set CreateParentDirectories to true to create it."
                );

            }

            string SourceFinalPath = ResolvedSource;
            string? SourceIdentity = null;
            DateTime SourceMtime = default;
            bool SourceIsReadOnly = (SourceAttributes & FileAttributes.ReadOnly) != 0;
            long SourceSize = 0;

            using (
                FileStream StreamObject = PathGuard.OpenReadStream(
                    ResolvedSource,
                    Permissions.FollowLinks
                )
            )
            {

                string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                    StreamObject,
                    Permissions.AllowNetworkPaths,
                    Permissions.AllowHiddenOrSystemFiles
                );

                if (!string.IsNullOrEmpty(FinalPath))
                {

                    SourceFinalPath = FinalPath;

                }

                if (!Permissions.FollowLinks)

                {

                    PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedSource);

                }

                if (Permissions.BlockSensitiveFiles)
                {

                    PolicyGuard.EnsureFileAllowed(SourceFinalPath);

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

                SourceIdentity = FileIdentity;
                SourceMtime = LastWriteUTC;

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

                SourceIsReadOnly = HandleIsReadOnly == true;
                SourceSize = HandleSize;

            }

            if (SourceSize > AbsoluteMaxMoveBytes)

            {

                throw new InvalidOperationException(
                    $"File size {SourceSize} bytes exceeds the maximum movable size of {AbsoluteMaxMoveBytes} bytes."
                );

            }

            if (
                !CaseOnlyChange
                && string.Equals(
                    SourceFinalPath,
                    ResolvedDestination,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {

                throw new InvalidOperationException(
                    "Source and destination are the same file."
                );

            }

            string SourceSHA256;

            using (
                FileStream HashStreamObject = PathGuard.OpenReadStream(
                    ResolvedSource,
                    Permissions.FollowLinks
                )
            )
            {

                SourceSHA256 = HashStream(HashStreamObject);

            }

            bool CrossVolume = !string.Equals(
                Path.GetPathRoot(ResolvedSource),
                Path.GetPathRoot(ResolvedDestination),
                StringComparison.OrdinalIgnoreCase
            );
            string? ExpectedHash = NormalizeExpectedHash(Request.ExpectedSourceSHA256);
            List<string> Warnings = [];

            if (Request.DryRun)

            {

                if (ExpectedHash != null && ExpectedHash != SourceSHA256)

                {

                    Warnings.Add(
                        "ExpectedSourceSHA256 does not match the source file; a commit with it would be refused as stale."
                    );

                }

            }
            else
            {

                if (ExpectedHash == null)

                {

                    throw new InvalidOperationException(
                        "ExpectedSourceSHA256 is required for commits (DryRun = false). Pass the SourceSHA256 from the dry-run preview."
                    );

                }

                if (!string.Equals(ExpectedHash, SourceSHA256, StringComparison.Ordinal))

                {

                    throw new InvalidOperationException(
                        $"Stale move refused: ExpectedSourceSHA256 {ShortHash(ExpectedHash)} does not match the source file ({ShortHash(SourceSHA256)}). Re-read the file and retry."
                    );

                }

            }

            string ParamsHash = ComputeParamsHash(
                SourceFinalPath,
                ResolvedDestination,
                SourceSHA256,
                SourceSize,
                Request.CreateParentDirectories
            );

            if (!Request.DryRun && !string.IsNullOrEmpty(Request.PreviewToken))

            {

                (string Category, string Message)? PreviewError = TokenGuard.VerifyPreview(
                    Request.PreviewToken,
                    SourceFinalPath,
                    SourceIdentity ?? string.Empty,
                    SourceSHA256,
                    SourceSHA256,
                    "MoveFile",
                    ParamsHash,
                    Consume: true
                );

                if (PreviewError != null)

                {

                    throw new InvalidOperationException(PreviewError.Value.Message);

                }

            }

            Result Result = new()
            {

                SourcePath = ResolvedSource,
                DestinationPath = ResolvedDestination,
                Mode = "Move-File",
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                BytesMoved = SourceSize,
                SourceSHA256 = SourceSHA256,
                CrossVolume = CrossVolume,
                CreatedParents = !ParentExists,
                Warnings = Warnings,

            };

            if (Request.IncludeMetadata)

            {

                Result.LastModifiedUTC = SourceMtime.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.IsReadOnly = SourceIsReadOnly;

            }

            if (Request.DryRun)

            {

                try
                {

                    Result.PreviewToken = TokenGuard.MintPreview(
                        SourceFinalPath,
                        SourceIdentity ?? string.Empty,
                        SourceSHA256,
                        SourceSHA256,
                        "MoveFile",
                        ParamsHash
                    );

                }
                catch (Exception)
                {

                    Result.PreviewToken = null;

                }

                Result.Content =
                    $"Preview: would move {ResolvedSource} -> {ResolvedDestination} ({SourceSize} bytes).";

                return Result;

            }

            string FirstKey = string.Compare(SourceFinalPath, ResolvedDestination, StringComparison.OrdinalIgnoreCase) <= 0
                ? SourceFinalPath
                : ResolvedDestination;
            string SecondKey = string.Equals(FirstKey, SourceFinalPath, StringComparison.OrdinalIgnoreCase)
                ? ResolvedDestination
                : SourceFinalPath;
            CommitLockEntry FirstEntry = AcquireCommitLockEntry(FirstKey);
            CommitLockEntry? SecondEntry = string.Equals(FirstKey, SecondKey, StringComparison.OrdinalIgnoreCase)
                ? null
                : AcquireCommitLockEntry(SecondKey);
            bool SecondEntered = false;
            bool CreatedParents = false;

            Monitor.Enter(FirstEntry.Gate);

            try
            {

                if (SecondEntry != null)
                {

                    Monitor.Enter(SecondEntry.Gate);
                    SecondEntered = true;

                }

                if (Directory.Exists(ResolvedSource))

                {

                    throw new InvalidOperationException(
                        "Source is now a directory; Move-File moves regular files only in this version."
                    );

                }

                if (!File.Exists(ResolvedSource))

                {

                    throw new InvalidOperationException(
                        "Stale move refused: the source file was removed after it was read. Re-read the path and retry."
                    );

                }

                if (
                    (File.Exists(ResolvedDestination) || Directory.Exists(ResolvedDestination))
                    && !CaseOnlyChange
                )

                {

                    throw new InvalidOperationException(
                        $"Destination already exists: {ResolvedDestination}. Move-File does not overwrite existing files."
                    );

                }

                string CurrentHash;

                using (
                    FileStream RecheckStream = PathGuard.OpenReadStream(
                        ResolvedSource,
                        Permissions.FollowLinks
                    )
                )
                {

                    CurrentHash = HashStream(RecheckStream);

                }

                if (!string.Equals(CurrentHash, ExpectedHash, StringComparison.Ordinal))

                {

                    throw new InvalidOperationException(
                        $"Stale move refused: the source file changed after it was read (ExpectedSourceSHA256 {ShortHash(ExpectedHash ?? string.Empty)}, current {ShortHash(CurrentHash)}). Re-read the file and retry."
                    );

                }

                if (Permissions.BlockSensitiveFiles)

                {

                    PolicyGuard.EnsureFileAllowed(ResolvedSource);
                    PolicyGuard.EnsureFileNameAllowed(ResolvedDestination);

                }

                if (!Directory.Exists(DestinationParent))

                {

                    if (!Request.CreateParentDirectories)

                    {

                        throw new InvalidOperationException(
                            $"Destination parent directory does not exist: {DestinationParent}. Set CreateParentDirectories to true to create it."
                        );

                    }

                    _ = PathGuard.ResolveAndValidatePath(
                        DestinationParent,
                        Permissions.FollowLinks,
                        Permissions.AllowNetworkPaths,
                        Permissions.AllowHiddenOrSystemFiles
                    );
                    Directory.CreateDirectory(DestinationParent);
                    CreatedParents = true;

                }

                if (CaseOnlyChange)
                {

                    string IntermediatePath = Path.Combine(
                        DestinationParent,
                        "."
                            + Path.GetFileName(ResolvedSource)
                            + ".case-"
                            + Guid.NewGuid().ToString("N")
                            + ".tmp"
                    );

                    File.Move(ResolvedSource, IntermediatePath, overwrite: false);

                    try
                    {

                        File.Move(IntermediatePath, ResolvedDestination, overwrite: false);

                    }
                    catch (Exception)
                    {

                        try
                        {

                            File.Move(IntermediatePath, ResolvedSource, overwrite: false);

                        }
                        catch (Exception) { }

                        throw;

                    }

                }
                else if (!CrossVolume)
                {

                    File.Move(ResolvedSource, ResolvedDestination, overwrite: false);

                }
                else
                {

                    string TemporaryPath = Path.Combine(
                        DestinationParent,
                        "."
                            + Path.GetFileName(ResolvedDestination)
                            + ".move-"
                            + Guid.NewGuid().ToString("N")
                            + ".tmp"
                    );
                    bool TemporaryConsumed = false;

                    try
                    {

                        using (
                            FileStream SourceStream = PathGuard.OpenReadStream(
                                ResolvedSource,
                                Permissions.FollowLinks
                            )
                        )
                        using (
                            FileStream TemporaryStream = new(
                                TemporaryPath,
                                FileMode.CreateNew,
                                FileAccess.Write,
                                FileShare.None
                            )
                        )
                        {

                            SourceStream.CopyTo(TemporaryStream);
                            TemporaryStream.Flush(flushToDisk: true);

                        }

                        string TemporaryHash = HashFile(TemporaryPath);

                        if (
                            !string.Equals(
                                TemporaryHash,
                                ExpectedHash,
                                StringComparison.Ordinal
                            )
                        )
                        {

                            throw new InvalidOperationException(
                                "Cross-volume copy verification failed (hash mismatch); the source file was not removed."
                            );

                        }

                        File.SetLastWriteTimeUtc(TemporaryPath, SourceMtime);
                        File.Move(TemporaryPath, ResolvedDestination, overwrite: false);
                        TemporaryConsumed = true;

                        try
                        {

                            FileAttributes DestinationAttributes = File.GetAttributes(
                                ResolvedSource
                            );

                            if ((DestinationAttributes & FileAttributes.ReadOnly) != 0)
                            {

                                File.SetAttributes(
                                    ResolvedSource,
                                    DestinationAttributes & ~FileAttributes.ReadOnly
                                );

                            }

                            File.Delete(ResolvedSource);

                        }
                        catch (Exception DeleteError)
                        {

                            throw new InvalidOperationException(
                                "Cross-volume move published the destination but could not remove the source ("
                                    + DeleteError.Message
                                    + "). Both copies exist: "
                                    + ResolvedSource
                                    + " and "
                                    + ResolvedDestination
                                    + "."
                            );

                        }

                        try
                        {

                            File.SetAttributes(ResolvedDestination, SourceAttributes);

                        }
                        catch (Exception) { }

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

                    }

                    Warnings.Add(
                        "Cross-volume move: the file was copied and hash-verified at the destination before the source was removed."
                    );

                }

                if (!File.Exists(ResolvedDestination))

                {

                    throw new InvalidOperationException(
                        "Post-move verification failed: the destination file does not exist."
                    );

                }

                if (new FileInfo(ResolvedDestination).Length != SourceSize)

                {

                    throw new InvalidOperationException(
                        "Post-move verification failed: the destination size does not match the source size."
                    );

                }

            }
            finally
            {

                if (SecondEntered && SecondEntry != null)
                {

                    Monitor.Exit(SecondEntry.Gate);

                }

                Monitor.Exit(FirstEntry.Gate);

                if (SecondEntry != null)
                {

                    ReleaseCommitLockEntry(SecondKey, SecondEntry);

                }

                ReleaseCommitLockEntry(FirstKey, FirstEntry);

            }

            Result.CreatedParents = CreatedParents;
            Result.Content =
                $"Moved {ResolvedSource} -> {ResolvedDestination} ({SourceSize} bytes).";

            return Result;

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
                    "ExpectedSourceSHA256 must be 64 hexadecimal characters."
                );

            }

            return Trimmed.ToLowerInvariant();

        }

        private static string ShortHash(string Hash)

        {

            return Hash.Length <= 12 ? Hash : Hash[..12] + "…";

        }

        private static string ComputeParamsHash(
            string SourceFinalPath,
            string DestinationPath,
            string SourceSHA256,
            long SourceSize,
            bool CreateParentDirectories
        )

        {

            string Material = string.Join(
                "\n",
                [
                    SourceFinalPath,
                    DestinationPath,
                    SourceSHA256,
                    SourceSize.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    CreateParentDirectories.ToString(),
                ]
            );

            return Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Material)));

        }

        private static string HashStream(Stream StreamObject)

        {

            if (StreamObject.CanSeek)
            {

                StreamObject.Seek(0, SeekOrigin.Begin);

            }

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
