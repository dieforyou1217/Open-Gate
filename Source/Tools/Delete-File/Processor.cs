using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.DeleteFile

{
    internal static partial class Processor

    {
        private const long AbsoluteMaxDeleteBytes = 2L * 1024 * 1024 * 1024;
        private const int AbsoluteMaxDeleteEntries = 100_000;

        private const string EmptySHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        internal sealed class DeleteException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class TreeSnapshot

        {
            internal required string Digest { get; init; }
            internal required long TotalBytes { get; init; }
            internal required int Entries { get; init; }
            internal required List<string> EntryList { get; init; }
            internal required bool EntryListTruncated { get; init; }
        }

        private sealed class DeleteLockEntry

        {
            internal readonly object Gate = new();
            internal int References;
        }

        private static readonly Lock DeleteLocksGate = new();
        private static readonly Dictionary<string, DeleteLockEntry> DeleteLocksByPath = new(
            StringComparer.OrdinalIgnoreCase
        );

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            DeleteFilePermissionSettings Permissions =
                Settings.DeleteFile
                ?? throw new DeleteException(
                    "AccessDenied",
                    "Local configuration is invalid. Delete-File refused the request."
                );
            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );
            bool IsDirectory = Directory.Exists(ResolvedPath);
            bool Exists = IsDirectory || File.Exists(ResolvedPath);

            if (!Exists)

            {
                throw new FileNotFoundException("Requested file was not found.");
            }

            FileAttributes RootAttributes = File.GetAttributes(ResolvedPath);

            if ((RootAttributes & FileAttributes.ReparsePoint) != 0)

            {
                throw new DeleteException(
                    "InvalidParameters",
                    "The target is a link or junction; Delete-File never deletes through a link. Delete the link's target or remove the link separately."
                );
            }

            if (IsDirectory)

            {
                if (!Permissions.AllowDirectoryDelete)

                {
                    throw new DeleteException(
                        "AccessDenied",
                        "Directory deletion is disabled by local permissions."
                    );
                }

                if (!Request.Recursive)

                {
                    throw new DeleteException(
                        "InvalidParameters",
                        "Deleting a directory requires Recursive = true."
                    );
                }
            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileAllowed(ResolvedPath);
            }

            if (Request.UseRecycleBin && !Permissions.AllowRecycleBin)

            {
                throw new DeleteException(
                    "AccessDenied",
                    "Deleting to the recycle bin is disabled by local permissions."
                );
            }

            if (!Request.UseRecycleBin && !Permissions.AllowPermanentDelete)

            {
                throw new DeleteException(
                    "AccessDenied",
                    "Permanent deletion is disabled by local permissions."
                );
            }

            string OriginalFinalPath = ResolvedPath;
            string? OriginalIdentity = null;
            DateTime OriginalMtime = default;
            bool OriginalIsReadOnly = false;
            long FileSizeBefore = 0;
            int EntriesAffected = 1;
            DateTime? CreatedUTC = null;
            DateTime? LastWriteUTC = null;
            List<string> PreviewEntries = [];
            bool PreviewEntriesTruncated = false;
            string SHA256Before;

            if (IsDirectory)

            {
                TreeSnapshot Snapshot = SnapshotTree(ResolvedPath, Permissions);
                SHA256Before = Snapshot.Digest;
                FileSizeBefore = Snapshot.TotalBytes;
                EntriesAffected = Snapshot.Entries + 1;
                PreviewEntries = Snapshot.EntryList;
                PreviewEntriesTruncated = Snapshot.EntryListTruncated;
            }
            else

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
                        out DateTime LastWriteTimeUTC,
                        out int IdentityNativeError
                    )
                )

                {
                    throw new DeleteException(
                        "FileIdentityUnavailable",
                        IdentityNativeError != 0
                            ? $"A verified file identity could not be established (Win32 error {IdentityNativeError}), so the delete was refused."
                            : "A verified file identity could not be established, so the delete was refused."
                    );
                }

                OriginalIdentity = FileIdentity;
                OriginalMtime = LastWriteTimeUTC;

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "initial",
                        StreamObject,
                        out long HandleSize,
                        out DateTime? CreationTimeUTC,
                        out DateTime? HandleLastWriteUTC,
                        out _,
                        out bool? HandleIsReadOnly,
                        out int MetadataNativeError,
                        out string? MetadataFailureDetail
                    )
                )

                {
                    throw new DeleteException(
                        "FileSizeUnavailable",
                        MetadataFailureDetail
                            ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                    );
                }

                OriginalIsReadOnly = HandleIsReadOnly == true;
                FileSizeBefore = HandleSize;
                CreatedUTC = CreationTimeUTC;
                LastWriteUTC = HandleLastWriteUTC ?? LastWriteTimeUTC;

                byte[] OriginalBytes = ReadAllBytes(StreamObject, HandleSize);
                SHA256Before = Convert.ToHexStringLower(SHA256.HashData(OriginalBytes));
                PreviewEntries = [Path.GetFileName(ResolvedPath)];
            }

            string ParamsHash = ComputeParamsHash(
                OriginalFinalPath,
                SHA256Before,
                IsDirectory,
                Request.Recursive,
                Request.UseRecycleBin
            );
            Result Result = new()
            {
                Path = ResolvedPath,
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                FileExistedBefore = true,
                IsDirectory = IsDirectory,
                EntriesAffected = EntriesAffected,
                FileSizeBytes = FileSizeBefore,
                SHA256Before = SHA256Before,
                Entries = Request.IncludeEntries ? PreviewEntries : [],
                EntriesTruncated = Request.IncludeEntries && PreviewEntriesTruncated,
            };

            if (Request.IncludeMetadata && !IsDirectory)

            {
                Result.CreatedUTC = CreatedUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastModifiedUTC = LastWriteUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.IsReadOnly = OriginalIsReadOnly;
            }

            if (Request.DryRun)

            {
                try

                {
                    Result.PreviewToken = TokenGuard.MintPreview(
                        OriginalFinalPath,
                        OriginalIdentity ?? string.Empty,
                        SHA256Before,
                        EmptySHA256,
                        "DeleteFile",
                        ParamsHash
                    );
                }
                catch (Exception)

                {
                    Result.PreviewToken = null;
                }

                Result.Content =
                    "Preview: would delete "
                    + (IsDirectory ? "directory " : string.Empty)
                    + ResolvedPath
                    + " ("
                    + EntriesAffected
                    + " entr"
                    + (EntriesAffected == 1 ? "y" : "ies")
                    + ", "
                    + FileSizeBefore
                    + " bytes).";

                return Result;
            }

            string? ExpectedHash = NormalizeExpectedHash(Request.ExpectedSHA256);

            if (ExpectedHash == null)

            {
                throw new DeleteException(
                    "InvalidParameters",
                    "ExpectedSHA256 is required for commits (DryRun = false). Pass the SHA256Before from the dry-run preview."
                );
            }

            if (!string.Equals(ExpectedHash, SHA256Before, StringComparison.Ordinal))

            {
                throw new DeleteException(
                    "StaleFingerprint",
                    $"Stale delete refused: ExpectedSHA256 {ShortHash(ExpectedHash)} does not match the current content ({ShortHash(SHA256Before)}). Re-read the target and retry."
                );
            }

            if (!string.IsNullOrEmpty(Request.PreviewToken))

            {
                (string Category, string Message)? PreviewError = TokenGuard.VerifyPreview(
                    Request.PreviewToken,
                    OriginalFinalPath,
                    OriginalIdentity ?? string.Empty,
                    SHA256Before,
                    EmptySHA256,
                    "DeleteFile",
                    ParamsHash,
                    Consume: true
                );

                if (PreviewError != null)

                {
                    throw new DeleteException(
                        PreviewError.Value.Category,
                        PreviewError.Value.Message
                    );
                }
            }

            DeleteLockEntry HeldEntry = AcquireDeleteLockEntry(OriginalFinalPath);
            Monitor.Enter(HeldEntry.Gate);

            try

            {
                if (!File.Exists(ResolvedPath) && !Directory.Exists(ResolvedPath))

                {
                    throw new DeleteException(
                        "StaleFingerprint",
                        "Stale delete refused: the target was removed after it was read."
                    );
                }

                bool StillDirectory = Directory.Exists(ResolvedPath);

                if (StillDirectory != IsDirectory)

                {
                    throw new DeleteException(
                        "FileChanged",
                        "The target changed type during the delete; nothing was deleted. Re-read it and retry."
                    );
                }

                string CurrentHash = IsDirectory
                    ? SnapshotTree(ResolvedPath, Permissions).Digest
                    : HashFileUnderGuard(ResolvedPath, Permissions);

                if (!string.Equals(CurrentHash, ExpectedHash, StringComparison.Ordinal))

                {
                    throw new DeleteException(
                        "StaleFingerprint",
                        $"Stale delete refused: the target changed after it was read (ExpectedSHA256 {ShortHash(ExpectedHash)}, current {ShortHash(CurrentHash)}). Re-read it and retry."
                    );
                }

                if (Permissions.BlockSensitiveFiles)

                {
                    PolicyGuard.EnsureFileAllowed(ResolvedPath);
                }

                bool Recycled = false;

                if (Request.UseRecycleBin)

                {
                    if (!Permissions.AllowRecycleBin)

                    {
                        throw new DeleteException(
                            "AccessDenied",
                            "Deleting to the recycle bin is disabled by local permissions."
                        );
                    }

                    Recycled = TryRecycle(ResolvedPath, out int ShellCode);

                    if (!Recycled)

                    {
                        Result.Warnings.Add(
                            "The shell recycle operation failed (code "
                                + ShellCode
                                + "); the delete fell back to permanent removal."
                        );
                    }
                }

                Result.RecycleBinUsed = Recycled;

                if (!Recycled)

                {
                    if (!Permissions.AllowPermanentDelete)

                    {
                        throw new DeleteException(
                            "AccessDenied",
                            "Permanent deletion is disabled by local permissions and the target was not recycled."
                        );
                    }

                    DeletePermanent(ResolvedPath, IsDirectory);
                }

                if (File.Exists(ResolvedPath) || Directory.Exists(ResolvedPath))

                {
                    throw new DeleteException(
                        "NativeOperationFailed",
                        "The target still exists after the delete; a handle may be holding it open."
                    );
                }
            }
            finally

            {
                Monitor.Exit(HeldEntry.Gate);
                ReleaseDeleteLockEntry(OriginalFinalPath, HeldEntry);
            }

            Result.Content =
                "Deleted "
                + (IsDirectory ? "directory " : string.Empty)
                + ResolvedPath
                + " ("
                + FileSizeBefore
                + " bytes, "
                + (Result.RecycleBinUsed ? "recycle bin" : "permanent")
                + ").";

            return Result;
        }

        private static TreeSnapshot SnapshotTree(
            string RootPath,
            DeleteFilePermissionSettings Permissions
        )

        {
            const int MaxPreviewEntries = 200;
            List<string> Lines = [];
            List<string> EntryList = [];
            bool EntryListTruncated = false;
            long TotalBytes = 0;
            int Entries = 0;
            Queue<string> Pending = new();

            Pending.Enqueue(RootPath);

            while (Pending.Count > 0)

            {
                string DirectoryPath = Pending.Dequeue();

                foreach (string EntryPath in Directory.EnumerateFileSystemEntries(DirectoryPath))

                {
                    Entries++;

                    if (Entries > AbsoluteMaxDeleteEntries)

                    {
                        throw new DeleteException(
                            "InvalidParameters",
                            $"The directory tree exceeds the maximum of {AbsoluteMaxDeleteEntries} entries; delete it in parts."
                        );
                    }

                    FileAttributes Attributes = File.GetAttributes(EntryPath);
                    bool EntryIsDirectory = (Attributes & FileAttributes.Directory) != 0;

                    if ((Attributes & FileAttributes.ReparsePoint) != 0)

                    {
                        throw new DeleteException(
                            "InvalidParameters",
                            "The directory tree contains a link or junction; delete the link separately so its target is never followed."
                        );
                    }

                    if (
                        !Permissions.AllowHiddenOrSystemFiles
                        && (Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0
                    )

                    {
                        throw new DeleteException(
                            "AccessDenied",
                            $"Hidden or system entry blocked by local permissions: {EntryPath}"
                        );
                    }

                    if (
                        Permissions.BlockSensitiveFiles
                        && PolicyGuard.IsSensitiveFileName(EntryPath)
                    )

                    {
                        throw new DeleteException(
                            "AccessDenied",
                            $"Access to this file is blocked by local permissions: {EntryPath}"
                        );
                    }

                    string RelativePath = Path
                        .GetRelativePath(RootPath, EntryPath)
                        .Replace('\\', '/');

                    if (EntryList.Count < MaxPreviewEntries)

                    {
                        EntryList.Add(RelativePath + (EntryIsDirectory ? "/" : string.Empty));
                    }
                    else

                    {
                        EntryListTruncated = true;
                    }

                    if (EntryIsDirectory)

                    {
                        Pending.Enqueue(EntryPath);
                        Lines.Add("D\u0000" + RelativePath);
                    }
                    else

                    {
                        FileInfo Information = new(EntryPath);

                        TotalBytes += Information.Length;

                        if (TotalBytes > AbsoluteMaxDeleteBytes)

                        {
                            throw new DeleteException(
                                "InvalidParameters",
                                $"The directory tree exceeds the maximum deletable size of {AbsoluteMaxDeleteBytes} bytes; delete it in parts."
                            );
                        }

                        Lines.Add(
                            "F\u0000"
                                + RelativePath
                                + "\u0000"
                                + Information.Length
                                + "\u0000"
                                + Information.LastWriteTimeUtc.Ticks
                        );
                    }

                }

            }

            Lines.Sort(StringComparer.Ordinal);

            return new TreeSnapshot
            {
                Digest = Convert.ToHexStringLower(
                    SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", Lines)))
                ),
                TotalBytes = TotalBytes,
                Entries = Entries,
                EntryList = EntryList,
                EntryListTruncated = EntryListTruncated,
            };
        }

        private static string HashFileUnderGuard(
            string ResolvedPath,
            DeleteFilePermissionSettings Permissions
        )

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

            if (!Permissions.FollowLinks)

            {
                PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);
            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileAllowed(FinalPath);
            }

            return Convert.ToHexStringLower(SHA256.HashData(StreamObject));
        }

        private static void DeletePermanent(string FullPath, bool IsDirectory)

        {
            if (!IsDirectory)

            {
                ClearReadOnly(FullPath);

                File.Delete(FullPath);

                return;
            }

            foreach (
                string FilePath in Directory.EnumerateFiles(
                    FullPath,
                    "*",
                    SearchOption.AllDirectories
                )
            )

            {
                ClearReadOnly(FilePath);
            }

            Directory.Delete(FullPath, recursive: true);
        }

        private static void ClearReadOnly(string FilePath)

        {
            try

            {
                FileAttributes Attributes = File.GetAttributes(FilePath);

                if ((Attributes & FileAttributes.ReadOnly) != 0)

                {
                    File.SetAttributes(FilePath, Attributes & ~FileAttributes.ReadOnly);
                }

            }
            catch (Exception) { }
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
                throw new DeleteException(
                    "InvalidParameters",
                    "ExpectedSHA256 must be 64 hexadecimal characters."
                );
            }

            return Trimmed.ToLowerInvariant();
        }

        private static string ShortHash(string Hash)

        {
            return Hash.Length <= 12 ? Hash : Hash[..12] + "…";
        }

        private static string ComputeParamsHash(
            string FinalPath,
            string SHA256Before,
            bool IsDirectory,
            bool Recursive,
            bool UseRecycleBin
        )

        {
            string Material = string.Join(
                "\n",
                [
                    FinalPath.ToLowerInvariant(),
                    SHA256Before,
                    IsDirectory.ToString(),
                    Recursive.ToString(),
                    UseRecycleBin.ToString(),
                ]
            );

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Material))
            );
        }

        private static byte[] ReadAllBytes(FileStream StreamObject, long Size)

        {
            using MemoryStream Copy = new();

            _ = StreamObject.Seek(0, SeekOrigin.Begin);

            byte[] Buffer = new byte[81920];
            long Total = 0;

            while (Total < Size)

            {
                int Read = StreamObject.Read(Buffer, 0, (int)Math.Min(Buffer.Length, Size - Total));

                if (Read <= 0)

                {
                    throw new DeleteException(
                        "FileChanged",
                        "The file ended before its declared size; it may have changed while being read."
                    );
                }

                Copy.Write(Buffer, 0, Read);
                Total += Read;
            }

            return Copy.ToArray();
        }

        private static DeleteLockEntry AcquireDeleteLockEntry(string FinalPath)

        {
            using (DeleteLocksGate.EnterScope())

            {
                if (!DeleteLocksByPath.TryGetValue(FinalPath, out DeleteLockEntry? Entry))

                {
                    Entry = new DeleteLockEntry();
                    DeleteLocksByPath[FinalPath] = Entry;
                }

                Entry.References++;

                return Entry;
            }
        }

        private static void ReleaseDeleteLockEntry(string FinalPath, DeleteLockEntry Entry)

        {
            using (DeleteLocksGate.EnterScope())

            {
                Entry.References--;

                if (
                    Entry.References <= 0
                    && DeleteLocksByPath.TryGetValue(FinalPath, out DeleteLockEntry? Current)
                    && ReferenceEquals(Current, Entry)
                )

                {
                    _ = DeleteLocksByPath.Remove(FinalPath);
                }
            }
        }

        private const uint FileOperationDelete = 0x0003;
        private const ushort FileOperationAllowUndo = 0x0040;
        private const ushort FileOperationNoConfirmation = 0x0010;
        private const ushort FileOperationSilent = 0x0004;
        private const ushort FileOperationNoErrorUI = 0x0400;
        private const ushort FileOperationNoConfirmationMakeDirectory = 0x0200;

        [StructLayout(LayoutKind.Sequential)]
        private struct SHFileOperationStructure

        {
            public nint Window;
            public uint Operation;
            public nint From;
            public nint To;
            public ushort Flags;
            public int AnyOperationsAborted;
            public nint NameMappings;
            public nint ProgressTitle;
        }

        [LibraryImport("shell32.dll", EntryPoint = "SHFileOperationW", SetLastError = true)]
        private static partial int SHFileOperation(ref SHFileOperationStructure FileOperation);

        private static bool TryRecycle(string FullPath, out int ShellCode)

        {
            int Code = -1;
            bool Aborted = false;
            void Recycle()

            {
                nint FromPath = nint.Zero;

                try

                {
                    FromPath = Marshal.StringToHGlobalUni(FullPath + "\0");
                    SHFileOperationStructure Operation = new()
                    {
                        Operation = FileOperationDelete,
                        From = FromPath,
                        Flags =
                            FileOperationAllowUndo
                            | FileOperationNoConfirmation
                            | FileOperationSilent
                            | FileOperationNoErrorUI
                            | FileOperationNoConfirmationMakeDirectory,
                    };
                    Code = SHFileOperation(ref Operation);
                    Aborted = Operation.AnyOperationsAborted != 0;
                }
                finally

                {
                    if (FromPath != nint.Zero)

                    {
                        Marshal.FreeHGlobal(FromPath);
                    }
                }
            }

            if (!OperatingSystem.IsWindows())

            {
                ShellCode = Code;

                return false;
            }

            Thread Worker = new(Recycle);
            Worker.SetApartmentState(ApartmentState.STA);
            Worker.Start();
            Worker.Join();
            ShellCode = Code;

            return Code == 0 && !Aborted;
        }

    }

}
