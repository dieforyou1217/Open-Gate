using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ListDirectory

{
    internal static class Processor

    {
        private const int AbsoluteMaxListEntries = 100_000;
        private const int AbsoluteMaxScanEntries = 1_000_000;
        private const int AbsoluteMaxDepth = 128;

        internal static Result Execute(Request Request, ServerSettings Settings)
        {
            ListDirectoryPermissionSettings Permissions =
                Settings.ListDirectory
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();

            if (Request.Recursive && !Permissions.AllowRecursive)
            {

                throw new InvalidOperationException(
                    "Recursive listing is disabled by local permissions."
                );

            }

            if (Request.IncludeMetadata && !Permissions.AllowMetadata)
            {

                throw new InvalidOperationException(
                    "Metadata is disabled by local permissions."
                );

            }

            if (Request.IncludeHidden && !Permissions.AllowHiddenOrSystemFiles)
            {

                throw new InvalidOperationException(
                    "Hidden or system files are blocked by local permissions."
                );

            }

            int MaxEntries = Request.MaxEntries ?? Limits.DefaultListEntries;

            if (MaxEntries is <= 0 or > AbsoluteMaxListEntries)
            {

                throw new InvalidOperationException(
                    $"MaxEntries must be between 1 and {AbsoluteMaxListEntries}."
                );

            }

            int MaxScanEntries = Request.MaxScanEntries ?? Limits.DefaultListScanEntries;

            if (MaxScanEntries is <= 0 or > AbsoluteMaxScanEntries)
            {

                throw new InvalidOperationException(
                    $"MaxScanEntries must be between 1 and {AbsoluteMaxScanEntries}."
                );

            }

            if (Request.MaxDepth is < 0 or > AbsoluteMaxDepth)
            {

                throw new InvalidOperationException(
                    $"MaxDepth must be between 0 and {AbsoluteMaxDepth}."
                );

            }

            if (Request.MaxDepth.HasValue && !Request.Recursive)
            {

                throw new InvalidOperationException("MaxDepth requires Recursive to be true.");

            }

            string SortBy = NormalizeEnumValue(
                Request.SortBy,
                "Name",
                ["Name", "Size", "ModifiedTime", "Path"],
                "SortBy must be one of: Name, Size, ModifiedTime, Path."
            );

            if ((SortBy is "Size" or "ModifiedTime") && !Request.IncludeMetadata)
            {

                throw new InvalidOperationException(
                    $"SortBy {SortBy} requires IncludeMetadata to be true."
                );

            }

            GlobGuard.ValidatePatterns(Request.Pattern);
            GlobGuard.ValidatePatterns(Request.ExcludePattern);

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (File.Exists(ResolvedPath))
            {

                FileAttributes FileAttributesValue = File.GetAttributes(ResolvedPath);
                string RelativeName = Path.GetFileName(ResolvedPath);
                bool IsReparsePoint = (FileAttributesValue & FileAttributes.ReparsePoint) != 0;

                if (
                    Permissions.BlockSensitiveFiles
                    && (
                        PolicyGuard.IsSensitiveFileName(ResolvedPath)
                        || (
                            IsReparsePoint
                            && PolicyGuard.IsSensitiveFileName(
                                PathGuard.ResolveFinalLinkTarget(ResolvedPath)
                            )
                        )
                    )
                )
                {

                    throw new InvalidOperationException(
                        "Access to this file is blocked by local permissions."
                    );

                }

                if (
                    Permissions.BlockSensitiveFiles
                    && Request.IncludeMetadata
                    && PolicyGuard.HasSensitiveHardlinkName(ResolvedPath)
                )
                {

                    throw new InvalidOperationException(
                        "Access to this file is blocked by local permissions."
                    );

                }

                bool IsHiddenOrSystem =
                    (FileAttributesValue & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                bool Included =
                    Request.IncludeFiles
                    && (!IsReparsePoint || Request.IncludeLinks)
                    && (!IsHiddenOrSystem || Request.IncludeHidden)
                    && (
                        Request.Pattern.Count == 0
                        || GlobGuard.MatchesAny(RelativeName, Request.Pattern)
                    )
                    && (
                        Request.ExcludePattern.Count == 0
                        || !GlobGuard.MatchesAny(RelativeName, Request.ExcludePattern)
                    );

                if (!string.IsNullOrWhiteSpace(Request.StartAfter))
                {

                    string Cursor = NormalizeRelativeCursor(Request.StartAfter);

                    if (!string.Equals(Cursor, RelativeName, StringComparison.OrdinalIgnoreCase))
                    {

                        throw new InvalidOperationException(
                            $"StartAfter entry '{Request.StartAfter.Trim()}' was not found in the current listing; restart pagination without StartAfter."
                        );

                    }

                    Included = false;

                }

                List<EntryInfo> SingleEntry = Included
                    ? [
                        BuildEntry(
                            ResolvedPath,
                            RelativeName,
                            IsDirectory: false,
                            FileAttributesValue,
                            Request.IncludeMetadata,
                            MayFollowLinks: true
                        ),
                    ]
                    : [];

                return new Result
                {
                    Path = ResolvedPath,
                    Entries = SingleEntry,
                    EntriesReturned = SingleEntry.Count,
                    TotalMatched = SingleEntry.Count,
                    Content = Included
                        ? "Listed 1 of 1 matching entries."
                        : "Listed 0 of 0 matching entries.",
                };

            }

            if (!Directory.Exists(ResolvedPath))
            {

                throw new DirectoryNotFoundException("Requested directory was not found.");

            }

            List<EntryInfo> Entries = [];
            List<string> SkippedDirectories = [];
            HashSet<string> RootAncestors = new(StringComparer.OrdinalIgnoreCase)
            {
                CanonicalDirectoryKey(ResolvedPath),
            };
            Queue<(string DirectoryPath, int Depth, HashSet<string> AncestorKeys)> Pending =
                new();
            Pending.Enqueue((ResolvedPath, 0, RootAncestors));
            int ScannedEntries = 0;
            bool ScanBudgetReached = false;
            string? ScanResumeCursor = string.IsNullOrWhiteSpace(Request.StartAfterScan)
                ? null
                : NormalizeRelativeCursor(Request.StartAfterScan);
            bool ScanResumeFound = ScanResumeCursor == null;
            string? LastScannedRelativePath = null;
            Exception? RootEnumerationFailure = null;

            while (Pending.Count > 0 && !ScanBudgetReached)

            {
                (string DirectoryPath, int Depth, HashSet<string> AncestorKeys) =
                    Pending.Dequeue();

                try
                {
                    foreach (string EntryPath in Directory.EnumerateFileSystemEntries(DirectoryPath))
                    {

                        string RelativePath = Path
                            .GetRelativePath(ResolvedPath, EntryPath)
                            .Replace('\\', '/');

                        if (!ScanResumeFound)
                        {

                            if (
                                string.Equals(
                                    RelativePath,
                                    ScanResumeCursor,
                                    StringComparison.OrdinalIgnoreCase
                                )
                            )
                            {

                                ScanResumeFound = true;

                            }

                            continue;
                        }

                        if (++ScannedEntries > MaxScanEntries)

                        {
                            ScanBudgetReached = true;

                            break;
                        }

                        LastScannedRelativePath = RelativePath;

                        FileAttributes Attributes;

                        try
                        {
                            Attributes = File.GetAttributes(EntryPath);
                        }
                        catch (Exception Ex)
                            when (Ex is IOException or UnauthorizedAccessException)
                        {

                            SkippedDirectories.Add(
                                RelativePath + " (" + Ex.GetType().Name + ")"
                            );

                            continue;
                        }

                        bool IsDirectory = (Attributes & FileAttributes.Directory) != 0;
                        bool IsReparsePoint = (Attributes & FileAttributes.ReparsePoint) != 0;
                        bool IsHiddenOrSystem =
                            (Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0;

                        if (IsHiddenOrSystem && !Request.IncludeHidden)
                        {

                            continue;
                        }

                        if (
                            Permissions.BlockSensitiveFiles
                            && PolicyGuard.IsSensitiveFileName(EntryPath)
                        )
                        {

                            continue;
                        }

                        string? LinkTarget = IsReparsePoint
                            ? PathGuard.ResolveFinalLinkTarget(EntryPath)
                            : null;

                        if (
                            Permissions.BlockSensitiveFiles
                            && LinkTarget != null
                            && !string.Equals(
                                LinkTarget,
                                EntryPath,
                                StringComparison.OrdinalIgnoreCase
                            )
                            && PolicyGuard.IsSensitiveFileName(LinkTarget)
                        )
                        {

                            continue;
                        }

                        if (
                            IsReparsePoint
                            && !Request.IncludeHidden
                            && PathGuard.LinkTargetIsHiddenOrSystem(EntryPath)
                        )
                        {

                            continue;
                        }

                        if (
                            Permissions.BlockSensitiveFiles
                            && Request.IncludeMetadata
                            && !IsDirectory
                            && PolicyGuard.HasSensitiveHardlinkName(EntryPath)
                        )
                        {

                            continue;
                        }

                        if (
                            Request.ExcludePattern.Count > 0
                            && (
                                GlobGuard.MatchesAny(RelativePath, Request.ExcludePattern)
                                || (
                                    IsDirectory
                                    && GlobGuard.MatchesAny(
                                        RelativePath + "/",
                                        Request.ExcludePattern
                                    )
                                )
                            )
                        )
                        {

                            continue;
                        }

                        bool WithinDepth =
                            !Request.MaxDepth.HasValue || Depth + 1 <= Request.MaxDepth.Value;

                        if (IsDirectory)
                        {

                            bool LinkBlocked =
                                IsReparsePoint
                                && (
                                    !Permissions.FollowLinks
                                    || !Request.IncludeLinks
                                    || (
                                        !Permissions.AllowNetworkPaths
                                        && LinkTarget != null
                                        && PathGuard.IsNetworkPath(LinkTarget)
                                    )
                                );

                            if (
                                !LinkBlocked
                                && Request.Recursive
                                && (
                                    !Request.MaxDepth.HasValue
                                    || Depth + 2 <= Request.MaxDepth.Value
                                )
                            )
                            {

                                string ChildKey = CanonicalDirectoryKey(EntryPath);

                                if (!AncestorKeys.Contains(ChildKey))
                                {

                                    HashSet<string> ChildAncestors = new(
                                        AncestorKeys,
                                        StringComparer.OrdinalIgnoreCase
                                    )
                                    {
                                        ChildKey,
                                    };
                                    Pending.Enqueue((EntryPath, Depth + 1, ChildAncestors));

                                }

                            }

                        }

                        if (!WithinDepth)
                        {

                            continue;

                        }

                        bool MatchesInclude =
                            Request.Pattern.Count == 0
                            || GlobGuard.MatchesAny(RelativePath, Request.Pattern)
                            || (
                                IsDirectory
                                && GlobGuard.MatchesAny(RelativePath + "/", Request.Pattern)
                            );
                        bool KindAllowed = IsDirectory
                            ? Request.IncludeDirectories
                            : Request.IncludeFiles;

                        if (IsReparsePoint && !Request.IncludeLinks)
                        {

                            KindAllowed = false;

                        }

                        if (!MatchesInclude || !KindAllowed)
                        {

                            continue;
                        }

                        bool MayFollowLinks =
                            !IsReparsePoint
                            || (
                                Permissions.FollowLinks
                                && (
                                    Permissions.AllowNetworkPaths
                                    || LinkTarget == null
                                    || !PathGuard.IsNetworkPath(LinkTarget)
                                )
                            );

                        Entries.Add(
                            BuildEntry(
                                EntryPath,
                                RelativePath,
                                IsDirectory,
                                Attributes,
                                Request.IncludeMetadata,
                                MayFollowLinks
                            )
                        );

                    }

                }
                catch (Exception Ex)
                    when (Ex
                        is UnauthorizedAccessException
                            or IOException
                            or System.Security.SecurityException)

                {

                    if (
                        string.Equals(
                            DirectoryPath,
                            ResolvedPath,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {

                        RootEnumerationFailure = Ex;

                    }

                    SkippedDirectories.Add(
                        DirectoryPath + " (" + Ex.GetType().Name + ")"
                    );

                }

            }

            if (RootEnumerationFailure != null && Entries.Count == 0)
            {

                throw RootEnumerationFailure;

            }

            if (!ScanResumeFound)
            {

                throw new InvalidOperationException(
                    $"StartAfterScan entry '{Request.StartAfterScan!.Trim()}' was not found in the current listing; restart without StartAfterScan."
                );

            }

            Comparison<EntryInfo> Comparison = SortBy switch
            {
                "Size" => (A, B) =>
                    (A.Size ?? 0).CompareTo(B.Size ?? 0) != 0
                        ? (A.Size ?? 0).CompareTo(B.Size ?? 0)
                        : ComparePaths(A, B),
                "ModifiedTime" => (A, B) =>
                    string.CompareOrdinal(A.LastModifiedUTC, B.LastModifiedUTC) != 0
                        ? string.CompareOrdinal(A.LastModifiedUTC, B.LastModifiedUTC)
                        : ComparePaths(A, B),
                "Path" => ComparePaths,
                _ => (A, B) =>
                    string.Compare(A.Name, B.Name, StringComparison.OrdinalIgnoreCase) != 0
                        ? string.Compare(
                            A.Name,
                            B.Name,
                            StringComparison.OrdinalIgnoreCase
                        )
                        : ComparePaths(A, B),
            };
            Entries.Sort(Comparison);

            if (Request.Descending)

            {
                Entries.Reverse();

            }

            int PageStart = 0;

            if (!string.IsNullOrWhiteSpace(Request.StartAfter))
            {

                string Cursor = NormalizeRelativeCursor(Request.StartAfter);
                int CursorIndex = Entries.FindIndex(Entry =>
                    string.Equals(
                        Entry.RelativePath,
                        Cursor,
                        StringComparison.OrdinalIgnoreCase
                    )
                );
                if (CursorIndex < 0)
                {

                    throw new InvalidOperationException(
                        $"StartAfter entry '{Request.StartAfter.Trim()}' was not found in the current listing; restart pagination without StartAfter."
                    );

                }

                PageStart = CursorIndex + 1;

            }

            List<EntryInfo> Page = [.. Entries.Skip(PageStart).Take(MaxEntries)];
            bool MoreThanPage = Entries.Count > PageStart + Page.Count;
            bool Truncated = MoreThanPage || ScanBudgetReached;
            string? NextStartAfter = MoreThanPage && Page.Count > 0
                ? Page[^1].RelativePath
                : null;
            string? NextStartAfterScan = ScanBudgetReached ? LastScannedRelativePath : null;
            string Content =
                $"Listed {Page.Count} of {Entries.Count} matching entries"
                + (ScanBudgetReached ? " (scan budget reached)" : string.Empty)
                + (MoreThanPage ? "; pass NextStartAfter to continue" : string.Empty)
                + (
                    NextStartAfterScan != null
                        ? "; pass NextStartAfterScan to continue scanning"
                        : string.Empty
                )
                + ".";

            return new Result
            {
                Path = ResolvedPath,
                Entries = Page,
                EntriesReturned = Page.Count,
                TotalMatched = Entries.Count,
                Truncated = Truncated,
                NextStartAfter = NextStartAfter,
                NextStartAfterScan = NextStartAfterScan,
                SkippedDirectories = SkippedDirectories,
                Content = Content,
            };
        }

        private static int ComparePaths(EntryInfo A, EntryInfo B)

        {
            return string.Compare(
                A.RelativePath,
                B.RelativePath,
                StringComparison.OrdinalIgnoreCase
            );
        }

        private static string CanonicalDirectoryKey(string DirectoryPath)

        {
            try
            {

                string Target =
                    new DirectoryInfo(DirectoryPath).ResolveLinkTarget(returnFinalTarget: true)
                        ?.FullName
                    ?? DirectoryPath;

                return Path.GetFullPath(Target).TrimEnd('\\', '/');

            }
            catch (Exception)
            {

                return Path.GetFullPath(DirectoryPath).TrimEnd('\\', '/');

            }

        }

        private static EntryInfo BuildEntry(
            string EntryPath,
            string RelativePath,
            bool IsDirectory,
            FileAttributes Attributes,
            bool IncludeMetadata,
            bool MayFollowLinks = true
        )

        {
            EntryInfo Entry = new()
            {
                Path = EntryPath,
                RelativePath = RelativePath,
                Name = Path.GetFileName(EntryPath),
                Kind = IsDirectory ? "Directory" : "File",
                IsReparsePoint = (Attributes & FileAttributes.ReparsePoint) != 0,
            };

            if (!IncludeMetadata)

            {
                return Entry;

            }

            try
            {

                Entry.Attributes = DescribeAttributes(Attributes);

                if (Entry.IsReparsePoint && !MayFollowLinks)
                {

                    return Entry;

                }

                Entry.LastModifiedUTC = File
                    .GetLastWriteTimeUtc(EntryPath)
                    .ToString("O", System.Globalization.CultureInfo.InvariantCulture);

                if (!IsDirectory)

                {
                    Entry.Size = new FileInfo(EntryPath).Length;
                }

            }
            catch (Exception Ex) when (Ex is IOException or UnauthorizedAccessException)
            {
            }

            return Entry;

        }

        private static string DescribeAttributes(FileAttributes Attributes)

        {
            List<string> Names = [];

            foreach (
                (FileAttributes Flag, string Name) in new (FileAttributes, string)[]
                {
                    (FileAttributes.ReadOnly, "ReadOnly"),
                    (FileAttributes.Hidden, "Hidden"),
                    (FileAttributes.System, "System"),
                    (FileAttributes.Directory, "Directory"),
                    (FileAttributes.Archive, "Archive"),
                    (FileAttributes.ReparsePoint, "ReparsePoint"),
                    (FileAttributes.Compressed, "Compressed"),
                    (FileAttributes.Encrypted, "Encrypted"),
                }
            )
            {

                if ((Attributes & Flag) != 0)
                {

                    Names.Add(Name);

                }

            }

            return string.Join(" | ", Names);

        }

        private static string NormalizeEnumValue(
            string? Value,
            string DefaultValue,
            string[] AllowedValues,
            string ErrorMessage
        )

        {

            string Normalized = string.IsNullOrWhiteSpace(Value) ? DefaultValue : Value.Trim();

            foreach (string AllowedValue in AllowedValues)
            {

                if (
                    string.Equals(Normalized, AllowedValue, StringComparison.OrdinalIgnoreCase)
                )
                {

                    return AllowedValue;

                }

            }

            throw new InvalidOperationException(ErrorMessage);

        }

        private static string NormalizeRelativeCursor(string Value)

        {

            string Normalized = Value.Trim().Replace('\\', '/').TrimStart('/');

            while (Normalized.StartsWith("./", StringComparison.Ordinal))
            {

                Normalized = Normalized[2..];

            }

            return Normalized;

        }

    }

}
