using System.Runtime.InteropServices;

namespace OpenGate.Server.Security
{
    internal static partial class PathGuard
    {
        internal static string ResolveAndValidatePath(
            string InputPath,
            bool FollowLinks = true,
            bool AllowNetworkPaths = true,
            bool AllowHiddenOrSystemFiles = true
        )
        {
            if (string.IsNullOrWhiteSpace(InputPath))
            {
                throw new InvalidOperationException("Path is required.");
            }
            if (InputPath.Contains('\0'))
            {
                throw new InvalidOperationException("Path contains invalid characters.");
            }
            string EffectivePath = AllowNetworkPaths
                ? RewriteExtendedUncPrefix(InputPath)
                : InputPath;
            if (IsDevicePath(EffectivePath))
            {
                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (HasAlternateDataStreamSyntax(EffectivePath))
            {
                throw new InvalidOperationException("Alternate data streams are not allowed.");
            }
            string FullPath = Path.IsPathRooted(EffectivePath)
                ? Path.GetFullPath(EffectivePath)
                : Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, EffectivePath));
            if (IsDevicePath(FullPath))
            {
                // GetFullPath rewrites an exact trailing device name such as
                // "NUL" to the device-namespace form "\\.\NUL"; reject that
                // normalized form too.

                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (!AllowNetworkPaths && IsNetworkPath(FullPath))
            {
                throw new InvalidOperationException(
                    "Network paths are disabled by local permissions."
                );
            }
            if (IsReservedDeviceName(FullPath))
            {
                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (!FollowLinks)
            {
                EnsureNoReparsePointInPath(FullPath);
            }
            else if (!AllowNetworkPaths || !AllowHiddenOrSystemFiles)
            {
                EnsureLinkTargetsAllowed(
                    FullPath,
                    AllowNetworkPaths,
                    AllowHiddenOrSystemFiles
                );
            }
            if (!AllowHiddenOrSystemFiles)
            {
                EnsureNoHiddenOrSystemInPath(FullPath);
            }
            return FullPath;
        }

        internal static FileStream OpenReadStream(string CandidatePath, bool FollowLinks = true)
        {
            if (Directory.Exists(CandidatePath))
            {
                throw new InvalidOperationException("Requested path is a directory, not a file.");
            }
            FileInfo FileInfo = new(CandidatePath);
            if (!FileInfo.Exists)
            {
                throw new FileNotFoundException("Requested file was not found.");
            }
            if (!FollowLinks && (FileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException(
                    "Reparse points are not allowed by local permissions."
                );
            }
            return new FileStream(
                CandidatePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                4096,
                FileOptions.SequentialScan
            );
        }

        private static bool IsNetworkPath(string FullPath)
        {
            if (FullPath.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return true;
            }
            string? Root = Path.GetPathRoot(FullPath);
            if (
                Root == null
                || Root.Length != 3
                || Root[1] != ':'
                || !char.IsLetter(Root[0])
            )
            {
                return false;
            }
            try
            {
                return new DriveInfo(Root).DriveType == DriveType.Network;
            }
            catch (Exception Ex) when (Ex is IOException or ArgumentException)
            {
                // Drive type could not be determined; with network paths
                // disabled, an unverifiable drive stays blocked.

                return true;
            }
        }

        private static string RewriteExtendedUncPrefix(string InputPath)
        {
            // Extended-length UNC forms ("\\?\UNC\server\share\...") are
            // legitimate network paths, not device paths. When network
            // paths are allowed, normalize them to the plain UNC form so
            // the usual checks apply; when disallowed they keep hitting
            // the device-path rejection below.

            string[] Prefixes = ["\\\\?\\UNC\\", "\\\\.\\UNC\\", "//?/UNC/", "//./UNC/"];
            foreach (string Prefix in Prefixes)
            {
                if (InputPath.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return "\\\\" + InputPath[Prefix.Length..];
                }
            }
            return InputPath;
        }

        private static void EnsureLinkTargetsAllowed(
            string FullPath,
            bool AllowNetworkPaths,
            bool AllowHiddenOrSystemFiles
        )
        {
            // With link following enabled, a local-looking path can still
            // resolve through a symlink/junction to a network or
            // hidden/system target. Revalidate every reparse component's
            // final target against the active restrictions.

            string? CurrentPath = FullPath;
            while (CurrentPath != null)
            {
                if (
                    (File.Exists(CurrentPath) || Directory.Exists(CurrentPath))
                    && (File.GetAttributes(CurrentPath) & FileAttributes.ReparsePoint) != 0
                )
                {
                    FileSystemInfo? Target;
                    try
                    {
                        FileSystemInfo Info = Directory.Exists(CurrentPath)
                            ? new DirectoryInfo(CurrentPath)
                            : new FileInfo(CurrentPath);
                        Target = Info.ResolveLinkTarget(returnFinalTarget: true);
                    }
                    catch (Exception Ex)
                        when (Ex is IOException
                            or UnauthorizedAccessException
                            or ArgumentException
                            or NotSupportedException)
                    {
                        throw new InvalidOperationException(
                            "Access to this file is blocked by local permissions."
                        );
                    }
                    if (Target == null)
                    {
                        // With a security restriction active, a link whose
                        // final target cannot be determined stays blocked.

                        throw new InvalidOperationException(
                            "Access to this file is blocked by local permissions."
                        );
                    }
                    if (!AllowNetworkPaths && IsNetworkPath(Target.FullName))
                    {
                        throw new InvalidOperationException(
                            "Network paths are disabled by local permissions."
                        );
                    }
                    if (!AllowHiddenOrSystemFiles)
                    {
                        // The resolved target's complete ancestry (target
                        // plus every directory up to the root) is checked
                        // with the same rule as direct paths, so a link
                        // cannot reach what a direct path cannot.

                        EnsureHiddenSystemAllowedForPath(Target.FullName, FailWhenMissing: true);
                    }
                }
                string? ParentPath = Path.GetDirectoryName(CurrentPath);
                if (
                    ParentPath == null
                    || string.Equals(ParentPath, CurrentPath, StringComparison.OrdinalIgnoreCase)
                )
                {
                    break;
                }
                CurrentPath = ParentPath;
            }
        }

        private static void EnsureNoReparsePointInPath(string FullPath)
        {
            string? CurrentPath = FullPath;
            while (CurrentPath != null)
            {
                if (
                    (File.Exists(CurrentPath) || Directory.Exists(CurrentPath))
                    && (File.GetAttributes(CurrentPath) & FileAttributes.ReparsePoint) != 0
                )
                {
                    throw new InvalidOperationException(
                        "Reparse points are not allowed by local permissions."
                    );
                }
                string? ParentPath = Path.GetDirectoryName(CurrentPath);
                if (
                    ParentPath == null
                    || string.Equals(ParentPath, CurrentPath, StringComparison.OrdinalIgnoreCase)
                )
                {
                    break;
                }
                CurrentPath = ParentPath;
            }
        }

        private static void EnsureNoHiddenOrSystemInPath(string FullPath)
        {
            EnsureHiddenSystemAllowedForPath(FullPath, FailWhenMissing: false);
        }

        private static void EnsureHiddenSystemAllowedForPath(
            string PathToCheck,
            bool FailWhenMissing
        )
        {
            // The complete relevant ancestry is checked: the file itself
            // and every directory from its immediate parent up to (but not
            // including) the volume or UNC-share root, because reaching
            // the file traverses each of them. The root itself is the
            // boundary and is never counted (drive roots commonly carry
            // Hidden/System attributes that say nothing about the file).
            // The same rule applies to direct paths and to resolved link
            // targets so a link cannot reach what a direct path cannot.

            string RootPath = Path.GetPathRoot(PathToCheck) ?? string.Empty;
            string? CurrentPath = PathToCheck;
            while (CurrentPath != null)
            {
                bool IsRoot =
                    RootPath.Length > 0
                    && string.Equals(
                        CurrentPath.TrimEnd('\\', '/'),
                        RootPath.TrimEnd('\\', '/'),
                        StringComparison.OrdinalIgnoreCase
                    );
                if (IsRoot)
                {
                    break;
                }
                bool Exists = File.Exists(CurrentPath) || Directory.Exists(CurrentPath);
                if (!Exists)
                {
                    if (FailWhenMissing && !IsRoot)
                    {
                        throw new InvalidOperationException(
                            "Access to this file is blocked by local permissions."
                        );
                    }
                    break;
                }
                FileAttributes Attributes;
                try
                {
                    Attributes = File.GetAttributes(CurrentPath);
                }
                catch (Exception Ex)
                    when (Ex is IOException
                        or UnauthorizedAccessException
                        or ArgumentException
                        or NotSupportedException)
                {
                    throw new InvalidOperationException(
                        "Access to this file is blocked by local permissions."
                    );
                }
                if ((Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0)
                {
                    throw new InvalidOperationException(
                        "Hidden or system files are blocked by local permissions."
                    );
                }
                string? ParentPath = Path.GetDirectoryName(CurrentPath);
                if (
                    ParentPath == null
                    || string.Equals(ParentPath, CurrentPath, StringComparison.OrdinalIgnoreCase)
                )
                {
                    break;
                }
                CurrentPath = ParentPath;
            }
        }

        internal static string EnsureOpenedStreamTargetAllowed(
            FileStream Stream,
            bool AllowNetworkPaths,
            bool AllowHiddenOrSystemFiles,
            bool RequireFinalPath = false
        )
        {
            // The final path is always resolved: device/ADS/reserved-name
            // bans are unconditional (not permission-gated), so they must
            // be revalidated against the opened handle's actual target —
            // a link can point at a stream or device the supplied path
            // never mentions.

            string FinalPath;
            try
            {
                FinalPath = GetFinalPath(Stream);
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or ArgumentException
                    or NotSupportedException
                    or InvalidOperationException)
            {
                throw new InvalidOperationException(
                    "Access to this file is blocked by local permissions."
                );
            }
            string NormalizedPath = NormalizeFinalPath(FinalPath);
            if (IsDevicePath(NormalizedPath))
            {
                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (HasAlternateDataStreamSyntax(NormalizedPath))
            {
                throw new InvalidOperationException(
                    "Alternate data streams are not allowed."
                );
            }
            if (IsReservedDeviceName(NormalizedPath))
            {
                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (!AllowNetworkPaths && IsNetworkPath(NormalizedPath))
            {
                throw new InvalidOperationException(
                    "Network paths are disabled by local permissions."
                );
            }
            if (!AllowHiddenOrSystemFiles)
            {
                EnsureHiddenSystemAllowedForPath(NormalizedPath, FailWhenMissing: true);
                // Hard-link aliases name the same file from other
                // directories; an alias under a hidden/system ancestor
                // makes the file hidden/system-reachable just as a
                // symlink target there would, so every alias is checked
                // with the same ancestry rule.

                foreach (string LinkPath in PolicyGuard.GetLinkPaths(NormalizedPath))
                {
                    string LinkCandidate = LinkPath;
                    string? FinalRoot = Path.GetPathRoot(NormalizedPath);
                    if (
                        FinalRoot != null
                        && LinkCandidate.StartsWith("\\", StringComparison.Ordinal)
                        && !LinkCandidate.StartsWith("\\\\", StringComparison.Ordinal)
                    )
                    {
                        LinkCandidate = FinalRoot.TrimEnd('\\') + LinkCandidate;
                    }
                    string NormalizedLinkPath;
                    try
                    {
                        NormalizedLinkPath = NormalizeFinalPath(
                            Path.GetFullPath(LinkCandidate)
                        );
                    }
                    catch (Exception Ex)
                        when (Ex is IOException
                            or UnauthorizedAccessException
                            or ArgumentException
                            or NotSupportedException)
                    {
                        throw new InvalidOperationException(
                            "Access to this file is blocked by local permissions."
                        );
                    }
                    EnsureHiddenSystemAllowedForPath(
                        NormalizedLinkPath,
                        FailWhenMissing: false
                    );
                }
            }
            return NormalizedPath;
        }

        internal static void EnsureOpenedStreamDidNotFollowLinks(
            FileStream Stream,
            string InputPath
        )
        {
            // Post-open enforcement of FollowLinks=false. Re-walking the
            // input path catches a link still present at check time; the
            // final-path comparison additionally catches a link that was
            // swapped in for the open and removed again afterwards,
            // because the opened handle still resolves to the target.

            EnsureNoReparsePointInPath(InputPath);
            string? ExpectedPath = TryGetLongPathName(InputPath);
            if (ExpectedPath == null)
            {
                // Fail closed: without a verifiable expected path the
                // final-handle comparison cannot run, and the re-walk
                // above cannot prove the opened handle did not follow a
                // link that has since been removed.

                throw new InvalidOperationException(
                    "Access to this file is blocked by local permissions."
                );
            }
            string NormalizedExpectedPath = NormalizeFinalPath(ExpectedPath);
            if (IsMappedDrivePath(NormalizedExpectedPath))
            {
                // Mapped-drive final paths come back in UNC form; convert
                // the expected path to the same form so the comparison
                // applies with the same force as for ordinary paths.

                string? RemoteName = TryGetMappedRemoteName(NormalizedExpectedPath);
                if (RemoteName == null)
                {
                    throw new InvalidOperationException(
                        "Access to this file is blocked by local permissions."
                    );
                }
                string Root = Path.GetPathRoot(NormalizedExpectedPath) ?? string.Empty;
                string Remainder = NormalizedExpectedPath[Root.Length..];
                NormalizedExpectedPath =
                    RemoteName.TrimEnd('\\')
                    + (Remainder.Length > 0 ? "\\" + Remainder.TrimStart('\\') : string.Empty);
            }
            string FinalPath;
            try
            {
                FinalPath = GetFinalPath(Stream);
            }
            catch (Exception Ex)
                when (Ex is IOException
                    or UnauthorizedAccessException
                    or ArgumentException
                    or NotSupportedException
                    or InvalidOperationException)
            {
                throw new InvalidOperationException(
                    "Access to this file is blocked by local permissions."
                );
            }
            string NormalizedFinalPath = NormalizeFinalPath(FinalPath);
            if (
                !string.Equals(
                    NormalizedExpectedPath,
                    NormalizedFinalPath,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                throw new InvalidOperationException(
                    "Reparse points are not allowed by local permissions."
                );
            }
        }

        private static string NormalizeFinalPath(string FinalPath)
        {
            string NormalizedPath = RewriteExtendedUncPrefix(FinalPath);
            if (
                NormalizedPath.StartsWith(@"\\?\", StringComparison.Ordinal)
                || NormalizedPath.StartsWith("//?/", StringComparison.Ordinal)
            )
            {
                // GetFinalPathNameByHandle always returns the extended
                // form; strip it for local drive paths so they are not
                // mistaken for network (\\...) paths.

                NormalizedPath = NormalizedPath[4..];
            }
            return NormalizedPath;
        }

        private static bool IsMappedDrivePath(string PathToCheck)
        {
            string? Root = Path.GetPathRoot(PathToCheck);
            if (
                Root == null
                || Root.Length != 3
                || Root[1] != ':'
                || !char.IsLetter(Root[0])
            )
            {
                return false;
            }
            try
            {
                return new DriveInfo(Root).DriveType == DriveType.Network;
            }
            catch (Exception Ex) when (Ex is IOException or ArgumentException)
            {
                return false;
            }
        }

        private static string? TryGetMappedRemoteName(string MappedPath)
        {
            string? Root = Path.GetPathRoot(MappedPath);
            if (Root == null)
            {
                return null;
            }
            char[] Buffer = new char[1024];
            uint Length = (uint)Buffer.Length;
            uint ResultCode = WNetGetConnectionW(Root.TrimEnd('\\'), Buffer, ref Length);
            if (ResultCode != 0)
            {
                return null;
            }
            return new string(Buffer, 0, (int)Math.Min(Length, (uint)Buffer.Length)).TrimEnd(
                '\0'
            );
        }

        private static string? TryGetLongPathName(string PathToCheck)
        {
            try
            {
                char[] Buffer = new char[1024];
                for (int Attempt = 0; Attempt < 5; Attempt++)
                {
                    uint Length = GetLongPathNameW(PathToCheck, Buffer, (uint)Buffer.Length);
                    if (Length == 0)
                    {
                        return null;
                    }
                    if (Length < Buffer.Length)
                    {
                        return new string(Buffer, 0, (int)Length);
                    }
                    Buffer = new char[Length + 1];
                }
                return null;
            }
            catch (Exception Ex) when (Ex is ArgumentException or NotSupportedException)
            {
                return null;
            }
        }

        private static string GetFinalPath(FileStream Stream)
        {
            char[] Buffer = new char[1024];
            for (int Attempt = 0; Attempt < 5; Attempt++)
            {
                uint Length = GetFinalPathNameByHandleW(
                    Stream.SafeFileHandle.DangerousGetHandle(),
                    Buffer,
                    (uint)Buffer.Length,
                    0
                );
                if (Length == 0)
                {
                    throw new IOException("Could not determine the final path of the opened file.");
                }
                if (Length < Buffer.Length)
                {
                    return new string(Buffer, 0, (int)Length);
                }
                Buffer = new char[Length + 1];
            }
            throw new IOException("Could not determine the final path of the opened file.");
        }

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        private static partial uint GetFinalPathNameByHandleW(
            nint FileHandle,
            char[] FileNameBuffer,
            uint BufferLength,
            uint Flags
        );

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        private static partial uint GetLongPathNameW(
            string PathName,
            char[] Buffer,
            uint BufferLength
        );

        [LibraryImport("mpr.dll", StringMarshalling = StringMarshalling.Utf16)]
        private static partial uint WNetGetConnectionW(
            string LocalName,
            [Out] char[] RemoteName,
            ref uint Length
        );

        private static bool IsReservedDeviceName(string FullPath)
        {
            string FileName = Path.GetFileName(FullPath);
            if (FileName.Length == 0)
            {
                return false;
            }
            int DotIndex = FileName.IndexOf('.');
            string Stem = DotIndex >= 0 ? FileName[..DotIndex] : FileName;
            Stem = Stem.TrimEnd(' ', '.');
            // Win32 treats the superscript digits U+00B9/U+00B2/U+00B3 as
            // the device digits 1/2/3 for COM and LPT names.

            Stem = Stem.Replace('\u00B9', '1').Replace('\u00B2', '2').Replace('\u00B3', '3');
            return Stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
                || Stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
                || Stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
                || Stem.Equals("NUL", StringComparison.OrdinalIgnoreCase)
                || (
                    Stem.Length == 4
                    && (Stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase)
                        || Stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))
                    && Stem[3] >= '1'
                    && Stem[3] <= '9'
                );
        }

        private static bool IsDevicePath(string InputPath)
        {
            return InputPath.StartsWith("\\\\.\\", StringComparison.Ordinal)
                || InputPath.StartsWith("\\\\?\\", StringComparison.Ordinal)
                || InputPath.StartsWith("//?/", StringComparison.Ordinal)
                || InputPath.StartsWith("//./", StringComparison.Ordinal);
        }

        private static bool HasAlternateDataStreamSyntax(string InputPath)
        {
            string Text = InputPath;
            // Strip a drive-letter prefix regardless of separator style:
            // GetPathRoot normalizes to backslashes, so a StartsWith
            // check against it misses forward-slash rooted paths and
            // would leave the drive colon in place (false ADS positive
            // for perfectly ordinary "D:/..." paths).

            if (
                Text.Length >= 2
                && Text[1] == ':'
                && (Text[0] is >= 'A' and <= 'Z' or >= 'a' and <= 'z')
            )
            {
                Text = Text[2..];
            }
            else if (Path.IsPathRooted(Text))
            {
                string Text2 = Path.GetPathRoot(Text) ?? string.Empty;
                if (Text.StartsWith(Text2, StringComparison.OrdinalIgnoreCase))
                {
                    Text = Text[Text2.Length..];
                }
            }
            return Text.Contains(':');
        }
    }
}
