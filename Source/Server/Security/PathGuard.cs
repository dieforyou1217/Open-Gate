namespace OpenGate.Server.Security
{
    internal static class PathGuard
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
                    catch (Exception Ex) when (Ex is IOException or UnauthorizedAccessException)
                    {
                        throw new InvalidOperationException(
                            "Access to this file is blocked by local permissions."
                        );
                    }
                    if (Target != null)
                    {
                        if (!AllowNetworkPaths && IsNetworkPath(Target.FullName))
                        {
                            throw new InvalidOperationException(
                                "Network paths are disabled by local permissions."
                            );
                        }
                        if (
                            !AllowHiddenOrSystemFiles
                            && Target.Exists
                            && (Target.Attributes & (FileAttributes.Hidden | FileAttributes.System))
                                != 0
                        )
                        {
                            throw new InvalidOperationException(
                                "Hidden or system files are blocked by local permissions."
                            );
                        }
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
            // Only the file itself and its immediate parent folder are checked:
            // ancestors above that (for example the Hidden AppData folder in
            // every user-profile path) must not block ordinary files.
            string? CurrentPath = FullPath;
            for (int Depth = 0; Depth < 2 && CurrentPath != null; Depth++)
            {
                if (
                    (File.Exists(CurrentPath) || Directory.Exists(CurrentPath))
                    && (File.GetAttributes(CurrentPath) & (FileAttributes.Hidden | FileAttributes.System)) != 0
                )
                {
                    throw new InvalidOperationException(
                        "Hidden or system files are blocked by local permissions."
                    );
                }
                CurrentPath = Path.GetDirectoryName(CurrentPath);
            }
        }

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
            if (Path.IsPathRooted(Text))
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
