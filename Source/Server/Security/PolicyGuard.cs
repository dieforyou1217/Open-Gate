using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace OpenGate.Server.Security
{
    internal static partial class PolicyGuard
    {
        private static readonly string[] SensitivePatterns =
        [
            ".env",
            ".env.*",
            "*.pem",
            "*.key",
            "*.pfx",
            "*.p12",
            "*.crt",
            "id_rsa",
            "id_ed25519",
            "id_dsa",
            "id_ecdsa",
            "*.kdbx",
            "SAM",
            "SAM.LOG1",
            "SAM.LOG2",
            "SECURITY",
            "SECURITY.LOG1",
            "SECURITY.LOG2",
            "SYSTEM",
            "SYSTEM.LOG1",
            "SYSTEM.LOG2",
            "SOFTWARE",
            "SOFTWARE.LOG1",
            "SOFTWARE.LOG2",
            "NTUSER.DAT",
            "NTUSER.DAT.*",
            "USRCLASS.DAT",
            "USRCLASS.DAT.*",
            "secrets.*",
            "secret.*",
            "*.token",
            "*.tokens",
            "*.ppk",
            ".pgpass",
            ".netrc",
            "logins.json",
            "Login Data",
            "id_rsa.bak",
            "id_ed25519.bak",
            "id_dsa.bak",
            "id_ecdsa.bak",
            "*.pem.bak",
            "*.key.bak",
        ];

        internal static void EnsureFileAllowed(string FullPath)
        {
            string FileName = Path.GetFileName(FullPath);
            foreach (string Pattern in SensitivePatterns)
            {
                if (MatchesPattern(FileName, Pattern) || MatchesPattern(FullPath, Pattern))
                {
                    throw Blocked();
                }
            }
            bool TargetResolutionFailed = false;
            try
            {
                FileInfo CandidateInfo = new(FullPath);
                FileSystemInfo? TargetInfo = CandidateInfo.ResolveLinkTarget(returnFinalTarget: true);
                if (TargetInfo != null)
                {
                    foreach (string Pattern in SensitivePatterns)
                    {
                        if (MatchesPattern(TargetInfo.Name, Pattern))
                        {
                            throw Blocked();
                        }
                    }
                }
            }
            catch (Exception Ex) when (Ex is IOException or UnauthorizedAccessException)
            {
                TargetResolutionFailed = true;
            }
            List<string> LinkNames = GetCompleteLinkPaths(FullPath);
            foreach (string LinkName in LinkNames)
            {
                // FindFirstFileNameW returns full paths, not bare file names.
                string LinkFileName = Path.GetFileName(LinkName);
                foreach (string Pattern in SensitivePatterns)
                {
                    if (
                        MatchesPattern(LinkFileName, Pattern)
                        || MatchesPattern(LinkName, Pattern)
                    )
                    {
                        throw Blocked();
                    }
                }
            }
            if (TargetResolutionFailed)
            {
                // The final target could not be determined; with sensitive
                // blocking enabled, an unverifiable file stays blocked.
                throw Blocked();
            }
        }

        internal static List<string> GetLinkPaths(string FullPath)
        {
            return GetCompleteLinkPaths(FullPath);
        }

        private static List<string> GetCompleteLinkPaths(string FullPath)
        {
            // The alias set is only usable when enumeration demonstrably
            // found every name: the actual link count must be known and
            // must equal the enumerated count. Anything else (unsupported
            // or failed enumeration, unknown count) stays blocked rather
            // than letting an unexamined alias through.
            List<string> Names = GetLinkNames(FullPath, out bool EnumerationComplete);
            int LinkCount = GetLinkCount(FullPath);
            if (LinkCount <= 0 || !EnumerationComplete || Names.Count != LinkCount)
            {
                throw Blocked();
            }
            return Names;
        }

        private static List<string> GetLinkNames(
            string FullPath,
            out bool EnumerationComplete
        )
        {
            List<string> Names = [];
            int BufferSize = 1024;
            while (true)
            {
                Names.Clear();
                EnumerationComplete = true;
                char[] Buffer = new char[BufferSize];
                uint StringLength = (uint)Buffer.Length;
                nint Handle = FindFirstFileNameW(ToExtendedPath(FullPath), 0, ref StringLength, Buffer);
                if (Handle == new IntPtr(-1))
                {
                    int Error = Marshal.GetLastWin32Error();
                    if (Error == 122)
                    {
                        // ERROR_INSUFFICIENT_BUFFER: StringLength holds the
                        // required size; retry with a larger buffer.
                        BufferSize = Math.Max((int)StringLength, BufferSize * 2);
                        continue;
                    }
                    if (Error is 5 or 32)
                    {
                        // ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION: the
                        // alias set could not be verified, so block.
                        throw Blocked();
                    }
                    // Other errors (not supported on this filesystem, name
                    // not found): enumeration did not establish the alias
                    // set, so it is reported incomplete and the caller
                    // fails closed (see GetCompleteLinkPaths).
                    EnumerationComplete = false;
                    return Names;
                }
                bool Restart = false;
                try
                {
                    while (true)
                    {
                        // The returned length can include the terminating
                        // null; trim it so name matching sees the bare path.
                        Names.Add(
                            new string(
                                Buffer,
                                0,
                                (int)Math.Min(StringLength, (uint)Buffer.Length)
                            ).TrimEnd('\0')
                        );
                        StringLength = (uint)Buffer.Length;
                        if (FindNextFileNameW(Handle, ref StringLength, Buffer))
                        {
                            continue;
                        }
                        int Error = Marshal.GetLastWin32Error();
                        if (Error is 18 or 38)
                        {
                            // ERROR_NO_MORE_FILES / ERROR_HANDLE_EOF:
                            // enumeration complete.
                            break;
                        }
                        if (Error == 122)
                        {
                            BufferSize = Math.Max((int)StringLength, BufferSize * 2);
                            Restart = true;
                            break;
                        }
                        if (Error is 5 or 32)
                        {
                            throw Blocked();
                        }
                        EnumerationComplete = false;
                        break;
                    }
                }
                finally
                {
                    _ = FindClose(Handle);
                }
                if (!Restart)
                {
                    return Names;
                }
            }
        }

        internal static bool TryGetFileLinkInfo(
            FileStream Stream,
            out uint Attributes,
            out int LinkCount
        )
        {
            Attributes = 0;
            LinkCount = 0;
            if (
                !GetFileInformationByHandle(
                    Stream.SafeFileHandle.DangerousGetHandle(),
                    out ByHandleFileInformation Info
                )
            )
            {
                return false;
            }
            Attributes = Info.FileAttributes;
            LinkCount = (int)Info.NumberOfLinks;
            return true;
        }

        internal static bool TryGetHandleMetadata(
            FileStream Stream,
            out long SizeBytes,
            out DateTime CreationUtc,
            out DateTime LastWriteUtc,
            out DateTime LastAccessUtc,
            out bool IsReadOnly
        )
        {
            SizeBytes = 0;
            CreationUtc = default;
            LastWriteUtc = default;
            LastAccessUtc = default;
            IsReadOnly = false;
            if (
                !GetFileInformationByHandle(
                    Stream.SafeFileHandle.DangerousGetHandle(),
                    out ByHandleFileInformation Info
                )
            )
            {
                return false;
            }
            SizeBytes = ((long)Info.FileSizeHigh << 32) | Info.FileSizeLow;
            CreationUtc = DateTime.FromFileTimeUtc(Info.CreationTime);
            LastAccessUtc = DateTime.FromFileTimeUtc(Info.LastAccessTime);
            LastWriteUtc = DateTime.FromFileTimeUtc(Info.LastWriteTime);
            IsReadOnly = (Info.FileAttributes & 0x00000001) != 0;
            return true;
        }

        private static string ToExtendedPath(string FullPath)
        {
            // Raw Win32 calls in this guard fail on paths beyond the
            // classic 260-character limit unless the extended-length
            // prefix is present; .NET APIs add it implicitly, these
            // LibraryImports do not.
            if (FullPath.Length <= 260 || FullPath.StartsWith("\\\\?\\", StringComparison.Ordinal)
                || FullPath.StartsWith("\\\\.\\", StringComparison.Ordinal))
            {
                return FullPath;
            }
            return FullPath.StartsWith("\\\\", StringComparison.Ordinal)
                ? "\\\\?\\UNC\\" + FullPath[2..]
                : "\\\\?\\" + FullPath;
        }

        private static int GetLinkCount(string FullPath)
        {
            nint Handle = CreateFileW(
                ToExtendedPath(FullPath),
                0x80000000,
                7,
                nint.Zero,
                3,
                0x02000000,
                nint.Zero
            );
            if (Handle == new IntPtr(-1))
            {
                if (Marshal.GetLastWin32Error() is 5 or 32)
                {
                    throw Blocked();
                }
                return 0;
            }
            try
            {
                if (!GetFileInformationByHandle(Handle, out ByHandleFileInformation Info))
                {
                    if (Marshal.GetLastWin32Error() is 5 or 32)
                    {
                        throw Blocked();
                    }
                    return 0;
                }
                return (int)Info.NumberOfLinks;
            }
            finally
            {
                _ = CloseHandle(Handle);
            }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct ByHandleFileInformation
        {
            public uint FileAttributes;

            public long CreationTime;

            public long LastAccessTime;

            public long LastWriteTime;

            public uint VolumeSerialNumber;

            public uint FileSizeHigh;

            public uint FileSizeLow;

            public uint NumberOfLinks;

            public uint FileIndexHigh;

            public uint FileIndexLow;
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
        private static partial bool GetFileInformationByHandle(
            nint FileHandle,
            out ByHandleFileInformation FileInformation
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseHandle(nint Object);

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        private static partial nint FindFirstFileNameW(
            string FileName,
            uint Flags,
            ref uint StringLength,
            char[] LinkName
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool FindNextFileNameW(
            nint FindHandle,
            ref uint StringLength,
            char[] LinkName
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool FindClose(nint FindHandle);

        private static InvalidOperationException Blocked()
        {
            return new InvalidOperationException(
                "Access to this file is blocked by local permissions."
            );
        }

        private static bool MatchesPattern(string Value, string Pattern)
        {
            string RegexPattern =
                "^" + Regex.Escape(Pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(
                Value,
                RegexPattern,
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant
            );
        }
    }
}
