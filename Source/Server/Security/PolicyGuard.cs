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
            "Configuration.json*",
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
            catch (Exception Ex)
                when (Ex
                    is IOException
                        or UnauthorizedAccessException
                        or ArgumentException
                        or NotSupportedException)

            {
                TargetResolutionFailed = true;

            }

            List<string> LinkNames = GetCompleteLinkPaths(FullPath);

            foreach (string LinkName in LinkNames)

            {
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
                throw Blocked();

            }

        }

        internal static bool IsSensitiveFileName(string FullPath)

        {
            string FileName = Path.GetFileName(FullPath).TrimEnd(' ', '.');

            foreach (string Pattern in SensitivePatterns)

            {

                if (MatchesPattern(FileName, Pattern) || MatchesPattern(FullPath, Pattern))

                {

                    return true;

                }

            }

            return false;

        }

        internal static bool HasSensitiveHardlinkName(string FullPath)

        {
            try
            {

                if (GetLinkCount(FullPath) <= 1)
                {

                    return false;

                }

                foreach (string LinkName in GetCompleteLinkPaths(FullPath))
                {

                    string CandidatePath = Path.Combine(
                        Path.GetDirectoryName(FullPath) ?? string.Empty,
                        LinkName
                    );

                    if (IsSensitiveFileName(CandidatePath))
                    {

                        return true;

                    }

                }

                return false;

            }
            catch (InvalidOperationException)
            {

                return true;

            }

        }

        internal static void EnsureFileNameAllowed(string FullPath)

        {
            string FileName = Path.GetFileName(FullPath).TrimEnd(' ', '.');

            foreach (string Pattern in SensitivePatterns)

            {

                if (MatchesPattern(FileName, Pattern) || MatchesPattern(FullPath, Pattern))

                {

                    throw Blocked();

                }

            }

        }

        internal static List<string> GetLinkPaths(string FullPath)

        {
            return GetCompleteLinkPaths(FullPath);

        }

        private static List<string> GetCompleteLinkPaths(string FullPath)

        {
            int LinkCount = GetLinkCount(FullPath);

            if (LinkCount == 1)
            {
                return [];
            }

            List<string> Names = GetLinkNames(FullPath, out bool EnumerationComplete);

            return LinkCount <= 0 || !EnumerationComplete || Names.Count != LinkCount ? throw Blocked() : Names;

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

                    if (Error is 122 or 234)

                    {
                        int RequiredSize = (int)StringLength + 1;

                        if (RequiredSize > 131072)

                        {
                            EnumerationComplete = false;

                            return Names;

                        }

                        BufferSize = Math.Max(RequiredSize, BufferSize * 2);

                        continue;

                    }

                    if (Error is 5 or 32)

                    {
                        throw Blocked();

                    }

                    EnumerationComplete = false;

                    return Names;

                }

                bool Restart = false;

                try

                {
                    while (true)

                    {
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
                            break;

                        }

                        if (Error is 122 or 234)

                        {
                            int RequiredSize = (int)StringLength + 1;

                            if (RequiredSize > 131072)

                            {
                                EnumerationComplete = false;

                                break;

                            }

                            BufferSize = Math.Max(RequiredSize, BufferSize * 2);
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
                    out ByHandleFileInformation Information
                )
            )

            {
                return false;

            }

            Attributes = Information.FileAttributes;
            LinkCount = (int)Information.NumberOfLinks;

            return true;

        }

        private const int FileIDInfoClass = 18;
        private const int FileBasicInfoClass = 0;
        internal static bool TryGetHandleIdentity(
            string Phase,
            FileStream Stream,
            out string FileIdentity,
            out DateTime LastWriteUTC,
            out int NativeError
        )

        {
            FileIdentity = string.Empty;
            LastWriteUTC = default;
            NativeError = 0;

            nint Handle = Stream.SafeFileHandle.DangerousGetHandle();
            byte[] FileIDBuffer = new byte[24];
            bool FileIDOk;
            int FileIDError;

            if (TrySimulateIdentityFailure("fileid", Phase, out int SimulatedFileIDError))

            {
                FileIDOk = false;
                FileIDError = SimulatedFileIDError;

            }
            else

            {
                FileIDOk = GetFileInformationByHandleEx(
                    Handle,
                    FileIDInfoClass,
                    FileIDBuffer,
                    (uint)FileIDBuffer.Length
                );

                FileIDError = FileIDOk ? 0 : Marshal.GetLastWin32Error();

            }

            byte[] BasicBuffer = new byte[40];
            bool BasicOk;
            int BasicError;

            if (TrySimulateIdentityFailure("basic", Phase, out int SimulatedBasicError))

            {
                BasicOk = false;
                BasicError = SimulatedBasicError;

            }
            else

            {
                BasicOk = GetFileInformationByHandleEx(
                    Handle,
                    FileBasicInfoClass,
                    BasicBuffer,
                    (uint)BasicBuffer.Length
                );

                BasicError = BasicOk ? 0 : Marshal.GetLastWin32Error();

            }

            if (FileIDOk && BasicOk)

            {
                ulong VolumeSerial = BitConverter.ToUInt64(FileIDBuffer, 0);
                long LastWriteTicks = BitConverter.ToInt64(BasicBuffer, 16);
                bool FileIDNonZero = FileIDBuffer.Skip(8).Any(Value => Value != 0);

                if (
                    VolumeSerial == 0
                    || !FileIDNonZero
                    || !TryFromFileTime(
                        MaybeOverrideFileTimeTicks("lastwrite", LastWriteTicks),
                        out DateTime ExLastWriteUTC
                    )
                )

                {
                    return false;

                }

                string FileIDHex = Convert.ToHexString(FileIDBuffer.AsSpan(8));

                FileIdentity = $"{VolumeSerial:X16}-{FileIDHex}";
                LastWriteUTC = ExLastWriteUTC;

                return true;

            }

            IdentityAPIOutcome FileIDOutcome = FileIDOk
                ? IdentityAPIOutcome.Success
                : ClassifyIdentityAPIError(FileIDError);
            IdentityAPIOutcome BasicOutcome = BasicOk
                ? IdentityAPIOutcome.Success
                : ClassifyIdentityAPIError(BasicError);

            if (
                FileIDOutcome == IdentityAPIOutcome.Unexpected
                || BasicOutcome == IdentityAPIOutcome.Unexpected
            )

            {
                NativeError =
                    FileIDOutcome == IdentityAPIOutcome.Unexpected ? FileIDError : BasicError;
                FileIdentity = string.Empty;
                LastWriteUTC = default;

                return false;

            }

            if (!GetFileInformationByHandle(Handle, out ByHandleFileInformation Information))

            {
                NativeError = Marshal.GetLastWin32Error();
                FileIdentity = string.Empty;
                LastWriteUTC = default;

                return false;

            }

            ulong FileIndex = ((ulong)Information.FileIndexHigh << 32) | Information.FileIndexLow;

            if (
                Information.VolumeSerialNumber == 0
                || FileIndex == 0
                || !TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastwrite", Information.LastWriteTime),
                    out DateTime LegacyLastWriteUTC
                )
            )

            {
                FileIdentity = string.Empty;
                LastWriteUTC = default;

                return false;

            }

            LastWriteUTC = LegacyLastWriteUTC;
            FileIdentity = $"{Information.VolumeSerialNumber:X16}-{FileIndex:X16}";

            return true;

        }

        private enum IdentityAPIOutcome

        {
            Success,
            Unsupported,
            Unexpected,
        }

        private static bool TrySimulateIdentityFailure(
            string Operation,
            string Phase,
            out int Win32Error
        )

        {
            Win32Error = 0;

#if DEBUG
            string? Spec = Environment.GetEnvironmentVariable(
                "OPEN_GATE_IDENTITY_TEST_FAILURES"
            );

            if (string.IsNullOrWhiteSpace(Spec))

            {
                return false;

            }

            foreach (string Entry in Spec.Split(';'))

            {
                string[] Parts = Entry.Split('=', 2);

                if (Parts.Length != 2 || !int.TryParse(Parts[1].Trim(), out int Code))

                {
                    continue;

                }

                string EntryName = Parts[0].Trim();
                bool OperationMatches = string.Equals(
                    EntryName,
                    Operation,
                    StringComparison.OrdinalIgnoreCase
                );
                bool PhaseMatches =
                    string.Equals(Operation, "fileid", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(EntryName, Phase, StringComparison.OrdinalIgnoreCase);

                if (OperationMatches || PhaseMatches)

                {
                    Win32Error = Code;

                    return true;

                }

            }

            return false;

#else
            return false;
#endif
        }

        private static IdentityAPIOutcome ClassifyIdentityAPIError(int Win32Error)

        {
            return Win32Error is 1 or 50
                ? IdentityAPIOutcome.Unsupported
                : IdentityAPIOutcome.Unexpected;

        }

        private const long MaxFileTimeTicks = 2650467743999999999L;
        private static bool TryFromFileTime(long FileTimeTicks, out DateTime Value)

        {
            if (FileTimeTicks is < 0 or > MaxFileTimeTicks)

            {
                Value = default;

                return false;

            }

            Value = DateTime.FromFileTimeUtc(FileTimeTicks);

            return true;

        }

        internal static bool TryGetHandleMetadata(
            string Phase,
            FileStream Stream,
            out long SizeBytes,
            out DateTime? CreationUTC,
            out DateTime? LastWriteUTC,
            out DateTime? LastAccessUTC,
            out bool? IsReadOnly,
            out int MetadataNativeError,
            out string? MetadataFailureDetail
        )

        {
            SizeBytes = 0;
            CreationUTC = null;
            LastWriteUTC = null;
            LastAccessUTC = null;
            IsReadOnly = null;
            MetadataNativeError = 0;
            MetadataFailureDetail = null;

            bool SimulatedAPIFailure = TrySimulateHandleMetadataFailure(
                Phase,
                out string SimulatedStreamFailureKind,
                out int SimulatedWin32Error,
                out int SimulatedStreamWin32Error
            );
            ByHandleFileInformation Information = default;
            int APIError = 0;
            bool APISucceeded;

            if (SimulatedAPIFailure)

            {
                APISucceeded = false;
                APIError = SimulatedWin32Error;

            }
            else

            {
                APISucceeded = GetFileInformationByHandle(
                    Stream.SafeFileHandle.DangerousGetHandle(),
                    out Information
                );

                if (!APISucceeded)

                {
                    APIError = Marshal.GetLastWin32Error();

                }

            }

            if (!APISucceeded)

            {
                MetadataNativeError = APIError;
                MetadataFailureDetail =
                    APIError != 0
                        ? $"GetFileInformationByHandle failed with Win32 error {APIError}"
                        : "GetFileInformationByHandle failed";

                if (
                    TryGetStreamLength(
                        Stream,
                        SimulatedStreamFailureKind,
                        SimulatedStreamWin32Error,
                        out long StreamLength,
                        out string StreamFailureKind,
                        out int StreamNativeError
                    )
                )

                {
                    SizeBytes = StreamLength;

                    return true;

                }

                if (StreamFailureKind.Length > 0)

                {
                    string StreamDetail =
                        $"Stream.Length failed with {StreamFailureKind}";

                    if (StreamNativeError != 0)

                    {
                        StreamDetail += $" (Win32 error {StreamNativeError})";

                    }

                    MetadataFailureDetail += $"; {StreamDetail}";

                }

                if (MetadataNativeError == 0)

                {
                    MetadataNativeError = StreamNativeError;

                }

                SizeBytes = 0;

                return false;

            }

            SizeBytes = ((long)Information.FileSizeHigh << 32) | Information.FileSizeLow;

            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("creation", Information.CreationTime),
                    out DateTime CreationTimeUTC
                )
            )

            {
                CreationUTC = CreationTimeUTC;

            }

            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastwrite", Information.LastWriteTime),
                    out DateTime LastWriteTimeUTC
                )
            )

            {
                LastWriteUTC = LastWriteTimeUTC;

            }

            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastaccess", Information.LastAccessTime),
                    out DateTime LastAccessTimeUTC
                )
            )

            {
                LastAccessUTC = LastAccessTimeUTC;

            }

            IsReadOnly = (Information.FileAttributes & 0x00000001) != 0;

            return true;

        }

        private static bool TryGetStreamLength(
            FileStream Stream,
            string SimulatedFailureKind,
            int SimulatedStreamWin32Error,
            out long Length,
            out string FailureKind,
            out int NativeError
        )

        {
            Length = 0;
            FailureKind = string.Empty;
            NativeError = 0;
            _ = SimulatedFailureKind;
            _ = SimulatedStreamWin32Error;

            try

            {
#if DEBUG
                switch (SimulatedFailureKind)

                {
                    case "IOException":
                        if (SimulatedStreamWin32Error > 0)

                        {
                            throw new IOException(
                                "Simulated stream length failure.",
                                unchecked(
                                    (int)(0x80070000u | (uint)SimulatedStreamWin32Error)
                                )
                            );

                        }

                        throw new IOException("Simulated stream length failure.");

                    case "NotSupportedException":
                        throw new NotSupportedException(
                            "Simulated stream length failure."
                        );

                    case "ObjectDisposedException":
                        throw new ObjectDisposedException(
                            nameof(Stream),
                            "Simulated stream length failure."
                        );

                    case "InvalidOperationException":
                        throw new InvalidOperationException(
                            "Simulated stream length failure."
                        );

                }

#endif
                Length = Stream.Length;

                return true;

            }
            catch (Exception Ex)
                when (Ex
                    is IOException
                        or InvalidOperationException
                        or NotSupportedException
                        or ObjectDisposedException)

            {
                FailureKind = Ex.GetType().Name;

                NativeError =
                    Ex is IOException IOException
                    && (IOException.HResult & -65536) == unchecked((int)0x80070000)
                        ? IOException.HResult & 0xFFFF
                        : 0;
                Length = 0;

                return false;

            }

        }

        private static bool TrySimulateHandleMetadataFailure(
            string Phase,
            out string SimulatedStreamFailureKind,
            out int SimulatedWin32Error,
            out int SimulatedStreamWin32Error
        )

        {
            SimulatedStreamFailureKind = string.Empty;
            SimulatedWin32Error = 0;
            SimulatedStreamWin32Error = 0;

#if DEBUG
            string? Spec = Environment.GetEnvironmentVariable(
                "OPEN_GATE_HANDLE_METADATA_TEST_FAILURES"
            );

            if (string.IsNullOrWhiteSpace(Spec))

            {
                return false;

            }

            string ModeText = Spec.Trim();
            string? RequiredPhase = null;
            int ColonIndex = ModeText.IndexOf(':');

            if (ColonIndex > 0)

            {
                string Prefix = ModeText[..ColonIndex].Trim();

                if (
                    string.Equals(Prefix, "initial", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(
                        Prefix,
                        "presnapshot",
                        StringComparison.OrdinalIgnoreCase
                    )
                    || string.Equals(
                        Prefix,
                        "postsnapshot",
                        StringComparison.OrdinalIgnoreCase
                    )
                    || string.Equals(Prefix, "postscan", StringComparison.OrdinalIgnoreCase)
                )

                {
                    RequiredPhase = Prefix;
                    ModeText = ModeText[(ColonIndex + 1)..].Trim();

                }

            }

            if (
                RequiredPhase != null
                && !string.Equals(RequiredPhase, Phase, StringComparison.OrdinalIgnoreCase)
            )

            {
                return false;

            }

            string Mode = ModeText;
            int StreamCode = 0;
            bool HasStreamCode = false;
            int EqualsIndex = Mode.IndexOf('=');

            if (EqualsIndex >= 0)

            {
                string CodeText = Mode[(EqualsIndex + 1)..].Trim();

                Mode = Mode[..EqualsIndex].Trim();

                string[] CodeParts = CodeText.Split(':', 2);

                if (int.TryParse(CodeParts[0].Trim(), out int ParsedCode))

                {
                    SimulatedWin32Error = ParsedCode;

                }

                if (
                    CodeParts.Length == 2
                    && int.TryParse(CodeParts[1].Trim(), out int ParsedStreamCode)
                )

                {
                    StreamCode = ParsedStreamCode;
                    HasStreamCode = true;

                }

            }

            bool Simulated = true;

            switch (Mode.ToLowerInvariant())

            {
                case "api":
                    break;

                case "both":
                    SimulatedStreamFailureKind = "InvalidOperationException";

                    break;

                case "streamio":
                    SimulatedStreamFailureKind = "IOException";

                    SimulatedStreamWin32Error = HasStreamCode
                        ? StreamCode
                        : (SimulatedWin32Error > 0 ? SimulatedWin32Error : 5);

                    break;

                case "streamnotsupported":
                    SimulatedStreamFailureKind = "NotSupportedException";

                    break;

                case "streamdisposed":
                    SimulatedStreamFailureKind = "ObjectDisposedException";

                    break;

                case "dual":
                    SimulatedStreamFailureKind = "IOException";

                    SimulatedStreamWin32Error = HasStreamCode ? StreamCode : 5;

                    break;

                case "dualns":
                    SimulatedStreamFailureKind = "NotSupportedException";

                    break;

                case "dualdisp":
                    SimulatedStreamFailureKind = "ObjectDisposedException";

                    break;

                case "initial":
                case "presnapshot":
                case "postsnapshot":
                case "postscan":
                    if (
                        !string.Equals(
                            Mode,
                            Phase,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )

                    {
                        Simulated = false;
                        SimulatedStreamFailureKind = string.Empty;
                        SimulatedWin32Error = 0;
                        SimulatedStreamWin32Error = 0;

                    }
                    else

                    {
                        SimulatedStreamFailureKind = "InvalidOperationException";

                    }

                    break;

                default:
                    Simulated = false;

                    SimulatedStreamFailureKind = string.Empty;
                    SimulatedWin32Error = 0;
                    SimulatedStreamWin32Error = 0;

                    break;

            }

            return Simulated;

#else
            return false;
#endif
        }

        private static long MaybeOverrideFileTimeTicks(string Field, long RawTicks)

        {
#if DEBUG
            string? Spec = Environment.GetEnvironmentVariable(
                "OPEN_GATE_FILETIME_TEST_TICKS"
            );

            if (!string.IsNullOrWhiteSpace(Spec))

            {
                foreach (string Entry in Spec.Split(';'))

                {
                    string[] Parts = Entry.Split('=', 2);

                    if (
                        Parts.Length == 2
                        && string.Equals(
                            Parts[0].Trim(),
                            Field,
                            StringComparison.OrdinalIgnoreCase
                        )
                        && long.TryParse(Parts[1].Trim(), out long OverrideTicks)
                    )

                    {
                        return OverrideTicks;

                    }

                }

            }

            return RawTicks;

#else
            return RawTicks;
#endif
        }

        private static string ToExtendedPath(string FullPath)

        {
            return FullPath.Length <= 260 || FullPath.StartsWith("\\\\?\\", StringComparison.Ordinal)
                || FullPath.StartsWith("\\\\.\\", StringComparison.Ordinal)
                ? FullPath
                : FullPath.StartsWith("\\\\", StringComparison.Ordinal)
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
                return Marshal.GetLastWin32Error() is 5 or 32 ? throw Blocked() : 0;

            }

            try

            {
                return !GetFileInformationByHandle(Handle, out ByHandleFileInformation Information)
                    ? Marshal.GetLastWin32Error() is 5 or 32 ? throw Blocked() : 0
                    : (int)Information.NumberOfLinks;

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
        private static partial bool GetFileInformationByHandleEx(
            nint FileHandle,
            int FileInfoClass,
            byte[] FileInformation,
            uint BufferSize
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

        internal static string? DetectBOMlessEncoding(ReadOnlySpan<byte> Sample)

        {
            ReadOnlySpan<byte> Bounded = Sample.Length > 1024 ? Sample[..1024] : Sample;

            return LooksLikeUTF32(Bounded, BigEndian: false)
                ? "UTF32LE"
                : LooksLikeUTF32(Bounded, BigEndian: true)
                ? "UTF32BE"
                : LooksLikeUTF16(Bounded, BigEndian: false)
                ? "UTF16LE"
                : LooksLikeUTF16(Bounded, BigEndian: true)
                ? "UTF16BE"
                : null;

        }

        private static bool LooksLikeUTF16(ReadOnlySpan<byte> Sample, bool BigEndian)

        {
            int Pairs = Sample.Length / 2;

            if (Pairs < 4)

            {

                return false;

            }

            int Plausible = 0;
            int ZeroHigh = 0;

            for (int Index = 0; Index < Pairs; Index++)
            {

                int First = Sample[Index * 2];
                int Second = Sample[(Index * 2) + 1];
                int Unit = BigEndian ? (First << 8) | Second : (Second << 8) | First;
                byte High = BigEndian ? (byte)First : (byte)Second;

                if (High == 0)

                {

                    ZeroHigh++;

                }

                if (Unit is >= 0xD800 and <= 0xDBFF && Index + 1 < Pairs)

                {

                    int NextFirst = Sample[(Index + 1) * 2];
                    int NextSecond = Sample[((Index + 1) * 2) + 1];
                    int NextUnit = BigEndian
                        ? (NextFirst << 8) | NextSecond
                        : (NextSecond << 8) | NextFirst;

                    if (NextUnit is >= 0xDC00 and <= 0xDFFF)

                    {

                        Plausible += 2;
                        Index++;

                        continue;

                    }

                }

                if (IsPlausibleTextUnit(Unit))

                {

                    Plausible++;

                }

            }

            return Plausible * 10 >= Pairs * 9 && ZeroHigh * 5 >= Pairs * 2;

        }

        private static bool LooksLikeUTF32(ReadOnlySpan<byte> Sample, bool BigEndian)

        {
            int Groups = Sample.Length / 4;

            if (Groups < 3)

            {

                return false;

            }

            int Plausible = 0;
            int BoundedHigh = 0;

            for (int Index = 0; Index < Groups; Index++)
            {

                byte B0 = Sample[Index * 4];
                byte B1 = Sample[(Index * 4) + 1];
                byte B2 = Sample[(Index * 4) + 2];
                byte B3 = Sample[(Index * 4) + 3];
                uint Value = BigEndian

                    ? ((uint)B0 << 24) | ((uint)B1 << 16) | ((uint)B2 << 8) | B3
                    : ((uint)B3 << 24) | ((uint)B2 << 16) | ((uint)B1 << 8) | B0;
                bool Bounded = BigEndian ? B0 == 0 && B1 == 0 : B2 == 0 && B3 == 0;

                if (Bounded)

                {

                    BoundedHigh++;

                }

                if (
                    Value is 0x09 or 0x0A or 0x0D
                    || (
                        Value >= 0x20
                        && Value <= 0x10FFFF
                        && !(Value >= 0xD800 && Value <= 0xDFFF)
                        && Value != 0x7F
                    )
                )

                {

                    Plausible++;

                }

            }

            return Plausible * 10 >= Groups * 9 && BoundedHigh * 2 >= Groups;

        }

        private static bool IsPlausibleTextUnit(int Unit)

        {
            return Unit is 0x09 or 0x0A or 0x0D
                || (Unit >= 0x20 && Unit < 0xD800 && Unit != 0x7F);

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
