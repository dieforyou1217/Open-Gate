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
                    if (Error is 122 or 234)
                    {
                        // ERROR_INSUFFICIENT_BUFFER / ERROR_MORE_DATA:
                        // StringLength holds the required size; retry
                        // with a larger buffer.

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

        // FILE_INFO_BY_HANDLE_CLASS values (minwinbase.h):
        // FileBasicInfo = 0, FileIdInfo = 18. Note FileDispositionInfo
        // is 4 and is a Set-only class — passing it to
        // GetFileInformationByHandleEx must never be used to retrieve
        // identity (it silently falls back and masks the defect).

        private const int FileBasicInfoClass = 0;
        private const int FileIDInfoClass = 18;

        // Verified handle identity for Search snapshots: the full
        // 64-bit volume serial plus the complete 128-bit file ID from
        // GetFileInformationByHandleEx(FileIdInfo), falling back to
        // the basic volume serial + 64-bit file index only when every
        // extended-call failure is an explicitly unsupported-filesystem
        // error (ERROR_INVALID_FUNCTION / ERROR_NOT_SUPPORTED). Any
        // unexpected failure — including a partial success paired with
        // an unexpected failure in the other call — fails closed with
        // the native error preserved in NativeError, never a silent
        // downgrade. Returns false (with an empty identity) whenever a
        // trustworthy complete identity cannot be established; callers
        // must fail closed rather than issue placeholder identities.
        // A file index alone is not globally unique, so the volume
        // serial is always part of the returned identity, and the
        // fallback applies the same nonzero-component rules as the
        // snapshot validator. Fallback volume serials are the 32-bit
        // basic-info value zero-extended into the 64-bit field.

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
                // Any unexpected failure — access denied, invalid
                // handle, network or transient device errors, partial
                // metadata, or anything unclassified — fails closed
                // with the exact native error preserved, even when the
                // other extended call succeeded. No legacy downgrade.

                NativeError =
                    FileIDOutcome == IdentityAPIOutcome.Unexpected ? FileIDError : BasicError;
                FileIdentity = string.Empty;
                LastWriteUTC = default;
                return false;
            }
            // Every failure so far is an explicitly unsupported
            // filesystem condition (or a partial extended success):
            // the legacy basic-info fallback may assemble a complete
            // volume+index+mtime identity under the same validity rules.

            if (!GetFileInformationByHandle(Handle, out ByHandleFileInformation Info))
            {
                NativeError = Marshal.GetLastWin32Error();
                FileIdentity = string.Empty;
                LastWriteUTC = default;
                return false;
            }
            ulong FileIndex = ((ulong)Info.FileIndexHigh << 32) | Info.FileIndexLow;
            if (
                Info.VolumeSerialNumber == 0
                || FileIndex == 0
                || !TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastwrite", Info.LastWriteTime),
                    out DateTime LegacyLastWriteUTC
                )
            )
            {
                FileIdentity = string.Empty;
                LastWriteUTC = default;
                return false;
            }
            LastWriteUTC = LegacyLastWriteUTC;
            FileIdentity = $"{Info.VolumeSerialNumber:X16}-{FileIndex:X16}";
            return true;
        }

        private enum IdentityAPIOutcome
        {
            Success,
            Unsupported,
            Unexpected,
        }

        // Test seam for native identity failures: when the environment
        // variable OPEN_GATE_IDENTITY_TEST_FAILURES is set (for example
        // "fileid=5;basic=50"), the named extended call is skipped and
        // reported as failing with the given Win32 error code. An entry
        // named after a verification phase ("presnapshot", "postsnapshot"
        // or "postscan", e.g. "postscan=5") fails the fileid extended
        // call only when identity is retrieved at that phase, so earlier
        // phases succeed normally. The seam can only inject failures —
        // never successes or fabricated identities — and exists only in
        // Debug builds: Release builds ignore the variable entirely so
        // production deployments can never accidentally enter
        // failure-injection mode.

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
            // Only ERROR_INVALID_FUNCTION (1) and ERROR_NOT_SUPPORTED
            // (50) classify as unsupported-filesystem conditions.
            // Everything else — access denied (5), invalid handle (6),
            // invalid parameter (87), insufficient buffer (122),
            // network/transient device errors, and any unclassified
            // code — is Unexpected and must fail closed.

            return Win32Error is 1 or 50
                ? IdentityAPIOutcome.Unsupported
                : IdentityAPIOutcome.Unexpected;
        }

        // Largest FILETIME (100-ns ticks since 1601-01-01) that
        // DateTime.FromFileTimeUtc can represent:
        // DateTime.MaxValue.Ticks (3155378975999999999) minus the
        // 0001→1601 tick offset (504911232000000000). Zero is a valid
        // value (the FILETIME epoch), never an absence marker here;
        // out-of-range native values fail closed instead of throwing
        // ArgumentOutOfRangeException through metadata paths.

        private const long MaxFileTimeTicks = 2650467743999999999L;

        private static bool TryFromFileTime(long FileTimeTicks, out DateTime Value)
        {
            if (FileTimeTicks < 0 || FileTimeTicks > MaxFileTimeTicks)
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
            ByHandleFileInformation Info = default;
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
                    out Info
                );
                if (!APISucceeded)
                {
                    APIError = Marshal.GetLastWin32Error();
                }
            }
            if (!APISucceeded)
            {
                // Native handle metadata is unavailable: fall back to
                // the opened stream's own length, which still describes
                // the same file object the content is read from. Path-
                // based size is never substituted (callers own that
                // decision and refuse when this returns false).
                // Timestamps and read-only state stay null (unknown).
                // The native cause is preserved for the caller's error
                // classification instead of being discarded.
                // Diagnostic precedence (documented): MetadataNativeError
                // carries the API (GetFileInformationByHandle) Win32 code
                // when one exists, otherwise the stream-length failure's
                // Win32 code. It is a single-code compatibility field and
                // does not by itself represent both causes; the detail
                // string always names both operations with their own
                // codes/types when both failed, so neither cause is lost.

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
            // Size is valid whenever the handle information was read,
            // independent of timestamp enrichment: each timestamp is
            // converted separately and left null when its native value
            // is out of range, instead of discarding the handle size
            // and forcing callers to fall back to path-based metadata.

            SizeBytes = ((long)Info.FileSizeHigh << 32) | Info.FileSizeLow;
            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("creation", Info.CreationTime),
                    out DateTime CreationTimeUTC
                )
            )
            {
                CreationUTC = CreationTimeUTC;
            }
            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastwrite", Info.LastWriteTime),
                    out DateTime LastWriteTimeUTC
                )
            )
            {
                LastWriteUTC = LastWriteTimeUTC;
            }
            if (
                TryFromFileTime(
                    MaybeOverrideFileTimeTicks("lastaccess", Info.LastAccessTime),
                    out DateTime LastAccessTimeUTC
                )
            )
            {
                LastAccessUTC = LastAccessTimeUTC;
            }
            IsReadOnly = (Info.FileAttributes & 0x00000001) != 0;
            return true;
        }

        // Handle-based stream length retrieval. In Debug builds the
        // simulated failure kind (from the handle-metadata test seam)
        // throws the corresponding exception so the real handling path
        // is exercised; failures report the exception type name and,
        // for IOException, its native error code.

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

        // Debug-only handle-metadata failure seam: when the environment
        // variable OPEN_GATE_HANDLE_METADATA_TEST_FAILURES is set, the
        // named failure is injected (failures only, never fabricated
        // metadata): "api" simulates GetFileInformationByHandle
        // failing; "both" additionally simulates stream-length
        // retrieval failing; "streamio", "streamnotsupported" and
        // "streamdisposed" simulate stream-length retrieval throwing
        // IOException, NotSupportedException or ObjectDisposedException.
        // Any mode may carry a simulated Win32 error code after '=',
        // e.g. "both=5". The dual modes configure the two sources
        // independently: "dual=87:5" fails the API with Win32 error 87
        // and stream-length retrieval with an IOException carrying
        // Win32 error 5 (stream code 0 throws a plain IOException with
        // no Win32 facility); "dualns=87" and "dualdisp=87" pair the API
        // code with NotSupportedException / ObjectDisposedException.
        // A mode named after a verification phase ("initial",
        // "presnapshot", "postsnapshot" or "postscan", e.g.
        // "postscan=5"), or a "<phase>:" prefix before any mode (e.g.
        // "postscan:dual=87:5"), injects the failure only when handle
        // metadata is retrieved at that phase, so earlier phases succeed
        // normally and the targeted verification branch is exercised.
        // Release builds ignore the variable entirely.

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

        // Debug-only FILETIME test seam: OPEN_GATE_FILETIME_TEST_TICKS
        // (for example "lastwrite=-1;creation=0") replaces the raw
        // native tick value for the named field before range
        // validation, so boundary values the filesystem refuses to
        // store can be exercised deterministically. Release builds
        // ignore the variable entirely.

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

        // FILE_INFO_BY_HANDLE_CLASS.FileIdInfo (18, FileIDInfoClass):
        // returns an ULONGLONG volume serial followed by the 16-byte
        // FILE_ID_128. Callers must pass the named FileIDInfoClass
        // constant (18), never a raw literal. FileBasicInfo is class 0.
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

        // Conservative BOM-less UTF-16/32 detection for ASCII-dominant
        // text: every inspected code unit must have zero high bytes and a
        // printable-or-whitespace low byte. Plain UTF-8/ASCII (no
        // alternating zeros) and binary data do not match, so callers
        // keep their UTF-8 default for anything ambiguous.

        internal static string? DetectBOMlessEncoding(ReadOnlySpan<byte> Sample)
        {
            ReadOnlySpan<byte> Bounded = Sample.Length > 1024 ? Sample[..1024] : Sample;
            if (LooksLikeUTF32(Bounded, BigEndian: false))
            {
                return "UTF32LE";
            }
            if (LooksLikeUTF32(Bounded, BigEndian: true))
            {
                return "UTF32BE";
            }
            if (LooksLikeUTF16(Bounded, BigEndian: false))
            {
                return "UTF16LE";
            }
            if (LooksLikeUTF16(Bounded, BigEndian: true))
            {
                return "UTF16BE";
            }
            return null;
        }

        private static bool LooksLikeUTF16(ReadOnlySpan<byte> Sample, bool BigEndian)
        {
            int Pairs = Sample.Length / 2;
            if (Pairs < 4)
            {
                return false;
            }
            for (int I = 0; I < Pairs; I++)
            {
                byte First = Sample[I * 2];
                byte Second = Sample[I * 2 + 1];
                byte Low = BigEndian ? Second : First;
                byte High = BigEndian ? First : Second;
                if (High != 0 || !IsASCIITextByte(Low))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool LooksLikeUTF32(ReadOnlySpan<byte> Sample, bool BigEndian)
        {
            int Groups = Sample.Length / 4;
            if (Groups < 3)
            {
                return false;
            }
            for (int I = 0; I < Groups; I++)
            {
                byte B0 = Sample[I * 4];
                byte B1 = Sample[I * 4 + 1];
                byte B2 = Sample[I * 4 + 2];
                byte B3 = Sample[I * 4 + 3];
                byte Low = BigEndian ? B3 : B0;
                bool HighZeroes = BigEndian
                    ? B0 == 0 && B1 == 0 && B2 == 0
                    : B1 == 0 && B2 == 0 && B3 == 0;
                if (!HighZeroes || !IsASCIITextByte(Low))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsASCIITextByte(byte Value)
        {
            return (Value >= 0x20 && Value < 0x7F) || Value is 0x09 or 0x0A or 0x0D;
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
