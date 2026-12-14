using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using System.Text.Json;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.EditFile

{
    internal static partial class Processor

    {
        private const long AbsoluteMaxEditBytes = 512L * 1024 * 1024;
        private const int AbsoluteMaxOperations = 1000;
        private const int AbsoluteMaxReplacements = 100000;
        private const int AbsoluteMaxOutputCharacters = 8000000;
        private const int DefaultMaxReplacements = 1000;
        
        internal sealed class EditException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class TextSpan(int Start, int Length, string Replacement)

        {
            internal int Start { get; } = Start;
            internal int Length { get; } = Length;
            internal string Replacement { get; } = Replacement;
        }

        private sealed class TextEditOutcome

        {
            internal required string NewText { get; init; }

            internal long MatchesFound { get; init; }
            internal long ReplacementsMade { get; init; }

            internal int? AffectedCharStart { get; init; }
            internal int? AffectedCharEnd { get; init; }

            internal List<TextSpan>? Spans { get; init; }
        }

        private sealed class TextLine

        {
            internal required string Content { get; init; }
            internal required string Terminator { get; init; }

            internal int StartChar { get; init; }
        }

        private static readonly string[] SupportedModes =
        [
            "ReplaceFile",
            "ReplaceText",
            "InsertText",
            "Append",
            "Prepend",
            "DeleteText",
            "EditLines",
            "ReplaceRange",
            "RegexReplace",
            "Patch",
            "MultiOperation",
            "Bytes",
        ];

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            string Mode = NormalizeValue(Request.Mode, "ReplaceText");

            if (!SupportedModes.Contains(Mode, StringComparer.OrdinalIgnoreCase))

            {
                throw new EditException(
                    "InvalidParameters",
                    $"Mode '{Mode}' is not supported. Supported values: {string.Join(", ", SupportedModes)}."
                );

            }

            Mode = SupportedModes.First(Supported =>
                string.Equals(Supported, Mode, StringComparison.OrdinalIgnoreCase)
            );

            EditFilePermissionSettings Permissions = Settings.EditFile
                ?? throw new EditException(
                    "AccessDenied",
                    "Local configuration is invalid. Edit-File refused the request."
                );

            EnsureModeAllowed(Mode, Permissions);
            ValidateRequest(Request, Mode);

            bool IsBinaryBytes = Mode == "Bytes";
            bool UsesBytesContent =
                Request.NewBytesHex != null || Request.NewBytesBase64 != null;
            bool IsTextMode = !IsBinaryBytes && !UsesBytesContent;

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))

            {
                throw new EditException(
                    "InvalidParameters",
                    "Requested path is a directory, not a file."
                );

            }

            bool FileExists = File.Exists(ResolvedPath);
            bool AllowCreate = Mode is "ReplaceFile" or "Append" or "Prepend"
                || (Mode == "InsertText" && Request.SearchText == null);

            if (!FileExists && !AllowCreate)

            {
                throw new FileNotFoundException("Requested file was not found.");

            }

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

            byte[] OriginalBytes = [];
            string OriginalFinalPath = ResolvedPath;
            string DetectedEncodingName = "UTF8";
            string EffectiveEncodingName = "UTF8";
            int BOMLength = 0;
            byte[] BOMBytes = [];
            string OriginalText = string.Empty;
            string DetectedNewlineKind = "None";
            string TargetNewline = "\n";
            long FileSizeBefore = 0;
            string SHA256Before = EmptySHA256;
            string? OriginalIdentity = null;
            DateTime OriginalMtime = default;
            int OriginalNativeError = 0;
            bool OriginalIsReadOnly = false;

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
                    throw CreateIdentityFailure(IdentityNativeError);

                }

                OriginalIdentity = FileIdentity;
                OriginalMtime = LastWriteUTC;
                OriginalNativeError = IdentityNativeError;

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
                    throw CreateHandleSizeFailure(
                        MetadataNativeError,
                        MetadataFailureDetail
                    );

                }

                OriginalIsReadOnly = HandleIsReadOnly == true;
                FileSizeBefore = HandleSize;

                if (FileSizeBefore > AbsoluteMaxEditBytes)

                {
                    throw new EditException(
                        "InvalidParameters",
                        $"File size {FileSizeBefore} bytes exceeds the maximum editable size of {AbsoluteMaxEditBytes} bytes."
                    );

                }

                OriginalBytes = ReadAllBytesBounded(StreamObject, FileSizeBefore);

            }

            SHA256Before = Convert.ToHexStringLower(SHA256.HashData(OriginalBytes));

            List<string> Warnings = [];

            byte[] ProposedBytes;
            long MatchesFound = 0;
            long ReplacementsMade = 0;
            int? AffectedCharStart = null;
            int? AffectedCharEnd = null;
            long? AffectedStartByte = null;
            long? AffectedEndByte = null;
            string ResultEncoding;
            string ResultNewlineKind;
            string? AfterText = null;

            if (IsBinaryBytes || UsesBytesContent)

            {
                ResultEncoding = "Binary";
                ResultNewlineKind = "None";

                byte[] NewBytes = DecodeNewBytes(Request);

                if (Mode == "Bytes")

                {
                    long StartByte = Request.StartByte!.Value;
                    long ByteLength = Request.ByteLength!.Value;

                    if (StartByte < 0 || ByteLength < 0 || ByteLength > OriginalBytes.Length - StartByte)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"Byte range starting at {StartByte} with length {ByteLength} is outside the file ({OriginalBytes.Length} bytes)."
                        );

                    }

                    ProposedBytes = SpliceRawBytes(
                        OriginalBytes,
                        (int)StartByte,
                        (int)ByteLength,
                        NewBytes
                    );
                    MatchesFound = 1;
                    ReplacementsMade = 1;
                    AffectedStartByte = StartByte;
                    AffectedEndByte = StartByte + ByteLength;

                }
                else if (Mode == "ReplaceFile")

                {
                    ProposedBytes = NewBytes;

                    MatchesFound = 1;
                    ReplacementsMade = 1;
                    AffectedStartByte = 0;
                    AffectedEndByte = OriginalBytes.Length;

                }
                else if (Mode == "Append")

                {
                    ProposedBytes = ConcatBytes(OriginalBytes, NewBytes);

                    MatchesFound = 1;
                    ReplacementsMade = 1;
                    AffectedStartByte = OriginalBytes.Length;
                    AffectedEndByte = OriginalBytes.Length;

                }
                else if (Mode == "Prepend")

                {
                    ProposedBytes = ConcatBytes(NewBytes, OriginalBytes);

                    MatchesFound = 1;
                    ReplacementsMade = 1;
                    AffectedStartByte = 0;
                    AffectedEndByte = 0;

                }
                else

                {
                    throw new EditException(
                        "InvalidParameters",
                        "NewBytesHex/NewBytesBase64 are only supported for ReplaceFile, Append, Prepend, and Bytes modes."
                    );

                }

            }
            else

            {
                (DetectedEncodingName, BOMLength, BOMBytes) = DetectEncodingInfo(
                    OriginalBytes
                );

                string EffectiveName =
                    NormalizeValue(Request.Encoding, "Auto") == "Auto"
                        ? DetectedEncodingName
                        : NormalizeValue(Request.Encoding, "UTF8");

                EffectiveEncodingName = EffectiveName;

                if (BOMLength > 0 && EffectiveName != DetectedEncodingName)

                {
                    throw new EditException(
                        "InvalidParameters",
                        $"Encoding {EffectiveName} conflicts with the file's existing {DetectedEncodingName} BOM. Omit Encoding (Auto) or match the file encoding; the BOM is never silently paired with a mismatched body encoding."
                    );

                }

                bool StrictDecoding =
                    NormalizeValue(Request.DecodingErrors, "Strict") == "Strict";
                Encoding DecodeEncoding = CreateDecodingEncoding(
                    EffectiveName,
                    StrictDecoding
                );

                try

                {
                    OriginalText = DecodeEncoding.GetString(
                        OriginalBytes.AsSpan(BOMLength)
                    );

                }
                catch (DecoderFallbackException Ex)

                {
                    throw new EditException(
                        "DecodingFailed",
                        "The file could not be decoded with the selected encoding: "
                            + Ex.Message
                            + " Retry with DecodingErrors = Replace, or select the file's actual Encoding."
                    );

                }

                DetectedNewlineKind = DetectNewlineKind(OriginalText);
                TargetNewline = ResolveTargetNewline(
                    NormalizeValue(Request.NewlineMode, "Preserve"),
                    DetectedNewlineKind
                );

                Encoding WriteEncoding = CreateWriteEncoding(EffectiveName);

                ResultEncoding = GetEncodingName(WriteEncoding);
                ResultNewlineKind = DetectedNewlineKind;

                if (Mode == "ReplaceRange")

                {
                    bool HasByteStart = Request.StartByte != null;
                    bool HasByteLength = Request.ByteLength != null;
                    bool HasCharStart = Request.StartCharacter != null;
                    bool HasCharLength = Request.CharacterLength != null;

                    if ((HasByteStart || HasByteLength) && (HasCharStart || HasCharLength))

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "ReplaceRange accepts either byte coordinates (StartByte and ByteLength) or character coordinates (StartCharacter and CharacterLength), not both."
                        );

                    }

                    if (HasByteStart != HasByteLength)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "ReplaceRange byte coordinates must be provided as a pair: StartByte and ByteLength."
                        );

                    }

                    if (HasCharStart != HasCharLength)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "ReplaceRange character coordinates must be provided as a pair: StartCharacter and CharacterLength."
                        );

                    }

                }

                if (
                    Mode == "InsertText"
                    && Request.StartByte != null
                    && Request.StartCharacter != null
                )

                {
                    throw new EditException(
                        "InvalidParameters",
                        "InsertText accepts either StartByte or StartCharacter as its position anchor, not both."
                    );

                }

                if (
                    (
                        Mode == "ReplaceRange"
                        && Request.StartByte != null
                        && Request.StartCharacter == null
                    )
                    || (Mode == "InsertText" && Request.StartByte != null)
                )

                {
                    Encoding StrictEncoding = CreateDecodingEncoding(
                        EffectiveName,
                        Strict: true
                    );
                    long ByteOffset = Request.StartByte!.Value;
                    int CharPosition = ByteOffsetToCharPosition(
                        OriginalBytes,
                        BOMLength,
                        StrictEncoding,
                        ByteOffset,
                        EffectiveName
                    );

                    if (Mode == "ReplaceRange")

                    {
                        if (Request.ByteLength == null)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "ReplaceRange with StartByte requires ByteLength."
                            );

                        }

                        if (Request.ByteLength.Value < 0 || Request.ByteLength.Value > OriginalBytes.Length - ByteOffset)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                $"Byte range starting at {ByteOffset} with length {Request.ByteLength.Value} is outside the file ({OriginalBytes.Length} bytes)."
                            );

                        }

                        int CharEnd = ByteOffsetToCharPosition(
                            OriginalBytes,
                            BOMLength,
                            StrictEncoding,
                            ByteOffset + Request.ByteLength.Value,
                            EffectiveName
                        );

                        Request.StartCharacter = CharPosition;
                        Request.CharacterLength = CharEnd - CharPosition;

                    }
                    else

                    {
                        Request.StartCharacter = CharPosition;

                    }

                    Request.StartByte = null;
                    Request.ByteLength = null;

                }

                if (Mode == "MultiOperation")

                {
                    TextEditOutcome Outcome = ApplyMultiOperation(
                        OriginalText,
                        Request,
                        Permissions,
                        TargetNewline,
                        BOMBytes,
                        BOMLength,
                        WriteEncoding,
                        EffectiveName
                    );

                    AfterText = Outcome.NewText;
                    MatchesFound = Outcome.MatchesFound;
                    ReplacementsMade = Outcome.ReplacementsMade;
                    AffectedCharStart = Outcome.AffectedCharStart;
                    AffectedCharEnd = Outcome.AffectedCharEnd;
                    ProposedBytes = ConcatBytes(
                        BOMBytes,
                        EncodeStrict(AfterText, WriteEncoding, EffectiveName)
                    );

                    if (!StrictDecoding)

                    {
                        Warnings.Add(
                            "DecodingErrors = Replace re-encodes the whole file; invalid sequences outside edited spans may be normalized."
                        );
                    }

                }
                else

                {
                    TextEditOutcome Outcome = ApplyTextOperation(
                        OriginalText,
                        Request,
                        Mode,
                        Permissions,
                        TargetNewline
                    );

                    AfterText = Outcome.NewText;
                    MatchesFound = Outcome.MatchesFound;
                    ReplacementsMade = Outcome.ReplacementsMade;
                    AffectedCharStart = Outcome.AffectedCharStart;
                    AffectedCharEnd = Outcome.AffectedCharEnd;

                    if (StrictDecoding && Outcome.Spans != null)

                    {
                        ProposedBytes = SpliceTextBytes(
                            OriginalBytes,
                            BOMLength,
                            WriteEncoding,
                            EffectiveName,
                            OriginalText,
                            Outcome.Spans
                        );

                    }
                    else

                    {
                        ProposedBytes = ConcatBytes(
                            BOMBytes,
                            EncodeStrict(AfterText, WriteEncoding, EffectiveName)
                        );

                        Warnings.Add(
                            "DecodingErrors = Replace re-encodes the whole file; invalid sequences outside edited spans may be normalized."
                        );
                    }

                }

            }

            if (ProposedBytes.Length > AbsoluteMaxEditBytes)

            {
                throw new EditException(
                    "InvalidParameters",
                    $"Resulting file size {ProposedBytes.Length} bytes exceeds the maximum editable size of {AbsoluteMaxEditBytes} bytes."
                );

            }

            string SHA256After = Convert.ToHexStringLower(
                SHA256.HashData(ProposedBytes)
            );

            string? Expected = Request.ExpectedOriginalSHA256?.Trim().ToLowerInvariant();

            if (Expected != null && Expected.Length > 0)

            {
                if (Expected.Length != 64 || !Expected.All(Uri.IsHexDigit))

                {
                    throw new EditException(
                        "InvalidParameters",
                        "ExpectedOriginalSHA256 must be a 64-character hexadecimal SHA-256."
                    );

                }

                if (!string.Equals(Expected, SHA256Before, StringComparison.Ordinal))

                {
                    if (!Request.DryRun)

                    {
                        throw new EditException(
                            "StaleFingerprint",
                            "The file changed since ExpectedOriginalSHA256 was taken (expected "
                                + Expected
                                + ", actual "
                                + SHA256Before
                                + "). Re-read the file and retry; nothing was modified."
                        );

                    }

                    Warnings.Add(
                        "ExpectedOriginalSHA256 does not match the current file; a commit with this fingerprint would be refused as stale."
                    );
                }

            }
            else if (!Request.DryRun)

            {
                throw new EditException(
                    "InvalidParameters",
                    "ExpectedOriginalSHA256 is required to commit an edit. Read the file first (its SHA-256 is reported by Read-File Metadata/IncludeSHA256) and pass it back."
                );

            }

            if (!string.IsNullOrEmpty(Request.ReadSnapshotToken))

            {
                (string Category, string Message)? SnapshotError =
                    TokenGuard.VerifyReadSnapshot(
                        Request.ReadSnapshotToken,
                        OriginalFinalPath,
                        OriginalIdentity ?? string.Empty,
                        FileSizeBefore,
                        OriginalMtime.Ticks,
                        SHA256Before.Substring(0, 16),
                        SHA256Before
                    );

                if (SnapshotError != null)
                {

                    throw new EditException(
                        SnapshotError.Value.Category,
                        SnapshotError.Value.Message
                    );

                }

            }

            if (!Request.DryRun && !string.IsNullOrEmpty(Request.PreviewToken))

            {
                (string Category, string Message)? PreviewError =
                    TokenGuard.VerifyPreview(
                        Request.PreviewToken,
                        OriginalFinalPath,
                        OriginalIdentity ?? string.Empty,
                        SHA256Before,
                        SHA256After,
                        Mode,
                        ComputeParamsHash(Request, Mode),
                        Consume: true
                    );

                if (PreviewError != null)
                {

                    throw new EditException(
                        PreviewError.Value.Category,
                        PreviewError.Value.Message
                    );

                }

            }

            if (AffectedCharStart.HasValue && IsTextMode)

            {
                AffectedStartByte = CharToByteOffset(
                    OriginalText,
                    AffectedCharStart.Value,
                    EffectiveEncodingName,
                    BOMLength
                );
                AffectedEndByte = CharToByteOffset(
                    OriginalText,
                    AffectedCharEnd!.Value,
                    EffectiveEncodingName,
                    BOMLength
                );

            }

            int? AffectedStartLine = null;
            int? AffectedEndLine = null;

            if (AffectedCharStart.HasValue && IsTextMode)

            {
                List<TextLine> OriginalLines = SplitLines(OriginalText);

                AffectedStartLine = LineOfChar(OriginalLines, OriginalText, AffectedCharStart.Value);

                int AffectedEndPosition = AffectedCharEnd!.Value;

                if (AffectedEndPosition > AffectedCharStart.Value)

                {
                    AffectedEndPosition--;

                }

                AffectedEndLine = LineOfChar(OriginalLines, OriginalText, AffectedEndPosition);

            }

            string? PreviewText = null;

            if (Request.IncludePreview)

            {
                int PreviewLimit =
                    Request.MaxOutputCharacters ?? Settings.Limits.DefaultMaxOutputCharacters;

                if (IsTextMode && AfterText != null)

                {
                    PreviewText = BuildUnifiedDiff(
                        OriginalText,
                        AfterText,
                        PreviewLimit
                    );

                }
                else

                {
                    string BinaryNote =
                        $"Binary edit: {FileSizeBefore} -> {ProposedBytes.Length} bytes at byte {AffectedStartByte ?? 0}.";

                    PreviewText = BoundPreview(BinaryNote, PreviewLimit);

                }

            }

            Result Result = new()

            {
                Path = ResolvedPath,
                Mode = Mode,
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                FileSizeBefore = FileSizeBefore,
                FileSizeAfter = ProposedBytes.Length,
                MatchesFound = MatchesFound,
                ReplacementsMade = ReplacementsMade,
                AffectedStartByte = AffectedStartByte,
                AffectedEndByte = AffectedEndByte,
                AffectedStartLine = AffectedStartLine,
                AffectedEndLine = AffectedEndLine,
                Encoding = ResultEncoding,
                HadBOM = BOMLength > 0,
                NewlineMode = ResultNewlineKind,
                SHA256Before = SHA256Before,
                SHA256After = SHA256After,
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
                        Mode,
                        ComputeParamsHash(Request, Mode)
                    );
                }
                catch (Exception)
                {
                    Result.PreviewToken = null;
                }

                return Result;

            }

            CommitResult commit = CommitAtomic(
                ResolvedPath,
                OriginalFinalPath,
                FileExists,
                ProposedBytes,
                SHA256After,
                SHA256Before,
                OriginalIdentity,
                Permissions
            );

            Result.AtomicReplaceUsed = commit.AtomicReplaceUsed;
            Result.MetadataPreserved = commit.MetadataPreserved;

            Warnings.AddRange(commit.Warnings);

            if (FileExists)

            {
                string ResultingIdentity = string.Empty;

                try
                {

                    using FileStream ResultStream = PathGuard.OpenReadStream(
                        ResolvedPath,
                        Permissions.FollowLinks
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
                    Warnings.Add(
                        "Undo token could not be issued (resulting identity unavailable)."
                    );

                }
                else

                {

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
                        Encoding = ResultEncoding,
                        NewlineMode = ResultNewlineKind,
                        HadBOM = BOMLength > 0,
                        CreatedUnixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                    };

                    if (!TokenGuard.TrySaveUndoMaterial(UndoID, OriginalBytes, UndoMetadata))

                    {
                        Warnings.Add(
                            "Undo recovery material could not be stored; no undo token was issued."
                        );

                    }
                    else

                    {

                        try
                        {
                            Result.UndoToken = TokenGuard.MintUndo(
                                UndoID,
                                OriginalFinalPath,
                                ResultingIdentity,
                                SHA256Before,
                                SHA256After
                            );
                        }
                        catch (Exception)
                        {
                            Result.UndoToken = null;
                        }

                        if (Result.UndoToken == null)

                        {
                            Warnings.Add("Undo token could not be issued.");

                        }

                    }

                }

            }
            else

            {

                Warnings.Add(
                    "No undo token was issued because this commit created the file."
                );

            }

            if (Request.IncludeMetadata)

            {
                Result.CreatedUTC = commit.CreatedUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastModifiedUTC = commit.LastWriteUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastAccessUTC = commit.LastAccessUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.IsReadOnly = commit.IsReadOnly;

            }

            _ = OriginalIdentity;
            _ = OriginalMtime;
            _ = OriginalNativeError;

            return Result;

        }

        private const string EmptySHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        internal sealed class CommitResult

        {
            internal bool AtomicReplaceUsed { get; init; }
            internal bool MetadataPreserved { get; init; }
            internal DateTime? CreatedUTC { get; init; }
            internal DateTime? LastWriteUTC { get; init; }
            internal DateTime? LastAccessUTC { get; init; }
            internal bool? IsReadOnly { get; init; }
            internal List<string> Warnings { get; init; } = [];
        }

        private sealed class CommitLockEntry

        {
            internal readonly object Gate = new();
            internal int References;
        }

        private static readonly Dictionary<string, CommitLockEntry> CommitLocksByPath = new(
            StringComparer.OrdinalIgnoreCase
        );

        private static readonly Lock CommitLocksGate = new();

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
                    Entry.References == 0
                    && CommitLocksByPath.TryGetValue(FinalPath, out CommitLockEntry? Current)
                    && ReferenceEquals(Current, Entry)
                )

                {
                    _ = CommitLocksByPath.Remove(FinalPath);

                }

            }

        }

        private static string ComputeParamsHash(Request Request, string Mode)

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(
                    Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                );
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(Mode);
            AppendField(Request.Text);
            AppendField(Request.ReplacementText);
            AppendField(Request.SearchText);
            AppendField(Request.Occurrence);
            AppendField(
                Request.OccurrenceIndex?.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            );
            AppendField(Request.InsertPosition);
            AppendField(Request.CaseSensitive ? "1" : "0");
            AppendField(Request.WholeWord ? "1" : "0");
            AppendField(
                Request.LineNumber?.ToString(System.Globalization.CultureInfo.InvariantCulture)
            );
            AppendField(
                Request.StartCharacter?.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            );
            AppendField(
                Request.CharacterLength?.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            );
            AppendField(
                Request.StartByte?.ToString(System.Globalization.CultureInfo.InvariantCulture)
            );
            AppendField(
                Request.ByteLength?.ToString(System.Globalization.CultureInfo.InvariantCulture)
            );
            AppendField(Request.NewBytesHex);
            AppendField(Request.NewBytesBase64);
            AppendField(Request.LineEditsJSON);
            AppendField(Request.OperationsJSON);
            AppendField(Request.PatchText);
            AppendField(
                Request.MaxReplacements?.ToString(
                    System.Globalization.CultureInfo.InvariantCulture
                )
            );
            AppendField(Request.Encoding);
            AppendField(Request.DecodingErrors);
            AppendField(Request.NewlineMode);

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        internal static Result ExecuteUndo(
            string Path,
            string UndoTokenText,
            bool IncludeMetadata,
            ServerSettings Settings
        )

        {
            UndoEditPermissionSettings Permissions =
                Settings.UndoEdit
                ?? throw new EditException(
                    "AccessDenied",
                    "Local configuration is invalid. Undo-Edit refused the request."
                );

            if (!Permissions.AllowMetadata)

            {

                IncludeMetadata = false;

            }

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );
            (string Category, string Message)? TokenError = TokenGuard.VerifyUndo(
                UndoTokenText,
                out string UndoID,
                out string TokenPath,
                out string TokenIdentity,
                out string PreviousSHA256,
                out string ResultSHA256
            );

            if (TokenError != null)
            {

                throw new EditException(TokenError.Value.Category, TokenError.Value.Message);

            }

            if (
                !TokenGuard.TryLoadUndoMaterial(
                    UndoID,
                    out byte[] PreviousBytes,
                    out TokenGuard.UndoMaterialMetadata Metadata
                )
            )
            {

                throw new EditException(
                    "UndoUnavailable",
                    "Undo recovery material is missing or damaged; this modification cannot be undone."
                );

            }

            if (
                !string.Equals(Metadata.Path, TokenPath, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(
                    Metadata.ResultingIdentity,
                    TokenIdentity,
                    StringComparison.OrdinalIgnoreCase
                )
                || !string.Equals(
                    Metadata.PreviousSHA256,
                    PreviousSHA256,
                    StringComparison.OrdinalIgnoreCase
                )
                || !string.Equals(
                    Metadata.ResultSHA256,
                    ResultSHA256,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {

                throw new EditException(
                    "UndoUnavailable",
                    "Undo recovery material does not match the undo token; this modification cannot be undone."
                );

            }

            if (!File.Exists(ResolvedPath))
            {

                throw new EditException(
                    "UndoConflict",
                    "The file no longer exists; undo refused instead of recreating it."
                );

            }

            string FinalPath;
            string CurrentIdentity;
            DateTime CurrentMtime;
            long CurrentSize;
            byte[] CurrentBytes;

            {
                using FileStream StreamObject = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );
                FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                    StreamObject,
                    Permissions.AllowNetworkPaths,
                    Permissions.AllowHiddenOrSystemFiles
                );

                if (!string.Equals(TokenPath, FinalPath, StringComparison.OrdinalIgnoreCase))
                {

                    throw new EditException(
                        "InvalidToken",
                        "Undo token belongs to a different file than the undo target."
                    );

                }

                if (!Permissions.FollowLinks)
                {

                    PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);

                }

                if (Permissions.BlockSensitiveFiles)
                {

                    PolicyGuard.EnsureFileAllowed(FinalPath);

                }

                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "undo",
                        StreamObject,
                        out CurrentIdentity,
                        out CurrentMtime,
                        out int IdentityNativeError
                    )
                )
                {

                    throw CreateIdentityFailure(IdentityNativeError);

                }

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "undo",
                        StreamObject,
                        out CurrentSize,
                        out _,
                        out _,
                        out _,
                        out _,
                        out int MetadataNativeError,
                        out string? MetadataFailureDetail
                    )
                )
                {

                    throw CreateHandleSizeFailure(MetadataNativeError, MetadataFailureDetail);

                }

                if (CurrentSize > AbsoluteMaxEditBytes)
                {

                    throw new EditException(
                        "UndoConflict",
                        $"Current file size {CurrentSize} bytes exceeds the maximum undo-verifiable size of {AbsoluteMaxEditBytes} bytes; undo refused."
                    );

                }

                CurrentBytes = ReadAllBytesBounded(StreamObject, CurrentSize);
                string CurrentHash = Convert.ToHexStringLower(SHA256.HashData(CurrentBytes));

                if (
                    !string.Equals(
                        CurrentIdentity,
                        TokenIdentity,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {

                    throw new EditException(
                        "UndoConflict",
                        "The file at this path is a different file object than the one the undo token was issued for; undo refused."
                    );

                }

                if (
                    !string.Equals(CurrentHash, ResultSHA256, StringComparison.OrdinalIgnoreCase)
                )
                {

                    throw new EditException(
                        "UndoConflict",
                        "The file changed since the edit being undone; undo refused instead of overwriting later changes."
                    );

                }

            }

            CommitResult Commit = CommitAtomic(
                ResolvedPath,
                FinalPath,
                true,
                PreviousBytes,
                PreviousSHA256,
                ResultSHA256,
                CurrentIdentity,
                Permissions
            );
            List<string> UndoWarnings = [];
            UndoWarnings.AddRange(Commit.Warnings);

            bool MtimeRestored = false;
            bool ReadOnlyRestored = false;

            try
            {

                File.SetLastWriteTimeUtc(
                    ResolvedPath,
                    new DateTime(Metadata.PreviousMtimeTicks, DateTimeKind.Utc)
                );
                MtimeRestored = true;

            }
            catch (Exception)
            {

                UndoWarnings.Add("Previous modification time could not be restored.");

            }

            try
            {

                FileAttributes Attributes = File.GetAttributes(ResolvedPath);

                File.SetAttributes(
                    ResolvedPath,
                    Metadata.PreviousIsReadOnly
                        ? Attributes | FileAttributes.ReadOnly
                        : Attributes & ~FileAttributes.ReadOnly
                );
                ReadOnlyRestored = true;

            }
            catch (Exception)
            {

                UndoWarnings.Add("Previous read-only flag could not be restored.");

            }

            TokenGuard.ConsumeUndoNonce(UndoTokenText);
            TokenGuard.DeleteUndoMaterial(UndoID);
            Result UndoResult = new()
            {
                Path = ResolvedPath,
                Mode = "Undo",
                Status = "Committed",
                Committed = true,
                DryRun = false,
                FileSizeBefore = CurrentSize,
                FileSizeAfter = PreviousBytes.Length,
                MatchesFound = 0,
                ReplacementsMade = 1,
                Encoding = Metadata.Encoding,
                HadBOM = Metadata.HadBOM,
                NewlineMode = Metadata.NewlineMode,
                SHA256Before = ResultSHA256,
                SHA256After = PreviousSHA256,
                AtomicReplaceUsed = Commit.AtomicReplaceUsed,
                MetadataPreserved = Commit.MetadataPreserved,
                Warnings = UndoWarnings,
            };

            if (IncludeMetadata)
            {

                UndoResult.CreatedUTC = Commit.CreatedUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                UndoResult.LastModifiedUTC = MtimeRestored
                    ? new DateTime(Metadata.PreviousMtimeTicks, DateTimeKind.Utc).ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                    : Commit.LastWriteUTC?.ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    );
                UndoResult.LastAccessUTC = Commit.LastAccessUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                UndoResult.IsReadOnly = ReadOnlyRestored
                    ? Metadata.PreviousIsReadOnly
                    : Commit.IsReadOnly;

            }

            _ = CurrentMtime;

            UndoResult.Preview = "Undo restored the previous contents.";

            return UndoResult;
        }

        internal static CommitResult CommitAtomic(
            string ResolvedPath,
            string OriginalFinalPath,
            bool FileExists,
            byte[] ProposedBytes,
            string SHA256After,
            string SHA256Before,
            string? OriginalIdentity,
            IPathPermissionSettings Permissions
        )

        {
            string DirectoryPath = Path.GetDirectoryName(ResolvedPath) ?? ".";
            string TemporaryPath = Path.Combine(
                DirectoryPath,
                "."
                    + Path.GetFileName(ResolvedPath)
                    + ".edit-"
                    + Guid.NewGuid().ToString("N")
                    + ".tmp"
            );
            string BackupPath = Path.Combine(
                DirectoryPath,
                "."
                    + Path.GetFileName(ResolvedPath)
                    + ".edit-backup-"
                    + Guid.NewGuid().ToString("N")
                    + ".bak"
            );
            bool ClearedReadOnly = false;
            bool WasReadOnly = false;
            bool PreserveArtifacts = false;
            CommitLockEntry? HeldCommitLockEntry = null;
            bool HeldCommitLockTaken = false;
            bool ReplaceAttempted = false;

            try

            {
                using (FileStream TemporaryStream = new(TemporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))

                {
                    TemporaryStream.Write(ProposedBytes, 0, ProposedBytes.Length);
                    TemporaryStream.Flush(flushToDisk: true);
                }

                string TemporaryHash;

                using (FileStream TemporaryRead = new(TemporaryPath, FileMode.Open, FileAccess.Read, FileShare.Read))

                {
                    TemporaryHash = Convert.ToHexStringLower(SHA256.HashData(TemporaryRead));

                }

                if (!string.Equals(TemporaryHash, SHA256After, StringComparison.Ordinal))

                {
                    throw new EditException(
                        "NativeOperationFailed",
                        "Temporary output verification failed (hash mismatch); the original file was not modified."
                    );

                }

                HeldCommitLockEntry = AcquireCommitLockEntry(OriginalFinalPath);

                Monitor.Enter(HeldCommitLockEntry.Gate);

                HeldCommitLockTaken = true;

                if (FileExists)

                {
                    FileAttributes Attributes = File.GetAttributes(ResolvedPath);

                    WasReadOnly = (Attributes & FileAttributes.ReadOnly) != 0;

                    if (WasReadOnly)

                    {
                        File.SetAttributes(ResolvedPath, Attributes & ~FileAttributes.ReadOnly);

                        ClearedReadOnly = true;

                    }

                    PreserveArtifacts = true;

                    bool Replaced;
                    int ReplaceError;
                    bool RecoveredAsCommitted = false;

                    using (FileStream RecheckStream = OpenDenyWriteReadStream(ResolvedPath))

                    {
                        RecheckOriginalStream(
                            RecheckStream,
                            OriginalFinalPath,
                            SHA256Before,
                            OriginalIdentity,
                            Permissions
                        );

                        ReplaceAttempted = true;
                        Replaced = ReplaceFileW(
                            ToExtendedLengthPath(ResolvedPath),
                            ToExtendedLengthPath(TemporaryPath),
                            ToExtendedLengthPath(BackupPath),
                            0,
                            nint.Zero,
                            nint.Zero
                        );
                        ReplaceError = Replaced ? 0 : Marshal.GetLastWin32Error();

                    }

                    if (!Replaced)

                    {
                        string? TargetHash = TryHashFileIfExists(ResolvedPath);

                        if (
                            string.Equals(TargetHash, SHA256After, StringComparison.Ordinal)
                        )

                        {
                            Replaced = true;
                            RecoveredAsCommitted = true;

                        }
                        else if (
                            string.Equals(TargetHash, SHA256Before, StringComparison.Ordinal)
                        )

                        {
                            PreserveArtifacts = false;

                            throw new EditException(
                                "NativeOperationFailed",
                                $"Atomic replacement failed (Win32 error {ReplaceError}) and the original file was verified unchanged (SHA-256 match). Close handles to the file and retry."
                            );

                        }
                        else

                        {
                            string? BackupHash = TryHashFileIfExists(BackupPath);

                            if (
                                string.Equals(
                                    BackupHash,
                                    SHA256Before,
                                    StringComparison.Ordinal
                                )
                            )

                            {
                                try

                                {
                                    if (File.Exists(ResolvedPath))

                                    {
                                        File.Delete(ResolvedPath);
                                    }

                                    File.Move(BackupPath, ResolvedPath, overwrite: false);

                                    throw new EditException(
                                        "NativeOperationFailed",
                                        $"Atomic replacement failed (Win32 error {ReplaceError}); the original file was restored from the replacement backup and verified unchanged. Close handles to the file and retry."
                                    );

                                }
                                catch (Exception RestoreEx)
                                    when (RestoreEx is not EditException)

                                {
                                    PreserveArtifacts = true;

                                    throw new EditException(
                                        "NativeOperationFailed",
                                        $"Atomic replacement failed (Win32 error {ReplaceError}) and automatic restore from backup also failed ({RestoreEx.Message}). Recovery artifacts preserved at {TemporaryPath} and {BackupPath}; manual recovery is required."
                                    );

                                }

                            }

                            PreserveArtifacts = true;

                            throw new EditException(
                                "NativeOperationFailed",
                                $"Atomic replacement failed (Win32 error {ReplaceError}) and the final state could not be verified (target SHA-256: {TargetHash ?? "<missing>"}). Recovery artifacts preserved at temporary file {TemporaryPath} and backup {BackupPath}; inspect them before retrying. The original may not be intact."
                            );

                        }

                    }

                    _ = RecoveredAsCommitted;

#if DEBUG

                    string? PostVerifySpec = Environment.GetEnvironmentVariable(
                        "OPEN_GATE_EDIT_TEST_FAILURES"
                    )?.Trim();

                    if (string.Equals(PostVerifySpec, "postverify-mismatch", StringComparison.Ordinal))

                    {
                        using FileStream Corrupt = new(
                            ResolvedPath,
                            FileMode.Append,
                            FileAccess.Write,
                            FileShare.None
                        );

                        Corrupt.WriteByte(0xFF);
                        Corrupt.Flush(flushToDisk: true);
                    }
                    else if (
                        string.Equals(
                            PostVerifySpec,
                            "postverify-inaccessible",
                            StringComparison.Ordinal
                        )
                    )

                    {
                        File.Delete(ResolvedPath);
                    }

#endif
                }
                else

                {
                    string RecheckedPath = PathGuard.ResolveAndValidatePath(
                        ResolvedPath,
                        Permissions.FollowLinks,
                        Permissions.AllowNetworkPaths,
                        Permissions.AllowHiddenOrSystemFiles
                    );

                    if (
                        !string.Equals(
                            RecheckedPath,
                            ResolvedPath,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )

                    {

                        throw new EditException(
                            "FileChanged",
                            "The target path changed during the edit; creation was refused. Re-read the file and retry."
                        );

                    }

                    if (Permissions.BlockSensitiveFiles)

                    {

                        PolicyGuard.EnsureFileNameAllowed(RecheckedPath);

                    }

                    if (File.Exists(ResolvedPath))

                    {
                        throw new EditException(
                            "FileChanged",
                            "The target appeared during the edit; creation was refused instead of overwriting it. Re-read the file and retry."
                        );

                    }

                    try

                    {
                        File.Move(TemporaryPath, ResolvedPath, overwrite: false);
                    }
                    catch (IOException)

                    {
                        throw new EditException(
                            "FileChanged",
                            "The target appeared during the edit; creation was refused instead of overwriting it. Re-read the file and retry."
                        );

                    }

                }

                string FinalHash;
                DateTime? CreatedUTC = null;
                DateTime? LastWriteUTC = null;
                DateTime? LastAccessUTC = null;
                bool? FinalIsReadOnly = null;

                try

                {
                    using FileStream FinalStream = PathGuard.OpenReadStream(ResolvedPath, Permissions.FollowLinks);

                    FinalHash = Convert.ToHexStringLower(SHA256.HashData(FinalStream));

                    if (
                        PolicyGuard.TryGetHandleMetadata(
                            "initial",
                            FinalStream,
                            out _,
                            out DateTime? Created,
                            out DateTime? Written,
                            out DateTime? Accessed,
                            out bool? IsReadOnly,
                            out _,
                            out _
                        )
                    )

                    {
                        CreatedUTC = Created;
                        LastWriteUTC = Written;
                        LastAccessUTC = Accessed;
                        FinalIsReadOnly = IsReadOnly;

                    }

                }
                catch (Exception Ex)
                    when (Ex is IOException or UnauthorizedAccessException)

                {
                    throw new EditException(
                        "NativeOperationFailed",
                        "The edit was committed but post-write verification could not read the final file ("
                            + Ex.Message
                            + ")."
                            + (
                                FileExists
                                    ? $" The original backup is preserved at {BackupPath}; inspect and recover manually if needed."
                                    : string.Empty
                            )
                    );

                }

                string PostCommitWarning;

                if (!string.Equals(FinalHash, SHA256After, StringComparison.Ordinal))

                {
                    throw new EditException(
                        "NativeOperationFailed",
                        "The edit was committed but post-write verification failed (expected SHA-256 "
                            + SHA256After
                            + ", found "
                            + FinalHash
                            + "). The file may have been changed concurrently during commit."
                            + (
                                FileExists
                                    ? $" The original backup is preserved at {BackupPath}; restore it manually if needed."
                                    : string.Empty
                            )
                    );

                }

                PreserveArtifacts = false;

                List<string> CommitWarnings = [];
                bool MetadataPreserved = FileExists;

                if (FileExists)

                {
                    PostCommitWarning =
                        "Atomic replacement preserves attributes, ACLs, and creation time (ReplaceFile), but the file receives the replacement file's identity (new file ID).";

                    CommitWarnings.Add(PostCommitWarning);
                }
                else

                {
                    PostCommitWarning =
                        "New file created; it inherits directory ACLs and default timestamps instead of preserving an original file's metadata.";

                    CommitWarnings.Add(PostCommitWarning);

                    MetadataPreserved = false;

                }

                bool RestoredReadOnly = true;

                if (ClearedReadOnly)

                {
                    try

                    {
                        FileAttributes NowAttributes = File.GetAttributes(ResolvedPath);

                        File.SetAttributes(
                            ResolvedPath,
                            NowAttributes | FileAttributes.ReadOnly
                        );

                        FinalIsReadOnly = true;

                    }
                    catch (Exception)

                    {
                        RestoredReadOnly = false;

                        MetadataPreserved = false;

                        CommitWarnings.Add(
                            "The read-only attribute was cleared for replacement but could not be restored."
                        );
                    }

                }

                _ = WasReadOnly;
                _ = RestoredReadOnly;

                return new CommitResult
                {
                    AtomicReplaceUsed = FileExists,
                    MetadataPreserved = MetadataPreserved,
                    CreatedUTC = CreatedUTC,
                    LastWriteUTC = LastWriteUTC,
                    LastAccessUTC = LastAccessUTC,
                    IsReadOnly = FinalIsReadOnly,
                    Warnings = CommitWarnings,
                };

            }
            finally

            {
                if (ClearedReadOnly && WasReadOnly)

                {
                    try

                    {
                        FileAttributes NowAttributes = File.GetAttributes(ResolvedPath);

                        if ((NowAttributes & FileAttributes.ReadOnly) == 0)

                        {
                            File.SetAttributes(
                                ResolvedPath,
                                NowAttributes | FileAttributes.ReadOnly
                            );
                        }

                    }
                    catch (Exception) { }
                }

                if (HeldCommitLockTaken && HeldCommitLockEntry is not null)

                {
                    Monitor.Exit(HeldCommitLockEntry.Gate);
                }

                if (HeldCommitLockEntry is not null)

                {
                    ReleaseCommitLockEntry(OriginalFinalPath, HeldCommitLockEntry);

                    HeldCommitLockEntry = null;

                }

                if (!PreserveArtifacts || !ReplaceAttempted)

                {
                    try

                    {
                        if (File.Exists(TemporaryPath))

                        {
                            File.Delete(TemporaryPath);
                        }

                    }
                    catch (Exception) { }
                    if (!PreserveArtifacts)

                    {
                        try

                        {
                            if (File.Exists(BackupPath))

                            {
                                File.Delete(BackupPath);
                            }

                        }
                        catch (Exception) { }
                    }

                }

            }

        }

        private static FileStream OpenDenyWriteReadStream(string ResolvedPath)

        {
            try

            {
                return new FileStream(
                    ResolvedPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read | FileShare.Delete,
                    4096,
                    FileOptions.SequentialScan
                );

            }
            catch (IOException Ex)

            {
                int Code =
                    (Ex.HResult & -65536) == unchecked((int)0x80070000)
                        ? Ex.HResult & 0xFFFF
                        : 0;

                throw new EditException(
                    "NativeOperationFailed",
                    Code != 0
                        ? $"The target file could not be locked deny-write for the commit recheck (Win32 error {Code}); the original file was not modified. Close handles to the file and retry."
                        : "The target file could not be locked deny-write for the commit recheck; the original file was not modified. Close handles to the file and retry."
                );

            }

        }

        private static string? TryHashFileIfExists(string Path)

        {
            try

            {
                if (!File.Exists(Path))

                {
                    return null;

                }

                using FileStream Stream = new(
                    Path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete
                );

                return Convert.ToHexStringLower(SHA256.HashData(Stream));

            }
            catch (Exception)

            {
                return null;

            }

        }

        private static void RecheckOriginalStream(
            FileStream StreamObject,
            string OriginalFinalPath,
            string SHA256Before,
            string? OriginalIdentity,
            IPathPermissionSettings Permissions
        )

        {
            string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                StreamObject,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (
                !string.IsNullOrEmpty(FinalPath)
                && !string.Equals(
                    FinalPath,
                    OriginalFinalPath,
                    StringComparison.OrdinalIgnoreCase
                )
            )

            {
                throw new EditException(
                    "FileChanged",
                    "The target path now resolves to a different file; nothing was modified. Re-read the file and retry."
                );

            }

            if (OriginalIdentity != null)

            {
                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "initial",
                        StreamObject,
                        out string CurrentIdentity,
                        out _,
                        out int CurrentNativeError
                    )
                )

                {
                    throw CreateIdentityFailure(CurrentNativeError);

                }

                if (
                    !string.Equals(
                        CurrentIdentity,
                        OriginalIdentity,
                        StringComparison.OrdinalIgnoreCase
                    )
                )

                {
                    throw new EditException(
                        "FileChanged",
                        "The target file identity changed during the edit; nothing was modified. Re-read the file and retry."
                    );

                }

            }

            string CurrentHash = Convert.ToHexStringLower(
                SHA256.HashData(StreamObject)
            );

            if (!string.Equals(CurrentHash, SHA256Before, StringComparison.Ordinal))

            {
                throw new EditException(
                    "StaleFingerprint",
                    "The file changed during the edit (its SHA-256 no longer matches the expected original); nothing was modified. Re-read the file and retry."
                );

            }

        }

        private static void EnsureModeAllowed(
            string Mode,
            EditFilePermissionSettings Permissions
        )

        {
            bool Allowed = Mode switch

            {
                "ReplaceFile" => Permissions.AllowReplaceFile,
                "ReplaceText" => Permissions.AllowReplaceText,
                "InsertText" => Permissions.AllowInsertText,
                "Append" or "Prepend" => Permissions.AllowAppendPrepend,
                "DeleteText" => Permissions.AllowDeleteText,
                "EditLines" => Permissions.AllowLineEdits,
                "ReplaceRange" => Permissions.AllowRangeEdits,
                "RegexReplace" => Permissions.AllowRegexEdits,
                "Patch" => Permissions.AllowPatchEdits,
                "MultiOperation" => Permissions.AllowMultiOperation,
                "Bytes" => Permissions.AllowByteEdits,
                _ => throw new EditException(
                    "InvalidParameters",
                    $"Mode '{Mode}' is not supported. Supported modes: {string.Join(", ", SupportedModes)}."
                ),
            };

            if (!Allowed)

            {
                throw new EditException(
                    "AccessDenied",
                    Mode
                        + " edits are disabled by local permissions in Configure Permissions."
                );

            }

        }

        private static void ValidateRequest(Request Request, string Mode)

        {
            int MaxReplacements = Request.MaxReplacements ?? DefaultMaxReplacements;

            if (MaxReplacements is < 1 or > AbsoluteMaxReplacements)

            {
                throw new EditException(
                    "InvalidParameters",
                    $"MaxReplacements must be between 1 and {AbsoluteMaxReplacements}."
                );

            }

            if (
                Request.MaxOutputCharacters.HasValue
                && (
                    Request.MaxOutputCharacters.Value < 1
                    || Request.MaxOutputCharacters.Value > AbsoluteMaxOutputCharacters
                )
            )

            {
                throw new EditException(
                    "InvalidParameters",
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );

            }

            bool HasBytes = Request.NewBytesHex != null || Request.NewBytesBase64 != null;

            if (Request.NewBytesHex != null && Request.NewBytesBase64 != null)

            {
                throw new EditException(
                    "InvalidParameters",
                    "NewBytesHex and NewBytesBase64 are mutually exclusive; provide only one."
                );

            }

            if (HasBytes && Request.Text != null)

            {
                throw new EditException(
                    "InvalidParameters",
                    "Provide either Text or NewBytesHex/NewBytesBase64, not both."
                );

            }

            bool HasEmptyBytesPayload =
                (Request.NewBytesHex != null && string.IsNullOrWhiteSpace(Request.NewBytesHex))
                || (
                    Request.NewBytesBase64 != null
                    && string.IsNullOrWhiteSpace(Request.NewBytesBase64)
                );

            switch (Mode)

            {
                case "ReplaceFile":
                    if (Request.Text == null && !HasBytes)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "ReplaceFile requires Text or NewBytesHex/NewBytesBase64 content."
                        );

                    }

                    break;

                case "Append":
                case "Prepend":
                    if (Request.Text == null && !HasBytes)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            Mode + " requires Text or NewBytesHex/NewBytesBase64 content."
                        );

                    }

                    if (Request.Text != null && Request.Text.Length == 0)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            Mode + " Text must not be empty."
                        );

                    }

                    if (HasEmptyBytesPayload)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            Mode
                                + " requires non-empty NewBytesHex/NewBytesBase64 content (an empty binary payload would be a no-op)."
                        );

                    }

                    break;

                case "Bytes":
                    if (Request.Text != null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "Bytes mode does not accept Text; provide NewBytesHex/NewBytesBase64, or omit Text to delete ByteLength bytes."
                        );

                    }

                    if (Request.StartByte == null || Request.ByteLength == null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "Bytes mode requires StartByte and ByteLength."
                        );

                    }

                    if (Request.StartByte < 0 || Request.ByteLength < 0)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "StartByte and ByteLength must be greater than or equal to 0."
                        );

                    }

                    if (!HasBytes && Request.ByteLength == 0)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "Bytes mode requires NewBytesHex/NewBytesBase64 or a non-zero ByteLength (delete)."
                        );

                    }

                    if (HasEmptyBytesPayload && Request.ByteLength == 0)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "Bytes mode with zero ByteLength requires non-empty NewBytesHex/NewBytesBase64 content; an empty payload would be a no-op."
                        );

                    }

                    break;

                default:
                    break;

            }

        }

        private static byte[] DecodeNewBytes(Request Request)

        {
            if (Request.NewBytesHex != null)

            {
                string Hex = Request.NewBytesHex.Trim();

                return Hex.Length == 0
                    ? []
                    : Hex.Length % 2 != 0 || !Hex.All(Uri.IsHexDigit)
                    ? throw new EditException(
                        "InvalidParameters",
                        "NewBytesHex must be an even-length hexadecimal string."
                    )
                    : Convert.FromHexString(Hex);

            }

            if (Request.NewBytesBase64 != null)

            {
                byte[] Buffer = new byte[(Request.NewBytesBase64.Length * 3 / 4) + 4];

                return !Convert.TryFromBase64String(
                        Request.NewBytesBase64,
                        Buffer,
                        out int Written
                    )
                    ? throw new EditException(
                        "InvalidParameters",
                        "NewBytesBase64 is not valid Base64."
                    )
                    : Buffer[..Written];

            }

            return [];

        }

        private static TextEditOutcome ApplyTextOperation(
            string Text,
            Request Sub,
            string Mode,
            EditFilePermissionSettings Permissions,
            string TargetNewline
        )

        {
            EnsureModeAllowed(Mode, Permissions);
            string Converted(string Value)

            {
                return ConvertNewlines(Value, TargetNewline);

            }

            switch (Mode)

            {
                case "ReplaceText":
                    {
                        RequireSearchText(Sub, Mode);
                        string Replacement = Converted(Sub.ReplacementText ?? string.Empty);
                        List<TextSpan> Matches = FindMatches(Text, Sub, out long TotalMatches);
                        List<TextSpan> Selected = SelectSpans(Matches, TotalMatches, Sub, Mode);
                        List<TextSpan> Spans = [.. Selected.Select(Span => new TextSpan(Span.Start, Span.Length, Replacement))];
                        return OutcomeFromSpans(Text, Spans, TotalMatches);
                    }

                case "DeleteText":
                    {
                        RequireSearchText(Sub, Mode);
                        if (!string.IsNullOrEmpty(Sub.ReplacementText))

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "DeleteText does not accept ReplacementText; use ReplaceText with an empty replacement to delete with replacement semantics."
                            );

                        }

                        if (Sub.Text != null)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "DeleteText does not accept Text."
                            );

                        }

                        List<TextSpan> Matches = FindMatches(Text, Sub, out long TotalMatches);
                        List<TextSpan> Selected = SelectSpans(Matches, TotalMatches, Sub, Mode);
                        List<TextSpan> Spans = [.. Selected.Select(Span => new TextSpan(Span.Start, Span.Length, string.Empty))];
                        return OutcomeFromSpans(Text, Spans, TotalMatches);
                    }

                case "RegexReplace":
                    {
                        RequireSearchText(Sub, Mode);
                        if (Sub.WholeWord)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "WholeWord is not supported with RegexReplace; anchor the pattern explicitly."
                            );

                        }

                        List<TextSpan> Matches = FindRegexMatches(
                            Text,
                            Sub,
                            out List<string> Replacements,
                            out long TotalMatches
                        );
                        List<TextSpan> Selected = SelectSpans(Matches, TotalMatches, Sub, Mode);
                        List<TextSpan> Spans = [];
                        foreach (TextSpan Span in Selected)

                        {
                            int MatchIndex = Matches.IndexOf(Span);

                            Spans.Add(
                                new TextSpan(Span.Start, Span.Length, Converted(Replacements[MatchIndex]))
                            );
                        }

                        return OutcomeFromSpans(Text, Spans, TotalMatches);
                    }

                case "InsertText":
                    {
                        if (string.IsNullOrEmpty(Sub.Text))

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "InsertText requires non-empty Text to insert."
                            );

                        }

                        int Position = ResolveInsertPosition(Text, Sub);
                        TextSpan Span = new(Position, 0, Converted(Sub.Text));
                        return OutcomeFromSpans(Text, [Span], 1);
                    }

                case "Append":
                    {
                        if (string.IsNullOrEmpty(Sub.Text))

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "Append requires non-empty Text."
                            );

                        }

                        TextSpan Span = new(Text.Length, 0, Converted(Sub.Text));
                        return OutcomeFromSpans(Text, [Span], 1);
                    }

                case "Prepend":
                    {
                        if (string.IsNullOrEmpty(Sub.Text))

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "Prepend requires non-empty Text."
                            );

                        }

                        TextSpan Span = new(0, 0, Converted(Sub.Text));
                        return OutcomeFromSpans(Text, [Span], 1);
                    }

                case "ReplaceRange":
                    {
                        if (Sub.StartByte != null || Sub.ByteLength != null)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "ReplaceRange byte coordinates (StartByte/ByteLength) are not supported here; use StartCharacter and CharacterLength."
                            );

                        }

                        if (Sub.StartCharacter == null || Sub.CharacterLength == null)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "ReplaceRange requires StartCharacter and CharacterLength (or StartByte and ByteLength, converted by the caller)."
                            );

                        }

                        long Start = Sub.StartCharacter.Value;
                        long Length = Sub.CharacterLength.Value;
                        if (Start < 0 || Length < 0 || Length > Text.Length - Start)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                $"Character range starting at {Start} with length {Length} is outside the text ({Text.Length} characters)."
                            );

                        }

                        string Replacement = Converted(Sub.Text ?? string.Empty);
                        TextSpan Span = new((int)Start, (int)Length, Replacement);
                        return OutcomeFromSpans(Text, [Span], 1);
                    }

                case "EditLines":
                    {
                        List<TextSpan> Spans = BuildLineEditSpans(Text, Sub, TargetNewline);
                        return OutcomeFromSpans(Text, Spans, Spans.Count);
                    }

                case "Patch":
                    {
                        if (string.IsNullOrEmpty(Sub.PatchText))

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "Patch mode requires PatchText containing a unified diff."
                            );

                        }

                        string NewText = ApplyPatch(
                            Text,
                            Sub.PatchText,
                            TargetNewline,
                            out int PatchBodyLineCount
                        );
                        int PatchLimit = Sub.MaxReplacements ?? DefaultMaxReplacements;

                        if (PatchBodyLineCount > PatchLimit)

                        {

                            throw new EditException(
                                "ReplacementLimitExceeded",
                                $"The edit would apply {PatchBodyLineCount} patch line operations, exceeding MaxReplacements ({PatchLimit}). Nothing was modified."
                            );

                        }

                        bool Changed = NewText != Text;
                        return new TextEditOutcome
                        {
                            NewText = NewText,
                            MatchesFound = 1,
                            ReplacementsMade = Changed ? PatchBodyLineCount : 0,
                            AffectedCharStart = Changed ? 0 : null,
                            AffectedCharEnd = Changed ? Text.Length : null,
                            Spans = Changed ? [new TextSpan(0, Text.Length, NewText)] : [],
                        };
                    }

                case "ReplaceFile":
                    {
                        if (Sub.Text == null)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                "ReplaceFile requires Text (or byte content in single-operation mode)."
                            );

                        }

                        TextSpan Span = new(0, Text.Length, Converted(Sub.Text));
                        return OutcomeFromSpans(Text, [Span], 1);
                    }

                default:
                    throw new EditException(
                        "InvalidParameters",
                        $"Mode '{Mode}' is not a text-editing operation."
                    );

            }

        }

        private static TextEditOutcome ApplyMultiOperation(
            string OriginalText,
            Request Request,
            EditFilePermissionSettings Permissions,
            string TargetNewline,
            byte[] BOMBytes,
            int BOMLength,
            Encoding WriteEncoding,
            string EffectiveName
        )

        {
            List<Request> Operations = ParseOperationsJSON(Request.OperationsJSON);
            string Current = OriginalText;
            long TotalMatches = 0;
            long TotalReplacements = 0;
            int? FirstStart = null;
            int? LastEnd = null;

            foreach (Request Sub in Operations)

            {
                if (Sub.Mode is "MultiOperation" or "ReplaceFile" or "Bytes")

                {
                    throw new EditException(
                        "InvalidParameters",
                        $"OperationsJSON entries cannot use mode {Sub.Mode}; nested multi-operation, whole-file replacement, and byte operations must run as single operations."
                    );

                }

                if (Sub.StartByte != null)

                {
                    ConvertSubOperationByteAnchor(
                        Sub,
                        Current,
                        BOMBytes,
                        BOMLength,
                        WriteEncoding,
                        EffectiveName
                    );

                }

                TextEditOutcome Outcome = ApplyTextOperation(
                    Current,
                    Sub,
                    Sub.Mode,
                    Permissions,
                    TargetNewline
                );

                TotalMatches += Outcome.MatchesFound;
                TotalReplacements += Outcome.ReplacementsMade;

                int TransactionLimit = Request.MaxReplacements ?? DefaultMaxReplacements;

                if (TotalReplacements > TransactionLimit)

                {
                    throw new EditException(
                        "ReplacementLimitExceeded",
                        $"MultiOperation would apply {TotalReplacements} replacements in total, exceeding MaxReplacements ({TransactionLimit}) for the whole transaction. Nothing was modified."
                    );

                }

                if (FirstStart == null && Outcome.AffectedCharStart.HasValue)

                {
                    FirstStart = Outcome.AffectedCharStart;
                    LastEnd = Outcome.AffectedCharEnd;

                }

                Current = Outcome.NewText;

            }

            return new TextEditOutcome
            {
                NewText = Current,
                MatchesFound = TotalMatches,
                ReplacementsMade = TotalReplacements,
                AffectedCharStart = FirstStart,
                AffectedCharEnd = LastEnd,
            };

        }

        private static void ConvertSubOperationByteAnchor(
            Request Sub,
            string CurrentText,
            byte[] BOMBytes,
            int BOMLength,
            Encoding WriteEncoding,
            string EffectiveName
        )

        {
            if (Sub.Mode == "InsertText" && Sub.StartCharacter != null)

            {
                throw new EditException(
                    "InvalidParameters",
                    "InsertText accepts either StartByte or StartCharacter as its position anchor, not both."
                );

            }

            if (
                Sub.Mode == "ReplaceRange"
                && (Sub.StartCharacter != null || Sub.CharacterLength != null)
            )

            {
                throw new EditException(
                    "InvalidParameters",
                    "ReplaceRange accepts either byte coordinates (StartByte and ByteLength) or character coordinates (StartCharacter and CharacterLength), not both."
                );

            }

            if (Sub.Mode is not ("InsertText" or "ReplaceRange"))

            {
                return;

            }

            Encoding StrictEncoding = CreateDecodingEncoding(EffectiveName, Strict: true);
            byte[] CurrentBytes = ConcatBytes(
                BOMBytes,
                EncodeStrict(CurrentText, WriteEncoding, EffectiveName)
            );
            long ByteOffset = Sub.StartByte!.Value;
            int CharPosition = ByteOffsetToCharPosition(
                CurrentBytes,
                BOMLength,
                StrictEncoding,
                ByteOffset,
                EffectiveName
            );

            if (Sub.Mode == "ReplaceRange")

            {
                if (Sub.ByteLength == null)

                {
                    throw new EditException(
                        "InvalidParameters",
                        "ReplaceRange with StartByte requires ByteLength."
                    );

                }

                if (
                    Sub.ByteLength.Value < 0
                    || Sub.ByteLength.Value > CurrentBytes.Length - ByteOffset
                )

                {

                    throw new EditException(
                        "InvalidParameters",
                        $"Byte range starting at {ByteOffset} with length {Sub.ByteLength.Value} is outside the current text ({CurrentBytes.Length} bytes)."
                    );

                }

                int CharEnd = ByteOffsetToCharPosition(
                    CurrentBytes,
                    BOMLength,
                    StrictEncoding,
                    ByteOffset + Sub.ByteLength.Value,
                    EffectiveName
                );

                Sub.StartCharacter = CharPosition;
                Sub.CharacterLength = CharEnd - CharPosition;

            }
            else

            {
                Sub.StartCharacter = CharPosition;

            }

            Sub.StartByte = null;
            Sub.ByteLength = null;

        }

        private static List<Request> ParseOperationsJSON(string? OperationsJSON)

        {
            if (string.IsNullOrWhiteSpace(OperationsJSON))

            {
                throw new EditException(
                    "InvalidParameters",
                    "MultiOperation mode requires OperationsJSON containing a JSON array of operations."
                );

            }

            JsonDocument Document;

            try

            {
                Document = JsonDocument.Parse(OperationsJSON);

            }
            catch (JsonException Ex)

            {
                throw new EditException(
                    "InvalidParameters",
                    "OperationsJSON is not valid JSON: " + Ex.Message
                );

            }

            using (Document)

            {
                if (Document.RootElement.ValueKind != JsonValueKind.Array)

                {
                    throw new EditException(
                        "InvalidParameters",
                        "OperationsJSON must be a JSON array of operation objects."
                    );

                }

                List<Request> Operations = [];
                int Index = 0;

                foreach (JsonElement Element in Document.RootElement.EnumerateArray())

                {
                    if (Element.ValueKind != JsonValueKind.Object)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"OperationsJSON[{Index}] must be an object."
                        );

                    }

                    Request Sub = new();

                    Sub.Mode = NormalizeValue(
                        GetOptionalString(Element, "mode", Index),
                        "ReplaceText"
                    );
                    Sub.Text = GetOptionalString(Element, "text", Index);
                    Sub.ReplacementText = GetOptionalString(
                        Element,
                        "replacementText",
                        Index
                    );
                    Sub.SearchText = GetOptionalString(Element, "searchText", Index);
                    Sub.Occurrence = GetOptionalString(Element, "occurrence", Index) ?? "Single";
                    Sub.CaseSensitive = GetOptionalBool(Element, "caseSensitive", Index) ?? false;
                    Sub.WholeWord = GetOptionalBool(Element, "wholeWord", Index) ?? false;
                    Sub.DryRun = true;
                    Sub.OccurrenceIndex = GetOptionalInt32(Element, "occurrenceIndex", Index);
                    Sub.LineNumber = GetOptionalInt32(Element, "lineNumber", Index);
                    Sub.StartCharacter = GetOptionalInt64(Element, "startCharacter", Index);
                    Sub.CharacterLength = GetOptionalInt64(Element, "characterLength", Index);
                    Sub.StartByte = GetOptionalInt64(Element, "startByte", Index);
                    Sub.ByteLength = GetOptionalInt64(Element, "byteLength", Index);
                    Sub.LineEditsJSON = GetOptionalString(Element, "lineEditsJson", Index);
                    Sub.PatchText = GetOptionalString(Element, "patchText", Index);
                    Sub.MaxReplacements = GetOptionalInt32(Element, "maxReplacements", Index);
                    Sub.InsertPosition = GetOptionalString(Element, "insertPosition", Index) ?? "After";

                    if (GetOptionalString(Element, "newBytesHex", Index) != null || GetOptionalString(Element, "newBytesBase64", Index) != null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"OperationsJSON[{Index}] byte content is not supported inside MultiOperation; use Bytes mode as a single operation."
                        );

                    }

                    Operations.Add(Sub);

                    Index++;

                }

                return Operations.Count == 0
                    ? throw new EditException(
                        "InvalidParameters",
                        "OperationsJSON must contain at least one operation."
                    )
                    : Operations.Count > AbsoluteMaxOperations
                    ? throw new EditException(
                        "InvalidParameters",
                        $"OperationsJSON contains {Operations.Count} operations, exceeding the maximum of {AbsoluteMaxOperations} per transaction."
                    )
                    : Operations;

            }

        }

        private static string? GetOptionalString(JsonElement Element, string Name, int Index)

        {
            return !Element.TryGetProperty(Name, out JsonElement Value)
                ? null
                : Value.ValueKind == JsonValueKind.Null
                ? null
                : Value.ValueKind != JsonValueKind.String
                ? throw new EditException(
                    "InvalidParameters",
                    $"OperationsJSON[{Index}].{Name} must be a string."
                )
                : Value.GetString();

        }

        private static bool? GetOptionalBool(JsonElement Element, string Name, int Index)

        {
            return !Element.TryGetProperty(Name, out JsonElement Value)
                ? null
                : Value.ValueKind is JsonValueKind.True || (Value.ValueKind is JsonValueKind.False
                ? false
                : throw new EditException(
                "InvalidParameters",
                $"OperationsJSON[{Index}].{Name} must be a boolean."
            ));

        }

        private static int? GetOptionalInt32(JsonElement Element, string Name, int Index)

        {
            return !Element.TryGetProperty(Name, out JsonElement Value)
                ? null
                : Value.ValueKind != JsonValueKind.Number || !Value.TryGetInt32(out int Result)
                ? throw new EditException(
                    "InvalidParameters",
                    $"OperationsJSON[{Index}].{Name} must be an integer in Int32 range."
                )
                : Result;

        }

        private static long? GetOptionalInt64(JsonElement Element, string Name, int Index)

        {
            return !Element.TryGetProperty(Name, out JsonElement Value)
                ? null
                : Value.ValueKind != JsonValueKind.Number || !Value.TryGetInt64(out long Result)
                ? throw new EditException(
                    "InvalidParameters",
                    $"OperationsJSON[{Index}].{Name} must be an integer."
                )
                : Result;

        }

        private static void RequireSearchText(Request Sub, string Mode)

        {
            if (string.IsNullOrEmpty(Sub.SearchText))

            {
                throw new EditException(
                    "InvalidParameters",
                    Mode + " requires non-empty SearchText."
                );

            }

        }

        private static List<TextSpan> FindMatches(
            string Text,
            Request Sub,
            out long TotalMatches
        )

        {
            if (string.IsNullOrEmpty(Sub.SearchText))

            {

                throw new EditException(
                    "InvalidParameters",
                    "SearchText must be non-empty."
                );

            }

            List<TextSpan> Matches = [];
            string Occurrence = NormalizeValue(Sub.Occurrence, "Single");
            int StoredCap = StoredAllCap(Sub);

            TotalMatches = 0;

            if (Sub.WholeWord)

            {
                Regex WholeWord = new(
                    "(?<!\\w)" + Regex.Escape(Sub.SearchText!) + "(?!\\w)",
                    Sub.CaseSensitive
                        ? RegexOptions.None
                        : RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                    TimeSpan.FromSeconds(2L)
                );

                try

                {
                    foreach (Match Match in WholeWord.Matches(Text))

                    {
                        long MatchIndex = TotalMatches++;

                        if (
                            Occurrence != "Last"
                            && !ShouldStoreMatch(Occurrence, MatchIndex, Sub, StoredCap)
                        )

                        {
                            continue;

                        }

                        TextSpan Span = new(Match.Index, Match.Length, string.Empty);

                        if (Occurrence == "Last" && Matches.Count > 0)

                        {
                            Matches[0] = Span;

                        }
                        else

                        {
                            Matches.Add(Span);

                        }

                    }

                }
                catch (RegexMatchTimeoutException)

                {

                    throw new EditException(
                        "Timeout",
                        "The search pattern took too long to evaluate."
                    );

                }

                return Matches;

            }

            StringComparison Comparison = Sub.CaseSensitive
                ? StringComparison.Ordinal
                : StringComparison.OrdinalIgnoreCase;
            int Position = 0;

            while (Position <= Text.Length - Sub.SearchText!.Length)

            {
                int Found = Text.IndexOf(Sub.SearchText, Position, Comparison);

                if (Found < 0)

                {
                    break;

                }

                long MatchIndex = TotalMatches++;

                if (
                    Occurrence == "Last"
                    || ShouldStoreMatch(Occurrence, MatchIndex, Sub, StoredCap)
                )

                {
                    TextSpan Span = new(Found, Sub.SearchText.Length, string.Empty);

                    if (Occurrence == "Last" && Matches.Count > 0)

                    {
                        Matches[0] = Span;

                    }
                    else

                    {
                        Matches.Add(Span);

                    }

                }

                Position = Found + Sub.SearchText.Length;

            }

            return Matches;

        }

        private static int StoredAllCap(Request Sub)

        {
            int MaxReplacements = Sub.MaxReplacements ?? DefaultMaxReplacements;

            return Math.Clamp(MaxReplacements, 0, AbsoluteMaxReplacements) + 1;

        }

        private static bool ShouldStoreMatch(
            string Occurrence,
            long MatchIndex,
            Request Sub,
            int StoredAllCap
        )

        {
            return Occurrence switch
            {
                "Single" => MatchIndex < 2,
                "First" => MatchIndex == 0,
                "Last" => true,
                "Nth" =>
                    Sub.OccurrenceIndex is >= 1
                    && MatchIndex == Sub.OccurrenceIndex.Value - 1,
                "All" => MatchIndex < StoredAllCap,
                _ => MatchIndex < 2,
            };

        }

        private static List<TextSpan> FindRegexMatches(
            string Text,
            Request Sub,
            out List<string> Replacements,
            out long TotalMatches
        )

        {
            Regex Pattern = new(
                Sub.SearchText!,
                Sub.CaseSensitive
                    ? RegexOptions.None
                    : RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                TimeSpan.FromSeconds(2L)
            );
            List<TextSpan> Matches = [];
            string Occurrence = NormalizeValue(Sub.Occurrence, "Single");
            int StoredCap = StoredAllCap(Sub);

            Replacements = [];
            TotalMatches = 0;

            try

            {
                foreach (Match Match in Pattern.Matches(Text))

                {
                    long MatchIndex = TotalMatches++;

                    if (
                        Occurrence != "Last"
                        && !ShouldStoreMatch(Occurrence, MatchIndex, Sub, StoredCap)
                    )

                    {
                        continue;

                    }

                    string ReplacementResult;

                    try

                    {

                        ReplacementResult = Match.Result(Sub.ReplacementText ?? string.Empty);

                    }
                    catch (ArgumentException Ex)

                    {

                        throw new EditException(
                            "InvalidParameters",
                            "ReplacementText is not a valid regex replacement: " + Ex.Message
                        );

                    }

                    TextSpan Span = new(Match.Index, Match.Length, string.Empty);

                    if (Occurrence == "Last" && Matches.Count > 0)

                    {
                        Matches[0] = Span;
                        Replacements[0] = ReplacementResult;

                    }
                    else

                    {
                        Matches.Add(Span);
                        Replacements.Add(ReplacementResult);

                    }

                }

            }
            catch (RegexMatchTimeoutException)

            {

                throw new EditException(
                    "Timeout",
                    "The regular expression took too long to evaluate."
                );

            }

            return Matches;

        }

        private static List<TextSpan> SelectSpans(
            List<TextSpan> Matches,
            long TotalMatches,
            Request Sub,
            string Mode
        )

        {
            string Occurrence = NormalizeValue(Sub.Occurrence, "Single");
            List<TextSpan> Selected;

            switch (Occurrence)

            {
                case "Single":
                    if (TotalMatches == 0)

                    {
                        throw new EditException(
                            "NoMatches",
                            "No matches found for the search text. Nothing was modified."
                        );

                    }

                    if (TotalMatches > 1)

                    {
                        throw new EditException(
                            "AmbiguousMatch",
                            $"The search text matched {TotalMatches} times; refine it or set Occurrence to First, Last, Nth, or All. Nothing was modified."
                        );

                    }

                    Selected = Matches;

                    break;

                case "First":
                    if (TotalMatches == 0)

                    {
                        throw new EditException(
                            "NoMatches",
                            "No matches found for the search text. Nothing was modified."
                        );

                    }

                    Selected = [Matches[0]];

                    break;

                case "Last":
                    if (TotalMatches == 0)

                    {
                        throw new EditException(
                            "NoMatches",
                            "No matches found for the search text. Nothing was modified."
                        );

                    }

                    Selected = [Matches[^1]];

                    break;

                case "Nth":
                    if (Sub.OccurrenceIndex is null or < 1)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            "Occurrence = Nth requires OccurrenceIndex >= 1."
                        );

                    }

                    if (Sub.OccurrenceIndex.Value > TotalMatches)

                    {
                        throw new EditException(
                            "NoMatches",
                            $"OccurrenceIndex {Sub.OccurrenceIndex.Value} is beyond the {TotalMatches} match(es) found. Nothing was modified."
                        );

                    }

                    Selected = Matches;

                    break;

                case "All":
                    if (TotalMatches == 0)

                    {
                        throw new EditException(
                            "NoMatches",
                            "No matches found for the search text. Nothing was modified."
                        );

                    }

                    Selected = Matches;

                    break;

                default:
                    throw new EditException(
                        "InvalidParameters",
                        $"Occurrence '{Sub.Occurrence}' is not supported. Supported values: Single, First, Last, All, Nth."
                    );

            }

            int MaxReplacements = Sub.MaxReplacements ?? DefaultMaxReplacements;

            if (
                Selected.Count > MaxReplacements
                || (Occurrence == "All" && TotalMatches > Selected.Count)
            )

            {
                throw new EditException(
                    "ReplacementLimitExceeded",
                    $"The edit would replace {TotalMatches} occurrences, exceeding MaxReplacements ({MaxReplacements}). Nothing was modified."
                );

            }

            _ = Mode;

            return Selected;

        }

        private static int ResolveInsertPosition(string Text, Request Sub)

        {
            int Anchors =
                (Sub.SearchText != null ? 1 : 0)
                + (Sub.LineNumber != null ? 1 : 0)
                + (Sub.StartCharacter != null ? 1 : 0)
                + (Sub.StartByte != null ? 1 : 0);

            if (Anchors != 1)

            {
                throw new EditException(
                    "InvalidParameters",
                    "InsertText requires exactly one anchor: SearchText (with InsertPosition Before/After), LineNumber, StartCharacter, or StartByte."
                );

            }

            if (Sub.SearchText != null)

            {
                if (Sub.SearchText.Length == 0)

                {

                    throw new EditException(
                        "InvalidParameters",
                        "InsertText requires non-empty SearchText."
                    );

                }

                string InsertPosition = NormalizeValue(Sub.InsertPosition, "After");

                if (InsertPosition is not ("Before" or "After"))

                {
                    throw new EditException(
                        "InvalidParameters",
                        "InsertPosition must be Before or After."
                    );

                }

                if (
                    string.Equals(
                        NormalizeValue(Sub.Occurrence, "Single"),
                        "All",
                        StringComparison.OrdinalIgnoreCase
                    )
                )

                {
                    throw new EditException(
                        "InvalidParameters",
                        "Occurrence = All cannot be used with an InsertText anchor; choose a single occurrence."
                    );

                }

                List<TextSpan> Matches = FindMatches(Text, Sub, out long TotalMatches);
                List<TextSpan> Selected = SelectSpans(Matches, TotalMatches, Sub, "InsertText");
                TextSpan Match = Selected[0];

                return InsertPosition == "Before" ? Match.Start : Match.Start + Match.Length;

            }

            if (Sub.LineNumber != null)

            {
                List<TextLine> Lines = SplitLines(Text);
                int LineNumber = Sub.LineNumber.Value;

                return LineNumber < 1 || LineNumber > Lines.Count + 1
                    ? throw new EditException(
                        "InvalidParameters",
                        $"LineNumber must be between 1 and {Lines.Count + 1} for this file."
                    )
                    : LineNumber <= Lines.Count ? Lines[LineNumber - 1].StartChar : Text.Length;

            }

            if (Sub.StartCharacter != null)

            {
                long Position = Sub.StartCharacter.Value;

                return Position < 0 || Position > Text.Length
                    ? throw new EditException(
                        "InvalidParameters",
                        $"StartCharacter must be between 0 and {Text.Length} for this file."
                    )
                    : (int)Position;

            }

            throw new EditException(
                "InvalidParameters",
                "InsertText StartByte must be resolved to a character position by the caller."
            );

        }

        private static TextEditOutcome OutcomeFromSpans(
            string Text,
            List<TextSpan> Spans,
            long MatchesFound
        )

        {
            List<TextSpan> Ordered = [.. Spans.OrderBy(Span => Span.Start)];

            ValidateSpansNonOverlapping(Ordered);

            string NewText = ApplySpansToText(Text, Ordered);
            int? StartChar = null;
            int? EndChar = null;

            if (Ordered.Count > 0)

            {
                StartChar = Ordered[0].Start;
                EndChar = Ordered[^1].Start + Ordered[^1].Length;

            }

            return new TextEditOutcome
            {
                NewText = NewText,
                MatchesFound = MatchesFound,
                ReplacementsMade = Ordered.Count,
                AffectedCharStart = StartChar,
                AffectedCharEnd = EndChar,
                Spans = Ordered,
            };

        }

        private static void ValidateSpansNonOverlapping(List<TextSpan> Ordered)

        {
            for (int Index = 1; Index < Ordered.Count; Index++)

            {
                TextSpan Previous = Ordered[Index - 1];
                TextSpan Current = Ordered[Index];
                int PreviousEnd = Previous.Start + Previous.Length;
                bool SameStartAmbiguous =
                    Current.Start == Previous.Start
                    && (Previous.Length > 0 || Current.Length > 0);

                if (Current.Start < PreviousEnd || SameStartAmbiguous)

                {
                    throw new EditException(
                        "AmbiguousMatch",
                        "The edit spans overlap or share an ambiguous position; nothing was modified."
                    );

                }

            }

        }

        private static string ApplySpansToText(string Text, List<TextSpan> Ordered)

        {
            StringBuilder Builder = new();
            int Position = 0;

            foreach (TextSpan Span in Ordered)

            {
                _ = Builder.Append(Text.AsSpan(Position, Span.Start - Position));
                _ = Builder.Append(Span.Replacement);
                Position = Span.Start + Span.Length;

            }

            _ = Builder.Append(Text.AsSpan(Position));

            return Builder.ToString();

        }

        private static List<TextLine> SplitLines(string Text)

        {
            List<TextLine> Lines = [];
            int Index = 0;

            while (Index < Text.Length)

            {
                int Start = Index;

                while (
                    Index < Text.Length
                    && Text[Index] is not ('\n' or '\r')
                )

                {
                    Index++;

                }

                string Content = Text[Start..Index];
                string Terminator = string.Empty;

                if (Index < Text.Length)

                {
                    if (
                        Text[Index] == '\r'
                        && Index + 1 < Text.Length
                        && Text[Index + 1] == '\n'
                    )

                    {
                        Terminator = "\r\n";
                        Index += 2;

                    }
                    else

                    {
                        Terminator = Text[Index].ToString();

                        Index++;

                    }

                }

                Lines.Add(
                    new TextLine
                    {
                        Content = Content,
                        Terminator = Terminator,
                        StartChar = Start,
                    }

                );
            }

            return Lines;

        }

        private static int LineOfChar(List<TextLine> Lines, string Text, int CharPosition)

        {
            if (Lines.Count == 0)

            {
                return 1;

            }

            if (CharPosition >= Text.Length)

            {
                return Text.Length > 0
                    && (Text[^1] is '\n' or '\r')
                    ? Lines.Count + 1
                    : Lines.Count;

            }

            for (int Index = 0; Index < Lines.Count; Index++)

            {
                int LineEnd =
                    Lines[Index].StartChar + Lines[Index].Content.Length + Lines[Index].Terminator.Length;

                if (CharPosition < LineEnd || Index == Lines.Count - 1)

                {
                    return Index + 1;

                }

            }

            return Lines.Count;

        }

        private static List<TextSpan> BuildLineEditSpans(
            string Text,
            Request Sub,
            string TargetNewline
        )

        {
            List<LineEdit> Edits = ParseLineEdits(Sub.LineEditsJSON);
            List<TextLine> Lines = SplitLines(Text);

            string EffectiveTerminator =
                TargetNewline.Length > 0
                    ? TargetNewline
                    : DetectNewlineKind(Text) switch

                    {
                        "CRLF" => "\r\n",
                        "CR" => "\r",
                        _ => "\n",
                    };

            string TerminateIfNeeded(string Value, bool MoreFollows)

            {
                return !MoreFollows
                    || Value.Length == 0
                    || Value[^1] is '\n' or '\r'
                    ? Value
                    : Value + EffectiveTerminator;

            }

            List<TextSpan> Spans = [];

            foreach (LineEdit Edit in Edits)

            {
                string ConvertedText = ConvertNewlines(Edit.Text ?? string.Empty, TargetNewline);

                switch (Edit.Action)

                {
                    case "replace":
                        ValidateLineRange(Edit, Lines.Count);

                        int ReplaceEnd = LineRangeEndChar(Lines, Text, Edit.EndLine);

                        Spans.Add(
                            new TextSpan(
                                Lines[Edit.StartLine - 1].StartChar,
                                ReplaceEnd - Lines[Edit.StartLine - 1].StartChar,
                                TerminateIfNeeded(
                                    ConvertedText,
                                    ReplaceEnd < Text.Length
                                        || (Text.Length > 0 && Text[^1] is '\n' or '\r')
                                )
                            )
                        );

                        break;

                    case "delete":
                        ValidateLineRange(Edit, Lines.Count);

                        Spans.Add(
                            new TextSpan(
                                Lines[Edit.StartLine - 1].StartChar,
                                LineRangeEndChar(Lines, Text, Edit.EndLine)
                                    - Lines[Edit.StartLine - 1].StartChar,
                                string.Empty
                            )
                        );

                        break;

                    case "insert":
                        if (Edit.StartLine < 1 || Edit.StartLine > Lines.Count + 1)

                        {
                            throw new EditException(
                                "InvalidParameters",
                                $"LineEditsJSON insert startLine must be between 1 and {Lines.Count + 1}."
                            );

                        }

                        int InsertAt =
                            Edit.StartLine <= Lines.Count
                                ? Lines[Edit.StartLine - 1].StartChar
                                : Text.Length;

                        string InsertTextValue = ConvertedText;

                        if (
                            InsertAt >= Text.Length
                            && Text.Length > 0
                            && Text[^1] is not ('\n' or '\r')
                        )

                        {
                            InsertTextValue = EffectiveTerminator + ConvertedText;

                        }

                        Spans.Add(
                            new TextSpan(
                                InsertAt,
                                0,
                                TerminateIfNeeded(InsertTextValue, InsertAt < Text.Length)
                            )
                        );

                        break;

                    case "append":
                        string AppendTextValue = ConvertedText;

                        if (Text.Length > 0 && Text[^1] is not ('\n' or '\r'))

                        {
                            AppendTextValue = EffectiveTerminator + ConvertedText;

                        }

                        Spans.Add(new TextSpan(Text.Length, 0, AppendTextValue));

                        break;

                    case "prepend":
                        Spans.Add(
                            new TextSpan(0, 0, TerminateIfNeeded(ConvertedText, Text.Length > 0))
                        );

                        break;

                    default:
                        break;

                }

            }

            return Spans.Count > (Sub.MaxReplacements ?? DefaultMaxReplacements)
                ? throw new EditException(
                    "ReplacementLimitExceeded",
                    $"The edit would apply {Spans.Count} line operations, exceeding MaxReplacements ({Sub.MaxReplacements ?? DefaultMaxReplacements}). Nothing was modified."
                )
                : Spans;

        }

        private static int LineRangeEndChar(List<TextLine> Lines, string Text, int EndLineInclusive)

        {
            return EndLineInclusive < Lines.Count
                ? Lines[EndLineInclusive].StartChar
                : Text.Length;

        }

        private static void ValidateLineRange(LineEdit Edit, int LineCount)

        {
            if (
                Edit.StartLine < 1
                || Edit.EndLine < Edit.StartLine
                || Edit.EndLine > LineCount
            )

            {
                throw new EditException(
                    "InvalidParameters",
                    $"LineEditsJSON {Edit.Action} range [{Edit.StartLine}, {Edit.EndLine}] is outside the file (1..{LineCount})."
                );

            }

        }

        private sealed class LineEdit

        {
            internal required string Action { get; init; }
            internal int StartLine { get; init; }
            internal int EndLine { get; init; }
            internal string? Text { get; init; }
        }

        private static List<LineEdit> ParseLineEdits(string? LineEditsJSON)

        {
            if (string.IsNullOrWhiteSpace(LineEditsJSON))

            {
                throw new EditException(
                    "InvalidParameters",
                    "EditLines mode requires LineEditsJSON containing a JSON array of line edits."
                );

            }

            JsonDocument Document;

            try

            {
                Document = JsonDocument.Parse(LineEditsJSON);

            }
            catch (JsonException Ex)

            {
                throw new EditException(
                    "InvalidParameters",
                    "LineEditsJSON is not valid JSON: " + Ex.Message
                );

            }

            using (Document)

            {
                if (Document.RootElement.ValueKind != JsonValueKind.Array)

                {
                    throw new EditException(
                        "InvalidParameters",
                        "LineEditsJSON must be a JSON array of edit objects."
                    );

                }

                List<LineEdit> Edits = [];
                int Index = 0;

                foreach (JsonElement Element in Document.RootElement.EnumerateArray())

                {
                    if (Element.ValueKind != JsonValueKind.Object)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] must be an object."
                        );

                    }

                    string Action =
                        NormalizeValue(GetOptionalString(Element, "action", Index), "replace")
                            .ToLowerInvariant();

                    if (Action is not ("replace" or "insert" or "delete" or "append" or "prepend"))

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}].action '{Action}' is not supported. Supported values: replace, insert, delete, append, prepend."
                        );

                    }

                    int? StartLine = GetOptionalInt32(Element, "startLine", Index);
                    int? EndLineValue = GetOptionalInt32(Element, "endLine", Index);
                    string? EditText = GetOptionalString(Element, "text", Index);
                    bool IsAppendPrepend = Action is "append" or "prepend";

                    if (IsAppendPrepend && (StartLine != null || EndLineValue != null))

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] {Action} does not accept startLine/endLine."
                        );

                    }

                    if (!IsAppendPrepend && StartLine == null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] {Action} requires startLine."
                        );

                    }

                    if (Action == "replace" && EditText == null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] replace requires text."
                        );

                    }

                    if (Action == "insert" && EditText == null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] insert requires text."
                        );

                    }

                    if (IsAppendPrepend && EditText == null)

                    {
                        throw new EditException(
                            "InvalidParameters",
                            $"LineEditsJSON[{Index}] {Action} requires text."
                        );

                    }

                    Edits.Add(
                        new LineEdit
                        {
                            Action = Action,
                            StartLine = StartLine ?? 0,
                            EndLine = EndLineValue ?? StartLine ?? 0,
                            Text = EditText,
                        }

                    );

                    Index++;
                }

                return Edits.Count == 0
                    ? throw new EditException(
                        "InvalidParameters",
                        "LineEditsJSON must contain at least one edit."
                    )
                    : Edits;

            }

        }

        private const string NoNewlineMarker = "\\ No newline at end of file";
        private static string ApplyPatch(
            string Text,
            string PatchText,
            string TargetNewline,
            out int BodyLineCount
        )

        {
            List<TextLine> Lines = SplitLines(Text);
            string NormalizedPatch = PatchText.Replace("\r\n", "\n").Replace("\r", "\n");
            string[] PatchLines = NormalizedPatch.Split('\n');
            StringBuilder Output = new();
            int ConsumedUpTo = 0;
            int Delta = 0;
            int HunkNumber = 0;
            int PatchIndex = 0;
            BodyLineCount = 0;
            string AddedLineTerminator =
                TargetNewline.Length > 0
                    ? TargetNewline
                    : DetectNewlineKind(Text) switch

                    {
                        "CRLF" => "\r\n",
                        "CR" => "\r",
                        _ => "\n",
                    };

            while (PatchIndex < PatchLines.Length)

            {
                string RawLine = PatchLines[PatchIndex];

                if (RawLine.Length == 0 && PatchIndex == PatchLines.Length - 1)

                {
                    break;

                }

                if (!RawLine.StartsWith("@@", StringComparison.Ordinal))

                {
                    if (HunkNumber == 0)

                    {
                        PatchIndex++;

                        continue;

                    }

                    throw InvalidPatch(
                        $"Patch line {PatchIndex + 1} is not a hunk header."
                    );

                }

                HunkNumber++;

                (int OldStart, int OldCount, int NewStart, int NewCount) = ParseHunkHeader(
                    RawLine,
                    HunkNumber
                );

                PatchIndex++;

                int HunkLineIndex = OldCount == 0 ? OldStart : OldStart - 1;

                if (HunkLineIndex < ConsumedUpTo || HunkLineIndex > Lines.Count)

                {
                    throw InvalidPatch(
                        $"Hunk {HunkNumber} position {OldStart} overlaps earlier hunks or is outside the file."
                    );

                }

                int ExpectedNewStart =
                    NewCount == 0
                        ? HunkLineIndex + Delta
                        : HunkLineIndex + Delta + 1;

                if (NewStart != ExpectedNewStart)

                {
                    throw InvalidPatch(
                        $"Hunk {HunkNumber}: new-file start position {NewStart} does not match expected {ExpectedNewStart}."
                    );

                }

                for (int CopyIndex = ConsumedUpTo; CopyIndex < HunkLineIndex; CopyIndex++)

                {
                    _ = Output.Append(Lines[CopyIndex].Content);
                    _ = Output.Append(Lines[CopyIndex].Terminator);

                }

                int Cursor = HunkLineIndex;
                int OldConsumed = 0;
                int NewProduced = 0;
                bool LastBodyWasContextOrDelete = false;
                bool LastBodyWasDelete = false;
                bool LastBodyWasAdd = false;
                bool PendingNoNewline = false;
                bool AddedLineNoNewline = false;

                while (OldConsumed < OldCount || NewProduced < NewCount)

                {
                    if (PatchIndex >= PatchLines.Length)

                    {
                        throw InvalidPatch($"Hunk {HunkNumber} is truncated.");

                    }

                    string BodyLine = PatchLines[PatchIndex++];

                    if (BodyLine.Length > 0 && BodyLine[0] == '\\')

                    {
                        if (BodyLine != NoNewlineMarker)

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber} has malformed no-newline marker '{BodyLine}'."
                            );

                        }

                        if (PendingNoNewline)

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber} has consecutive no-newline markers."
                            );

                        }

                        PendingNoNewline = true;

                        continue;

                    }

                    char Kind = BodyLine.Length == 0 ? ' ' : BodyLine[0];
                    string Content = BodyLine.Length == 0 ? string.Empty : BodyLine[1..];

                    if (PendingNoNewline)

                    {
                        if (LastBodyWasDelete)

                        {
                            if (Cursor == 0 || Lines[Cursor - 1].Terminator.Length != 0)

                            {
                                throw InvalidPatch(
                                    $"Hunk {HunkNumber}: no-newline marker does not match the original line terminator."
                                );

                            }

                        }
                        else if (LastBodyWasContextOrDelete)

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker after a context line is followed by more body lines."
                            );

                        }
                        else if (LastBodyWasAdd)

                        {
                            if (Kind is ' ' or '+')

                            {
                                throw InvalidPatch(
                                    $"Hunk {HunkNumber}: no-newline marker after an added line is followed by another line."
                                );

                            }

                            if (
                                AddedLineTerminator.Length > 0
                                && Output.Length >= AddedLineTerminator.Length
                                && Output.ToString(
                                    Output.Length - AddedLineTerminator.Length,
                                    AddedLineTerminator.Length
                                )
                                    == AddedLineTerminator
                            )

                            {
                                Output.Length -= AddedLineTerminator.Length;

                            }

                            AddedLineNoNewline = true;

                        }
                        else

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker has no preceding body line."
                            );

                        }

                        PendingNoNewline = false;

                    }

                    if (AddedLineNoNewline && Kind is ' ' or '+')

                    {
                        throw InvalidPatch(
                            $"Hunk {HunkNumber}: line after a no-newline added line would be merged into it."
                        );

                    }

                    switch (Kind)

                    {
                        case ' ':
                            if (Cursor >= Lines.Count || Lines[Cursor].Content != Content)

                            {
                                throw InvalidPatch(
                                    $"Hunk {HunkNumber}: context line {Cursor + 1} does not match the file."
                                );

                            }

                            _ = Output.Append(Lines[Cursor].Content);
                            _ = Output.Append(Lines[Cursor].Terminator);
                            Cursor++;
                            OldConsumed++;
                            NewProduced++;
                            LastBodyWasContextOrDelete = true;
                            LastBodyWasDelete = false;
                            LastBodyWasAdd = false;

                            break;

                        case '-':
                            if (Cursor >= Lines.Count || Lines[Cursor].Content != Content)

                            {
                                throw InvalidPatch(
                                    $"Hunk {HunkNumber}: deleted line {Cursor + 1} does not match the file."
                                );

                            }

                            Cursor++;
                            OldConsumed++;
                            BodyLineCount++;
                            LastBodyWasContextOrDelete = true;
                            LastBodyWasDelete = true;
                            LastBodyWasAdd = false;

                            break;

                        case '+':
                            _ = Output.Append(Content);

                            _ = Output.Append(AddedLineTerminator);
                            NewProduced++;
                            BodyLineCount++;
                            LastBodyWasContextOrDelete = false;
                            LastBodyWasDelete = false;
                            LastBodyWasAdd = true;

                            break;

                        default:
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: body line '{BodyLine}' does not start with space, -, +, or backslash."
                            );

                    }

                }

                if (
                    PatchIndex < PatchLines.Length
                    && PatchLines[PatchIndex].Length > 0
                    && PatchLines[PatchIndex][0] == '\\'
                )

                {
                    if (PatchLines[PatchIndex] != NoNewlineMarker)

                    {
                        throw InvalidPatch(
                            $"Hunk {HunkNumber} has malformed no-newline marker '{PatchLines[PatchIndex]}'."
                        );

                    }

                    if (PendingNoNewline)

                    {
                        throw InvalidPatch(
                            $"Hunk {HunkNumber} has consecutive no-newline markers."
                        );

                    }

                    PendingNoNewline = true;
                    PatchIndex++;

                }

                if (PendingNoNewline)

                {
                    if (LastBodyWasDelete)

                    {
                        if (Cursor == 0 || Lines[Cursor - 1].Terminator.Length != 0)

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker does not match the original line terminator."
                            );

                        }

                    }
                    else if (LastBodyWasContextOrDelete)

                    {
                        if (Cursor == 0 || Lines[Cursor - 1].Terminator.Length != 0)

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker does not match the original line terminator."
                            );

                        }

                        if (Cursor != Lines.Count || HasMorePatchContent(PatchLines, PatchIndex))

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker after a context line is followed by more content."
                            );

                        }

                    }
                    else if (LastBodyWasAdd)

                    {
                        if (Cursor != Lines.Count || HasMorePatchContent(PatchLines, PatchIndex))

                        {
                            throw InvalidPatch(
                                $"Hunk {HunkNumber}: no-newline marker after an added line is followed by more content."
                            );

                        }

                        if (
                            AddedLineTerminator.Length > 0
                            && Output.Length >= AddedLineTerminator.Length
                            && Output.ToString(
                                Output.Length - AddedLineTerminator.Length,
                                AddedLineTerminator.Length
                            )
                                == AddedLineTerminator
                        )

                        {
                            Output.Length -= AddedLineTerminator.Length;

                        }

                        AddedLineNoNewline = true;

                    }
                    else

                    {
                        throw InvalidPatch(
                            $"Hunk {HunkNumber}: no-newline marker has no preceding body line."
                        );

                    }

                }

                if (
                    AddedLineNoNewline
                    && (Cursor != Lines.Count || HasMorePatchContent(PatchLines, PatchIndex))
                )

                {
                    throw InvalidPatch(
                        $"Hunk {HunkNumber}: added line without a newline is followed by more content."
                    );

                }

                ConsumedUpTo = Cursor;
                Delta += NewCount - OldCount;

            }

            if (HunkNumber == 0)

            {
                throw InvalidPatch("Patch contains no hunks.");

            }

            for (int CopyIndex = ConsumedUpTo; CopyIndex < Lines.Count; CopyIndex++)

            {
                _ = Output.Append(Lines[CopyIndex].Content);
                _ = Output.Append(Lines[CopyIndex].Terminator);

            }

            return Output.ToString();

        }

        private static bool HasMorePatchContent(string[] PatchLines, int StartIndex)

        {
            for (int Index = StartIndex; Index < PatchLines.Length; Index++)

            {
                if (PatchLines[Index].Length > 0)

                {
                    return true;

                }

            }

            return false;

        }

        private static (int OldStart, int OldCount, int NewStart, int NewCount) ParseHunkHeader(
            string Line,
            int HunkNumber
        )

        {
            string[] Parts = Line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            if (Parts.Length < 4 || Parts[0] != "@@" || Parts[3] != "@@")

            {
                throw InvalidPatch($"Hunk {HunkNumber} header is malformed: '{Line}'.");

            }

            (int OldStart, int OldCount) = ParseHunkRange(Parts[1], '-', HunkNumber);
            (int NewStart, int NewCount) = ParseHunkRange(Parts[2], '+', HunkNumber);

            return (OldStart, OldCount, NewStart, NewCount);

        }

        private static (int Start, int Count) ParseHunkRange(
            string Token,
            char Sign,
            int HunkNumber
        )

        {
            if (Token.Length < 2 || Token[0] != Sign)

            {
                throw InvalidPatch($"Hunk {HunkNumber} range '{Token}' is malformed.");

            }

            string[] Pieces = Token[1..].Split(',');

            if (
                Pieces.Length > 2
                || !int.TryParse(Pieces[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int Start)
                || Start < 0
            )

            {
                throw InvalidPatch($"Hunk {HunkNumber} range '{Token}' is malformed.");

            }

            int Count = 1;

            if (Pieces.Length == 2)

            {
                if (
                    !int.TryParse(Pieces[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out Count)
                    || Count < 0
                )

                {
                    throw InvalidPatch($"Hunk {HunkNumber} range '{Token}' is malformed.");

                }

            }

            return (Start, Count);

        }

        private static EditException InvalidPatch(string Message)

        {
            return new EditException("InvalidPatch", Message);

        }

        private static EditException CreateIdentityFailure(int NativeError)

        {
            return new EditException(
                NativeError != 0 ? "NativeOperationFailed" : "FileIdentityUnavailable",
                NativeError != 0
                    ? $"A verified file identity could not be established (Win32 error {NativeError}), so the edit was refused."
                    : "A verified file identity could not be established, so the edit was refused."
            );

        }

        private static EditException CreateHandleSizeFailure(
            int NativeError,
            string? FailureDetail
        )

        {
            string Message =
                "A verified file size could not be established for the opened file";

            if (NativeError != 0)

            {
                Message += $" (Win32 error {NativeError})";

            }

            Message += ", so the edit was refused instead of using path-based metadata.";

            if (!string.IsNullOrEmpty(FailureDetail))

            {
                Message += $" Cause: {FailureDetail}.";

            }

            return new EditException("FileSizeUnavailable", Message);

        }

        private static byte[] ReadAllBytesBounded(FileStream StreamObject, long ExpectedSize)

        {
            using MemoryStream Copy = new();

            _ = StreamObject.Seek(0, SeekOrigin.Begin);

            byte[] Buffer = new byte[81920];
            long Total = 0;
            int Read;

            while ((Read = StreamObject.Read(Buffer, 0, Buffer.Length)) > 0)

            {
                Total += Read;

                if (Total > AbsoluteMaxEditBytes)

                {
                    throw new EditException(
                        "InvalidParameters",
                        $"File exceeds the maximum editable size of {AbsoluteMaxEditBytes} bytes."
                    );

                }

                Copy.Write(Buffer, 0, Read);
            }

            if (Total != ExpectedSize)

            {
                throw new EditException(
                    "FileChanged",
                    $"The file size changed while it was being read (expected {ExpectedSize} bytes, read {Total}); nothing was modified. Re-read the file and retry."
                );

            }

            _ = StreamObject.Seek(0, SeekOrigin.Begin);

            return Copy.ToArray();

        }

        private static byte[] ConcatBytes(byte[] First, byte[] Second)

        {
            byte[] Result = new byte[First.Length + Second.Length];

            Buffer.BlockCopy(First, 0, Result, 0, First.Length);
            Buffer.BlockCopy(Second, 0, Result, First.Length, Second.Length);

            return Result;

        }

        private static byte[] SpliceRawBytes(byte[] Original, int Start, int Length, byte[] Replacement)

        {
            using MemoryStream Output = new();

            Output.Write(Original, 0, Start);
            Output.Write(Replacement, 0, Replacement.Length);
            Output.Write(Original, Start + Length, Original.Length - Start - Length);

            return Output.ToArray();

        }

        private static byte[] EncodeStrict(string Text, Encoding WriteEncoding, string EncodingName)

        {
            try

            {
                return WriteEncoding.GetBytes(Text);

            }
            catch (EncoderFallbackException Ex)

            {
                throw new EditException(
                    "DecodingFailed",
                    $"Text cannot be encoded in {EncodingName}: " + Ex.Message
                );

            }

        }

        private static byte[] SpliceTextBytes(
            byte[] OriginalBytes,
            int BOMLength,
            Encoding WriteEncoding,
            string EncodingName,
            string OriginalText,
            List<TextSpan> Spans
        )

        {
            List<TextSpan> Ordered = [.. Spans.OrderBy(Span => Span.Start)];

            ValidateSpansNonOverlapping(Ordered);

            using MemoryStream Output = new();

            int BytePosition = 0;
            int CharPosition = 0;
            int RunningBytes = 0;

            foreach (TextSpan Span in Ordered)

            {
                RunningBytes += WriteEncoding.GetByteCount(
                    OriginalText.AsSpan(CharPosition, Span.Start - CharPosition)
                );

                int StartByte = BOMLength + RunningBytes;

                Output.Write(OriginalBytes, BytePosition, StartByte - BytePosition);

                byte[] ReplacementBytes = EncodeStrict(
                    Span.Replacement,
                    WriteEncoding,
                    EncodingName
                );

                Output.Write(ReplacementBytes, 0, ReplacementBytes.Length);

                RunningBytes += WriteEncoding.GetByteCount(
                    OriginalText.AsSpan(Span.Start, Span.Length)
                );
                BytePosition = BOMLength + RunningBytes;
                CharPosition = Span.Start + Span.Length;

            }

            Output.Write(
                OriginalBytes,
                BytePosition,
                OriginalBytes.Length - BytePosition
            );

            return Output.ToArray();

        }

        private static int ByteOffsetToCharPosition(
            byte[] Bytes,
            int BOMLength,
            Encoding StrictDecodingEncoding,
            long ByteOffset,
            string EncodingName
        )

        {
            if (ByteOffset < 0 || ByteOffset > Bytes.Length)

            {
                throw new EditException(
                    "InvalidParameters",
                    $"Byte offset {ByteOffset} is outside the file ({Bytes.Length} bytes)."
                );

            }

            try

            {
                if (ByteOffset > 0 && ByteOffset < BOMLength)

                {

                    throw new EditException(
                        "InvalidParameters",
                        $"Byte offset {ByteOffset} falls inside the file's {BOMLength}-byte BOM; use 0 or an offset of at least {BOMLength}."
                    );

                }

                if (ByteOffset == 0)

                {
                    return 0;

                }

                return StrictDecodingEncoding.GetString(
                    Bytes.AsSpan(BOMLength, (int)ByteOffset - BOMLength)
                ).Length;

            }
            catch (DecoderFallbackException)

            {
                throw new EditException(
                    "InvalidParameters",
                    $"Byte offset {ByteOffset} does not fall on a character boundary in {EncodingName}."
                );

            }

        }

        private static long CharToByteOffset(
            string Text,
            int CharPosition,
            string EncodingName,
            int BOMLength
        )

        {
            Encoding Encoding = CreateWriteEncoding(EncodingName);

            try

            {
                return BOMLength
                    + Encoding.GetByteCount(Text.AsSpan(0, Math.Min(CharPosition, Text.Length)));

            }
            catch (EncoderFallbackException)

            {
                return BOMLength + CharPosition;

            }

        }

        private static (string Name, int BOMLength, byte[] BOMBytes) DetectEncodingInfo(
            byte[] Bytes
        )

        {
            if (
                Bytes.Length >= 4
                && Bytes[0] == 0xFF
                && Bytes[1] == 0xFE
                && Bytes[2] == 0x00
                && Bytes[3] == 0x00
            )

            {
                return ("UTF32LE", 4, Bytes[..4]);

            }

            if (
                Bytes.Length >= 4
                && Bytes[0] == 0x00
                && Bytes[1] == 0x00
                && Bytes[2] == 0xFE
                && Bytes[3] == 0xFF
            )

            {
                return ("UTF32BE", 4, Bytes[..4]);

            }

            if (Bytes.Length >= 3 && Bytes[0] == 0xEF && Bytes[1] == 0xBB && Bytes[2] == 0xBF)

            {
                return ("UTF8", 3, Bytes[..3]);

            }

            if (Bytes.Length >= 2 && Bytes[0] == 0xFF && Bytes[1] == 0xFE)

            {
                return ("UTF16LE", 2, Bytes[..2]);

            }

            if (Bytes.Length >= 2 && Bytes[0] == 0xFE && Bytes[1] == 0xFF)

            {
                return ("UTF16BE", 2, Bytes[..2]);

            }

            string? BOMlessName = PolicyGuard.DetectBOMlessEncoding(Bytes);

            if (BOMlessName != null)

            {
                return (BOMlessName, 0, []);

            }

            return ("UTF8", 0, []);

        }

        private static string DetectEncodingName(byte[] Bytes)

        {
            return DetectEncodingInfo(Bytes).Name;

        }

        private static Encoding CreateDecodingEncoding(string Name, bool Strict)

        {
            Encoding BaseEncoding = Name switch

            {
                "UTF8" => new UTF8Encoding(false, false),
                "UTF16LE" => new UnicodeEncoding(false, false, false),
                "UTF16BE" => new UnicodeEncoding(true, false, false),
                "UTF32LE" => new UTF32Encoding(false, false, false),
                "UTF32BE" => new UTF32Encoding(true, false, false),
                "ASCII" => Encoding.ASCII,
                _ => throw new EditException(
                    "InvalidParameters",
                    "Encoding must be one of: Auto, UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, ASCII."
                ),
            };

            Encoding Clone = (Encoding)BaseEncoding.Clone();

            Clone.DecoderFallback = Strict
                ? DecoderFallback.ExceptionFallback
                : DecoderFallback.ReplacementFallback;

            return Clone;

        }

        private static Encoding CreateWriteEncoding(string Name)

        {
            Encoding Clone = (Encoding)CreateDecodingEncoding(Name, Strict: true).Clone();

            Clone.EncoderFallback = EncoderFallback.ExceptionFallback;

            return Clone;

        }

        private static string GetEncodingName(Encoding Encoding)

        {
            return NormalizeValue(
                Encoding.WebName.ToUpperInvariant().Replace("-", string.Empty),
                "UTF8"
            );

        }

        private static string DetectNewlineKind(string Text)

        {
            int CrLf = 0;
            int Lf = 0;
            int Cr = 0;

            for (int Index = 0; Index < Text.Length; Index++)

            {
                if (Text[Index] == '\r')

                {
                    if (Index + 1 < Text.Length && Text[Index + 1] == '\n')

                    {
                        CrLf++;
                        Index++;

                    }
                    else

                    {
                        Cr++;

                    }

                }
                else if (Text[Index] == '\n')

                {
                    Lf++;

                }

            }

            int Kinds = (CrLf > 0 ? 1 : 0) + (Lf > 0 ? 1 : 0) + (Cr > 0 ? 1 : 0);

            return Kinds == 0 ? "None" : Kinds > 1 ? "Mixed" : CrLf > 0 ? "CRLF" : Lf > 0 ? "LF" : "CR";

        }

        private static string ResolveTargetNewline(string NewlineMode, string DetectedKind)

        {
            return NewlineMode switch

            {
                "KeepText" => string.Empty,
                "LF" => "\n",
                "CRLF" => "\r\n",
                "CR" => "\r",
                _ => DetectedKind switch

                {
                    "CRLF" => "\r\n",
                    "CR" => "\r",
                    _ => "\n",
                },
            };

        }

        private static string ConvertNewlines(string Text, string TargetNewline)

        {
            if (TargetNewline.Length == 0)

            {
                return Text;

            }

            string Normalized = Text.Replace("\r\n", "\n").Replace("\r", "\n");

            return TargetNewline == "\n"
                ? Normalized
                : Normalized.Replace("\n", TargetNewline);

        }

        private static string BoundPreview(string Text, int MaxCharacters)

        {
            if (Text.Length <= MaxCharacters)

            {
                return Text;

            }

            const string TruncatedSuffix = "\n... (preview truncated)";

            if (MaxCharacters <= TruncatedSuffix.Length)

            {
                return Text[..MaxCharacters];

            }

            int EffectiveLimit = MaxCharacters - TruncatedSuffix.Length;
            int Cut = Text.LastIndexOf(
                '\n',
                Math.Min(EffectiveLimit, Text.Length - 1)
            );

            if (Cut < 0)

            {
                Cut = EffectiveLimit;

            }

            return Text[..Cut] + TruncatedSuffix;

        }

        private static string BuildUnifiedDiff(string BeforeText, string AfterText, int MaxCharacters)

        {
            List<TextLine> Before = SplitLines(BeforeText);
            List<TextLine> After = SplitLines(AfterText);
            int Prefix = 0;

            while (
                Prefix < Before.Count
                && Prefix < After.Count
                && Before[Prefix].Content == After[Prefix].Content
                && Before[Prefix].Terminator == After[Prefix].Terminator
            )

            {
                Prefix++;

            }

            int BeforeEnd = Before.Count;
            int AfterEnd = After.Count;
            int SuffixLines = 0;

            while (
                BeforeEnd > Prefix
                && AfterEnd > Prefix
                && Before[BeforeEnd - 1].Content == After[AfterEnd - 1].Content
                && Before[BeforeEnd - 1].Terminator == After[AfterEnd - 1].Terminator
            )

            {
                BeforeEnd--;
                AfterEnd--;
                SuffixLines++;

            }

            if (Prefix == Before.Count && Prefix == After.Count)

            {
                return "(no changes)";

            }

            const int ContextLines = 3;

            int ContextBefore = Math.Min(ContextLines, Prefix);
            int DiffStartBefore = Prefix - ContextBefore;
            int DiffStartAfter = DiffStartBefore;
            int TrailingContext = Math.Min(ContextLines, SuffixLines);
            int DiffEndBefore = BeforeEnd + TrailingContext;
            int DiffEndAfter = AfterEnd + TrailingContext;
            StringBuilder Builder = new();
            int BeforeRangeCount = DiffEndBefore - DiffStartBefore;
            int AfterRangeCount = DiffEndAfter - DiffStartAfter;
            int BeforeRangeStart = BeforeRangeCount == 0 ? DiffStartBefore : DiffStartBefore + 1;
            int AfterRangeStart = AfterRangeCount == 0 ? DiffStartAfter : DiffStartAfter + 1;

            _ = Builder.Append(
                $"@@ -{BeforeRangeStart},{BeforeRangeCount} +{AfterRangeStart},{AfterRangeCount} @@\n"
            );

            void AppendLine(char PrefixCharacter, TextLine Line)

            {
                _ = Builder.Append(PrefixCharacter).Append(Line.Content).Append('\n');

                if (Line.Terminator.Length == 0)

                {
                    _ = Builder.Append("\\ No newline at end of file\n");

                }

            }

            for (int Index = DiffStartBefore; Index < Prefix; Index++)

            {
                AppendLine(' ', Before[Index]);
            }

            for (int Index = Prefix; Index < BeforeEnd; Index++)

            {
                AppendLine('-', Before[Index]);
            }

            for (int Index = Prefix; Index < AfterEnd; Index++)

            {
                AppendLine('+', After[Index]);
            }

            for (int Index = BeforeEnd; Index < DiffEndBefore; Index++)

            {
                AppendLine(' ', Before[Index]);
            }

            string Diff = Builder.ToString();

            const string TruncatedSuffix = "\n... (preview truncated)";

            if (Diff.Length > MaxCharacters)

            {
                if (MaxCharacters <= TruncatedSuffix.Length)

                {
                    Diff = Diff[..MaxCharacters];

                }
                else

                {
                    int EffectiveLimit = MaxCharacters - TruncatedSuffix.Length;

                    int Cut = Diff.LastIndexOf(
                        '\n',
                        Math.Min(EffectiveLimit, Diff.Length - 1)
                    );

                    if (Cut < 0)

                    {
                        Cut = EffectiveLimit;

                    }

                    Diff = Diff[..Cut] + TruncatedSuffix;

                }

            }

            return Diff;

        }

        private static bool IsSyntacticallyValidSnapshot(string Supplied)

        {
            string[] Parts = Supplied.Split(':');

            return Parts.Length is 2 or 4
                ? long.TryParse(Parts[0], out long LegacySize)
                    && LegacySize >= 0
                    && IsSnapshotHexPart(Parts[1], 16)
                : Parts.Length == 6
                && long.TryParse(Parts[0], out long Size)
                && Size >= 0
                && IsSnapshotHexPart(Parts[1], 16)
                && IsSnapshotHexPart(Parts[2], 16)
                && IsSnapshotHexPart(Parts[3], 16)
                && TryParseSnapshotTicks(Parts[4], out _)
                && IsValidSnapshotIdentityPart(Parts[5]);

        }

        private static bool IsSnapshotHexPart(string Value, int Length)

        {
            return Value.Length == Length && Value.All(Uri.IsHexDigit);

        }

        private static bool TryParseSnapshotTicks(string Value, out ulong Ticks)

        {
            Ticks = 0;

            if (Value.Length is 0 or > 16)

            {
                return false;

            }

            if (
                !ulong.TryParse(
                    Value,
                    System.Globalization.NumberStyles.AllowHexSpecifier,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out ulong Parsed
                )
            )

            {
                return false;

            }

            if (Parsed > 3155378975999999999UL)

            {
                return false;

            }

            Ticks = Parsed;

            return true;

        }

        private static bool IsValidSnapshotIdentityPart(string Value)

        {
            string[] SubParts = Value.Split('-');

            return SubParts.Length == 2
                && IsSnapshotHexPart(SubParts[0], 16)
                && (IsSnapshotHexPart(SubParts[1], 16) || IsSnapshotHexPart(SubParts[1], 32))
                && SubParts[0].Any(ValueChar => ValueChar != '0')
                && SubParts[1].Any(ValueChar => ValueChar != '0');

        }

        private static string NormalizeValue(string? Value, string DefaultValue)

        {
            if (string.IsNullOrWhiteSpace(Value))

            {
                return DefaultValue;

            }

            string Text = Value.Trim();

            return Text.ToUpperInvariant() switch

            {
                "REPLACEFILE" => "ReplaceFile",
                "REPLACETEXT" => "ReplaceText",
                "INSERTTEXT" => "InsertText",
                "APPEND" => "Append",
                "PREPEND" => "Prepend",
                "DELETETEXT" => "DeleteText",
                "EDITLINES" => "EditLines",
                "REPLACERANGE" => "ReplaceRange",
                "REGEXREPLACE" => "RegexReplace",
                "PATCH" => "Patch",
                "MULTIOPERATION" => "MultiOperation",
                "BYTES" => "Bytes",
                "SINGLE" => "Single",
                "FIRST" => "First",
                "LAST" => "Last",
                "ALL" => "All",
                "NTH" => "Nth",
                "BEFORE" => "Before",
                "AFTER" => "After",
                "AUTO" => "Auto",
                "UTF8" => "UTF8",
                "UTF-8" => "UTF8",
                "UTF16LE" => "UTF16LE",
                "UTF-16LE" => "UTF16LE",
                "UTF16BE" => "UTF16BE",
                "UTF-16BE" => "UTF16BE",
                "UTF32LE" => "UTF32LE",
                "UTF-32LE" => "UTF32LE",
                "UTF32BE" => "UTF32BE",
                "UTF-32BE" => "UTF32BE",
                "ASCII" => "ASCII",
                "STRICT" => "Strict",
                "REPLACE" => "Replace",
                "PRESERVE" => "Preserve",
                "KEEPTEXT" => "KeepText",
                "LF" => "LF",
                "CRLF" => "CRLF",
                "CR" => "CR",
                _ => Text,
            };

        }

        private static string ToExtendedLengthPath(string PathValue)

        {
            if (
                PathValue.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase)
                || PathValue.StartsWith(@"\\.\", StringComparison.OrdinalIgnoreCase)
            )

            {
                return PathValue;

            }

            string FullPath = Path.GetFullPath(PathValue);

            return FullPath.StartsWith(@"\\", StringComparison.Ordinal)
                ? @"\\?\UNC\" + FullPath[2..]
                : @"\\?\" + FullPath;

        }

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ReplaceFileW(
            string ReplacedFileName,
            string ReplacementFileName,
            string? BackupFileName,
            uint ReplaceFlags,
            nint ExcludeList,
            nint Reserved
        );
    }

}
