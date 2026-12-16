using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using System.Text.Json;
using System.Text.Json.Serialization;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ReadFile

{
    internal static class Processor

    {
        private const int AbsoluteMaxMatches = 100_000;
        private const int AbsoluteMaxLineCount = 1_000_000;
        private const int AbsoluteMaxByteCount = 8_388_608;
        private const long AbsoluteMaxScanBytes = 536_870_912L;
        private const int AbsoluteMaxContextLines = 1000;
        private const int AbsoluteMaxOutputCharacters = 8_000_000;
        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            LimitSettings Limits = ValidateLimits(Settings.Limits);

            ReadFilePermissionSettings Permissions =
                Settings.ReadFile
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            string Mode = NormalizeValue(Request.Mode, "Text");

            ValidateMode(Mode);

            if (Mode == "Multiple")

            {
                if (!Permissions.AllowTextMode)

                {
                    throw new InvalidOperationException("Text mode is disabled by local permissions.");
                }

                return Multiple(Request, Limits, Settings);
            }

            ValidateCommonRequest(Request, Mode);

            if (Mode == "Text" && !Permissions.AllowTextMode)

            {
                throw new InvalidOperationException("Text mode is disabled by local permissions.");

            }

            if (Mode == "Lines" && !Permissions.AllowLinesMode)

            {
                throw new InvalidOperationException("Lines mode is disabled by local permissions.");

            }

            if (Mode == "Tail" && !Permissions.AllowTailMode)

            {
                throw new InvalidOperationException("Tail mode is disabled by local permissions.");

            }

            if (Mode == "Search" && !Permissions.AllowSearch)

            {
                throw new InvalidOperationException("Search is disabled by local permissions.");

            }

            if (
                Mode == "Search"
                && NormalizeValue(Request.SearchMode, "Literal") == "Regex"
                && !Permissions.AllowRegex
            )

            {
                throw new InvalidOperationException("Regex search is disabled by local permissions.");

            }

            if (Mode == "Bytes" && !Permissions.AllowByteReads)

            {
                throw new InvalidOperationException("Byte reads are disabled by local permissions.");

            }

            if (Mode == "Metadata" && !Permissions.AllowMetadata)

            {
                throw new InvalidOperationException("Metadata reads are disabled by local permissions.");

            }

            if (Request.IncludeSHA256 && !Permissions.AllowSHA256)

            {
                throw new InvalidOperationException("SHA-256 hashing is disabled by local permissions.");

            }

            string Text2 = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(Text2))

            {
                throw new InvalidOperationException(
                    "Requested path is a directory, not a file."
                );

            }

            if (!File.Exists(Text2))

            {
                throw new FileNotFoundException("Requested file was not found.");

            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileAllowed(Text2);
            }

            using FileStream StreamObject = PathGuard.OpenReadStream(Text2, Permissions.FollowLinks);

            string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                StreamObject,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (!Permissions.FollowLinks)

            {
                PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, Text2);
            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileAllowed(FinalPath);
            }

            bool HasHandleMetadata = PolicyGuard.TryGetHandleMetadata(
                "initial",
                StreamObject,
                out long HandleSize,
                out DateTime? HandleCreatedUTC,
                out DateTime? HandleLastWriteUTC,
                out DateTime? HandleLastAccessUTC,
                out bool? HandleIsReadOnly,
                out int HandleMetadataNativeError,
                out string? HandleMetadataFailureDetail
            );

            if (!HasHandleMetadata)

            {
                throw CreateHandleSizeFailure(
                    HandleMetadataNativeError,
                    HandleMetadataFailureDetail
                );

            }

            long EffectiveFileSize = HandleSize;
            Result Result = Mode switch

            {
                "Bytes" => Bytes(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    EffectiveFileSize
                ),
                "Metadata" => Metadata(
                    Request,
                    Text2,
                    StreamObject,
                    EffectiveFileSize
                ),
                "Search" => Search(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    EffectiveFileSize
                ),
                "Tail" => Tail(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    EffectiveFileSize
                ),
                "Lines" => Lines(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    EffectiveFileSize
                ),
                _ => Text(Request, Limits, Text2, StreamObject, EffectiveFileSize),
            };

            if (Request.IncludeMetadata && Permissions.AllowMetadata)

            {
                if (HasHandleMetadata)

                {
                    if (HandleCreatedUTC.HasValue)

                    {
                        Result.CreatedUTC = HandleCreatedUTC.Value.ToString(
                            "O",
                            System.Globalization.CultureInfo.InvariantCulture
                        );

                    }

                    if (HandleLastWriteUTC.HasValue)

                    {
                        Result.LastModifiedUTC = HandleLastWriteUTC.Value.ToString(
                            "O",
                            System.Globalization.CultureInfo.InvariantCulture
                        );

                    }

                    if (HandleLastAccessUTC.HasValue)

                    {
                        Result.LastAccessUTC = HandleLastAccessUTC.Value.ToString(
                            "O",
                            System.Globalization.CultureInfo.InvariantCulture
                        );

                    }

                    if (HandleIsReadOnly.HasValue)

                    {
                        Result.IsReadOnly = HandleIsReadOnly.Value;

                    }

                }

            }

            if (Request.IncludeSHA256)

            {
                if (EffectiveFileSize > AbsoluteMaxScanBytes)

                {
                    throw new InvalidOperationException(
                        $"SHA-256 hashing requires reading the entire file, which exceeds the maximum scan size of {AbsoluteMaxScanBytes} bytes."
                    );

                }

                Result.SHA256 = ComputeSHA256(StreamObject);

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "posthash",
                        StreamObject,
                        out long PostHashSize,
                        out _,
                        out DateTime? PostHashLastWriteUtc,
                        out _,
                        out _,
                        out int PostHashMetadataNativeError,
                        out string? PostHashMetadataFailureDetail
                    )
                )

                {

                    throw CreateHandleSizeFailure(
                        PostHashMetadataNativeError,
                        PostHashMetadataFailureDetail
                    );

                }

                if (
                    PostHashSize != EffectiveFileSize
                    || PostHashLastWriteUtc != HandleLastWriteUTC
                )

                {

                    throw new SnapshotException(
                        "FileChanged",
                        "The file changed while it was being read, so the returned content and SHA-256 could describe different versions. Retry the read."
                    );

                }

            }

            bool SnapshotStateUnchanged =
                PolicyGuard.TryGetHandleMetadata(
                    "presnapshot",
                    StreamObject,
                    out long PreSnapshotSize,
                    out _,
                    out DateTime? PreSnapshotLastWriteUTC,
                    out _,
                    out _,
                    out _,
                    out _
                )
                && PreSnapshotSize == EffectiveFileSize
                && PreSnapshotLastWriteUTC == HandleLastWriteUTC;

            if (SnapshotStateUnchanged)
            {

                Result.ReadSnapshotToken = MintReadSnapshotToken(
                    StreamObject,
                    FinalPath,
                    EffectiveFileSize,
                    Result.SHA256
                );

            }

            ApplyOutputLimit(Result, Request, Limits);

            return Result;

        }

        private const int AbsoluteMaxBatchFiles = 100;

        private static Result Multiple(Request Request, LimitSettings Limits, ServerSettings Settings)

        {
            List<string> Paths = Request.Paths ?? [];

            if (Paths.Count == 0)

            {
                throw new InvalidOperationException(
                    "Multiple mode requires at least one path in Paths."
                );
            }

            if (Paths.Count > AbsoluteMaxBatchFiles)

            {
                throw new InvalidOperationException(
                    $"Multiple mode reads at most {AbsoluteMaxBatchFiles} files per call."
                );
            }

            int TotalBudget = Request.MaxOutputCharacters ?? Limits.DefaultMaxOutputCharacters;

            if (TotalBudget is <= 0 or > AbsoluteMaxOutputCharacters)

            {
                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );
            }

            int LineCount = Request.LineCount ?? Limits.DefaultLineCount;
            List<FileReadEntry> Entries = [];
            int RemainingBudget = TotalBudget;
            int Index = 0;

            foreach (string Candidate in Paths)

            {
                int RemainingFiles = Paths.Count - Index;
                int Share = Math.Max(1, RemainingBudget / RemainingFiles);

                Index++;

                try

                {
                    Result Single = Execute(
                        new Request
                        {
                            Path = Candidate,
                            Mode = "Text",
                            LineCount = LineCount,
                            Encoding = Request.Encoding,
                            DecodingErrors = Request.DecodingErrors,
                            ContentFormat = Request.ContentFormat,
                            NewlineMode = Request.NewlineMode,
                            IncludeMetadata = false,
                            MaxOutputCharacters = Share,
                        },
                        Settings
                    );
                    string Text = Single.Content ?? string.Empty;

                    RemainingBudget = Math.Max(0, RemainingBudget - Text.Length);
                    Entries.Add(
                        new FileReadEntry
                        {
                            Path = Single.Path,
                            Status = Single.Truncated ? "Truncated" : "Ok",
                            Content = Text,
                            Characters = Text.Length,
                            StartLine = Single.StartLine,
                            EndLine = Single.EndLine,
                            Truncated = Single.Truncated,
                        }
                    );
                }
                catch (Exception ExceptionObject)

                {
                    (string Category, string Message) = ClassifyError(ExceptionObject);

                    Entries.Add(
                        new FileReadEntry
                        {
                            Path = Candidate,
                            Status = "Failed",
                            Error = Message,
                            Category = Category,
                        }
                    );
                }
            }

            int FilesRead = Entries.Count(Entry => Entry.Status != "Failed");
            int FilesFailed = Entries.Count(Entry => Entry.Status == "Failed");

            return new Result
            {
                Mode = "Multiple",
                Files = Entries,
                FilesRead = FilesRead,
                FilesFailed = FilesFailed,
                TotalCharacters = TotalBudget - RemainingBudget,
                Truncated = Entries.Any(Entry => Entry.Truncated),
                Content =
                    $"Read {FilesRead} of {Paths.Count} file(s)"
                    + (FilesFailed > 0 ? $"; {FilesFailed} failed" : string.Empty)
                    + ".",
            };
        }

        private sealed class ResponseSerializationException(Exception Inner)
            : Exception("Failed to construct the tool response.", Inner)
        { }

        private sealed class SnapshotException : InvalidOperationException

        {
            internal SnapshotException(string Category, string Message)
                : base(Message)

            {
                this.Category = Category;

            }

            internal string Category { get; }
        }

        internal static CallToolResult CreateSuccessResult(Result Result)

        {
            CallToolResult CallToolResult = new();
            List<ContentBlock> List =
            [
                new TextContentBlock { Text = Result.Content ?? string.Empty },
            ];

            CallToolResult.Content = List;

            try

            {
                string JSON = JsonSerializer.Serialize(Result, CreateJSONOptions());

                CallToolResult.StructuredContent = JsonDocument.Parse(JSON).RootElement.Clone();

            }
            catch (Exception Ex)
                when (Ex is JsonException or NotSupportedException or InvalidOperationException)

            {
                throw new ResponseSerializationException(Ex);

            }

            CallToolResult.IsError = false;

            return CallToolResult;

        }

        internal static (string Category, string Message) ClassifyError(Exception ExceptionObject)

        {
            const string ConfigurationMessage =
                "Local configuration is invalid. Read-File refused the request. "
                + "Fix the Open-Gate configuration file or reset it in Open-Gate under Configure Permissions.";

            if (ExceptionObject is McpException MCPError)

            {
                return ("ToolError", MCPError.Message);

            }

            if (ExceptionObject is ResponseSerializationException)

            {
                return ("Internal", "Failed to construct the tool response.");

            }

            string Message = ExceptionObject switch

            {
                FileNotFoundException =>
                    "Requested file was not found. Check that the path is correct and the file exists on this PC.",
                DirectoryNotFoundException =>
                    "Requested path was not found. Check that the path is correct.",
                UnauthorizedAccessException =>
                    "Access to the requested file was denied by Windows: "
                    + EndSentence(ExceptionObject.Message)
                    + " Check the file's Windows permissions or choose another file.",
                PathTooLongException => "The requested path is too long.",
                DecoderFallbackException =>
                    "The file could not be decoded with the selected encoding. Try a different Encoding, or set DecodingErrors to Replace.",
                RegexMatchTimeoutException =>
                    "The search pattern took too long to evaluate. Try a simpler pattern or a Literal search.",
                TimeoutException => "The operation timed out.",
                OperationCanceledException => "The operation was canceled.",
                IOException IOException => ClassifyIOException(IOException).Message,
                SnapshotException SnapshotError => SnapshotError.Message,
                InvalidOperationException InvalidOp => ClassifyInvalidOperation(InvalidOp).Message,
                ArgumentException ArgException =>
                    "Invalid request parameters: " + ArgException.Message,
                NotSupportedException => "The requested path format is not supported.",
                JsonException => ConfigurationMessage,
                _ => "An internal error occurred in Open-Gate while processing this request.",
            };

            string Category = ExceptionObject switch

            {
                FileNotFoundException or DirectoryNotFoundException => "FileNotFound",
                UnauthorizedAccessException => "AccessDenied",
                PathTooLongException => "InvalidPath",
                DecoderFallbackException => "DecodingFailed",
                RegexMatchTimeoutException or TimeoutException => "Timeout",
                OperationCanceledException => "OperationCanceled",
                IOException IOException => ClassifyIOException(IOException).Category,
                SnapshotException SnapshotError => SnapshotError.Category,
                InvalidOperationException InvalidOp =>
                    ClassifyInvalidOperation(InvalidOp).Category,
                ArgumentException => "InvalidParameters",
                NotSupportedException => "UnsupportedPath",
                JsonException => "ConfigurationInvalid",
                _ => "Internal",
            };

            return (Category, Message);

        }

        private static string EndSentence(string Text)

        {
            string Trimmed = Text.Trim();

            return Trimmed.EndsWith('.') ? Trimmed : Trimmed + ".";

        }

        private static (string Category, string Message) ClassifyIOException(IOException Ex)

        {
            int NativeCode = Ex.HResult & 0xFFFF;

            if (NativeCode is 32 or 33)

            {
                return (
                    "FileLocked",
                    "The file could not be read because it is locked or in use by another process."
                );

            }

            return ("FileAccessFailed", "The file could not be read: " + Ex.Message);

        }

        private static (string Category, string Message) ClassifyInvalidOperation(
            InvalidOperationException Ex
        )

        {
            string Text = Ex.Message ?? string.Empty;

            if (
                Text.Contains("Local configuration", StringComparison.Ordinal)
                || Ex.InnerException is JsonException
            )

            {
                return (
                    "ConfigurationInvalid",
                    "Local configuration is invalid. Read-File refused the request. "
                    + "Fix the Open-Gate configuration file or reset it in Open-Gate under Configure Permissions."
                );

            }

            if (Text.Contains("took too long to evaluate", StringComparison.Ordinal))

            {
                return (
                    "Timeout",
                    EndSentence(Text) + " Try a simpler pattern or a Literal search."
                );

            }

            if (Text.Contains("by local permissions", StringComparison.Ordinal))

            {
                string Guidance = Text.Contains("Configure Tools", StringComparison.Ordinal)
                    ? " Review Configure Tools in Open-Gate."
                    : " Review Configure Permissions in Open-Gate.";

                return ("PermissionBlocked", EndSentence(Text) + Guidance);

            }

            if (
                Text.Contains("Device paths are not allowed", StringComparison.Ordinal)
                || Text.Contains("Alternate data streams", StringComparison.Ordinal)
                || Text.Contains("Requested path is a directory", StringComparison.Ordinal)
                || Text.Contains("Path is required", StringComparison.Ordinal)
                || Text.Contains("invalid characters", StringComparison.Ordinal)
            )

            {
                return ("InvalidPath", Text);

            }

            return ("InvalidRequest", Text);

        }

        private static Result Metadata(
            Request Request,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            string Encoding = DetectEncodingName(StreamObject, Request.Encoding);

            return new Result
            {
                Path = FullPath,
                Mode = "Metadata",
                FileSizeBytes = HandleFileSize,
                Encoding = Encoding,
                ContentFormat = "Plain",
                NewlineMode = NormalizeValue(Request.NewlineMode, "Preserve"),
                Truncated = false,
                Content = "Metadata retrieved.",
            };

        }

        private static Result Bytes(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            long ValueOrDefault = Request.StartByte.GetValueOrDefault();
            int Number = Request.ByteCount ?? Limits.DefaultByteCount;
            string Text = NormalizeValue(Request.ContentFormat ?? "Hex", "Hex");

            if (ValueOrDefault < 0)

            {
                throw new InvalidOperationException("StartByte must be greater than or equal to 0.");

            }

            if (Number <= 0)

            {
                throw new InvalidOperationException("ByteCount must be greater than 0.");

            }

            if (Number > AbsoluteMaxByteCount)

            {
                throw new InvalidOperationException(
                    $"ByteCount must be between 1 and {AbsoluteMaxByteCount}."
                );

            }

            if (Text is not "Hex" and not "Base64")

            {
                throw new InvalidOperationException(
                    "Bytes mode supports only Hex or Base64 ContentFormat."
                );

            }

            if (ValueOrDefault > HandleFileSize)

            {
                throw new InvalidOperationException("StartByte is beyond the end of the file.");

            }

            _ = StreamObject.Seek(ValueOrDefault, SeekOrigin.Begin);

            byte[] Array = new byte[Number];
            int Index;
            int Number2;

            for (Index = 0; Index < Number; Index += Number2)

            {
                Number2 = StreamObject.Read(Array, Index, Number - Index);

                if (Number2 == 0)

                {
                    break;

                }

            }

            byte[] SubArray = Array[..Index];
            string Content =
                (Text == "Base64") ? Convert.ToBase64String(SubArray) : Convert.ToHexString(SubArray)
            ;
            bool Flag = ValueOrDefault + Index < HandleFileSize;

            return new Result
            {
                Path = FullPath,
                Mode = "Bytes",
                FileSizeBytes = HandleFileSize,
                Encoding = "Binary",
                ContentFormat = Text,
                NewlineMode = "Preserve",
                StartByte = ValueOrDefault,
                BytesReturned = Index,
                Truncated = Flag,
                NextStartByte = Flag ? new long?(ValueOrDefault + Index) : null,
                Content = Content,
            };

        }

        private static Result Text(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            Request ClonedRequest = CloneRequest(Request);

            ClonedRequest.Mode = "Text";

            ClonedRequest.StartLine ??= 1;
            ClonedRequest.LineCount ??= Limits.DefaultLineCount;

            return LineWindow(
                ClonedRequest,
                Limits,
                FullPath,
                StreamObject,
                HandleFileSize,
                "Text",
                UseTail: false
            );

        }

        private static Result Lines(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            Request ClonedRequest = CloneRequest(Request);

            ClonedRequest.StartLine ??= 1;
            ClonedRequest.LineCount ??= Limits.DefaultLineCount;

            return LineWindow(
                ClonedRequest,
                Limits,
                FullPath,
                StreamObject,
                HandleFileSize,
                "Lines",
                UseTail: false
            );

        }

        private static Result Tail(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            Request ClonedRequest = CloneRequest(Request);

            ClonedRequest.LineCount ??= Limits.DefaultLineCount;

            return LineWindow(
                ClonedRequest,
                Limits,
                FullPath,
                StreamObject,
                HandleFileSize,
                "Tail",
                UseTail: true
            );

        }

        private static Result LineWindow(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize,
            string ModeName,
            bool UseTail
        )

        {
            int Number = Request.LineCount ?? Limits.DefaultLineCount;
            int Number2 = Request.StartLine ?? 1;
            long Number3 = Request.MaxScanBytes ?? Limits.DefaultMaxScanBytes;
            string Text = NormalizeValue(Request.ContentFormat ?? "Numbered", "Numbered");
            string NewlineMode = NormalizeValue(Request.NewlineMode, "Preserve");

            if (Number <= 0)

            {
                throw new InvalidOperationException("LineCount must be greater than 0.");

            }

            if (Number > AbsoluteMaxLineCount)

            {
                throw new InvalidOperationException(
                    $"LineCount must be between 1 and {AbsoluteMaxLineCount}."
                );

            }

            if (!UseTail && Number2 <= 0)

            {
                throw new InvalidOperationException("StartLine must be greater than or equal to 1.");

            }

            if (!UseTail && Request.EndLine.HasValue && Request.EndLine.Value < Number2)

            {
                throw new InvalidOperationException(
                    "EndLine must be greater than or equal to StartLine."
                );

            }

            if (Number3 is <= 0 or > AbsoluteMaxScanBytes)

            {
                throw new InvalidOperationException(
                    $"MaxScanBytes must be between 1 and {AbsoluteMaxScanBytes}."
                );

            }

            if (Text is not "Plain" and not "Numbered")

            {
                throw new InvalidOperationException(
                    "Text modes support only Plain or Numbered ContentFormat."
                );

            }

            ValidateNewlineMode(NewlineMode);

            Encoding Encoding = ResolveEncoding(StreamObject, Request.Encoding, Request.DecodingErrors);

            SeekPastBOM(StreamObject, Encoding);

            string NewlineMode2 = ResolveEffectiveNewlineMode(NewlineMode, StreamObject, Encoding);
            List<string> List = [];
            int Number4 = 0;
            int Number5 = 0;
            bool Flag = false;
            int Number6 = 0;
            long Number7 = 0L;
            long Number8 = UseTail ? int.MaxValue : (Request.EndLine ?? ((long)Number2 + Number - 1));

            if (!UseTail && Request.EndLine.HasValue && (long)Request.EndLine.Value - Number2 + 1 > Number)

            {
                Number8 = (long)Number2 + Number - 1;

            }

            using StreamReader StreamReader = new(
                StreamObject,
                Encoding,
                detectEncodingFromByteOrderMarks: false,
                4096,
                leaveOpen: true
            );

            BoundedLineReader LineReader = new(StreamReader, Encoding);

            Queue<(int, string)> Queue = new();

            while (true)

            {
                string? Text2 = LineReader.ReadLine(
                    Math.Max(0L, Number3 - Number7),
                    out long LineBytes
                );

                if (Text2 == null)

                {
                    break;

                }

                Number6++;
                Number7 += LineBytes;

                if (Number7 > Number3)

                {
                    if (UseTail)

                    {
                        throw new InvalidOperationException(
                            $"The file exceeds the MaxScanBytes limit of {Number3} bytes, so the tail cannot be determined reliably. Increase MaxScanBytes."
                        );

                    }

                    if (List.Count == 0)

                    {
                        throw new InvalidOperationException(
                            $"MaxScanBytes ({Number3}) is too small to scan the next complete line; "
                            + $"raise MaxScanBytes to at least {Number7} and retry with the same StartLine."
                        );

                    }

                    Flag = true;

                    break;

                }

                if (UseTail)

                {
                    Queue.Enqueue((Number6, Text2));

                    while (Queue.Count > Number)

                    {
                        _ = Queue.Dequeue();
                        Flag = true;

                    }

                }
                else

                {
                    if (Number6 < Number2)

                    {
                        continue;

                    }

                    if (Number6 > Number8)

                    {
                        if (
                            !(Request.EndLine.HasValue && Number8 >= Request.EndLine.Value)
                        )

                        {
                            Flag = true;

                        }

                        break;

                    }

                    if (List.Count == 0)

                    {
                        Number4 = Number6;

                    }

                    List.Add(Text2);

                    Number5 = Number6;

                    if (List.Count >= Number)

                    {
                        if (
                            LineReader.HasNextLine()
                            && !(
                                Request.EndLine.HasValue && Number6 >= Request.EndLine.Value
                            )
                        )

                        {
                            Flag = true;

                        }

                        break;

                    }

                }

            }

            if (!UseTail && Number2 > Number6 && !(Number6 == 0 && Number2 == 1))

            {

                throw new InvalidOperationException(
                    $"StartLine {Number2} exceeds the file's line count {Number6}."
                );

            }

            if (UseTail)

            {
                List<(int, string)> List3 = [.. Queue];

                if (List3.Count > 0)

                {
                    Number4 = List3[0].Item1;
                    Number5 = List3[^1].Item1;
                    List = [.. List3.Select(((int LineNumber, string Text) Item) => Item.Text)];

                    if (Number4 > 1)

                    {
                        Flag = true;

                    }

                }

            }

            string Content = FormatLines(List, Number4, Text, NewlineMode2);

            return new Result
            {
                Path = FullPath,
                Mode = ModeName,
                FileSizeBytes = HandleFileSize,
                Encoding = GetEncodingName(Encoding),
                ContentFormat = Text,
                NewlineMode = NewlineMode,
                StartLine = (List.Count > 0) ? new int?(Number4) : null,
                EndLine = (List.Count > 0) ? new int?(Number5) : null,
                LinesReturned = List.Count,
                Truncated = Flag,
                NextStartLine = (Flag && !UseTail)
                    ? new int?(Number5 > 0 ? Number5 + 1 : Number6)
                    : null,
                Content = Content,
            };

        }

        private static Result Search(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            long HandleFileSize
        )

        {
            string Text = NormalizeValue(Request.SearchMode, "Literal");
            string NewlineMode = NormalizeValue(Request.NewlineMode, "Preserve");
            string Text2 = NormalizeValue(Request.ContentFormat ?? "Numbered", "Numbered");
            long Number = Request.MaxScanBytes ?? Limits.DefaultMaxScanBytes;
            int Number2 = Request.MaxMatches ?? Limits.DefaultMaxMatches;
            int ContextBeforeLines = Request.ContextBeforeLines;
            int ContextAfterLines = Request.ContextAfterLines;

            if (string.IsNullOrEmpty(Request.SearchQuery))

            {
                throw new InvalidOperationException("SearchQuery is required when Mode is Search.");

            }

            if (Request.SearchQuery.Contains('\n') || Request.SearchQuery.Contains('\r'))

            {
                throw new InvalidOperationException(
                    "SearchQuery must not contain line breaks. Search operates line by line."
                );

            }

            switch (Text)

            {
                default:
                    throw new InvalidOperationException(
                        "SearchMode must be one of: Literal, WholeWord, Regex."
                    );

                case "Literal":
                case "WholeWord":
                case "Regex":
                    {
                        if (Number2 is <= 0 or > AbsoluteMaxMatches)

                        {
                            throw new InvalidOperationException(
                                $"MaxMatches must be between 1 and {AbsoluteMaxMatches}."
                            );

                        }

                        if (Request.MatchOffset < 0)

                        {
                            throw new InvalidOperationException(
                                "MatchOffset must be greater than or equal to 0."
                            );

                        }

                        if (Request.ScanStartByte < 0)

                        {
                            throw new InvalidOperationException(
                                "ScanStartByte must be greater than or equal to 0."
                            );

                        }

                        if (ContextBeforeLines is < 0 or > AbsoluteMaxContextLines)

                        {
                            throw new InvalidOperationException(
                                $"ContextBeforeLines must be between 0 and {AbsoluteMaxContextLines}."
                            );

                        }

                        if (ContextAfterLines is < 0 or > AbsoluteMaxContextLines)

                        {
                            throw new InvalidOperationException(
                                $"ContextAfterLines must be between 0 and {AbsoluteMaxContextLines}."
                            );

                        }

                        if (Number is <= 0 or > AbsoluteMaxScanBytes)

                        {
                            throw new InvalidOperationException(
                                $"MaxScanBytes must be between 1 and {AbsoluteMaxScanBytes}."
                            );

                        }

                        if (Text2 is not "Plain" and not "Numbered")

                        {
                            throw new InvalidOperationException(
                                "Search mode supports only Plain or Numbered ContentFormat."
                            );

                        }

                        ValidateNewlineMode(NewlineMode);
                        Encoding Encoding = ResolveEncoding(
                            StreamObject,
                            Request.Encoding,
                            Request.DecodingErrors
                        );
                        SeekPastBOM(StreamObject, Encoding);
                        string NewlineMode2 = ResolveEffectiveNewlineMode(
                            NewlineMode,
                            StreamObject,
                            Encoding
                        );
                        Regex? Pattern =
                            (Text == "Regex")
                                ? new Regex(
                                    Request.SearchQuery,
                                    (!Request.CaseSensitive)
                                        ? RegexOptions.IgnoreCase
                                            | RegexOptions.CultureInvariant
                                        : RegexOptions.None,
                                    TimeSpan.FromSeconds(2L)
                                )
                                : null
                        ;
                        Regex? WholeWordPattern =
                            (Text == "WholeWord")
                                ? new Regex(
                                    "(?<!\\w)" + Regex.Escape(Request.SearchQuery) + "(?!\\w)",
                                    (!Request.CaseSensitive)
                                        ? RegexOptions.IgnoreCase
                                            | RegexOptions.CultureInvariant
                                        : RegexOptions.None,
                                    TimeSpan.FromSeconds(2L)
                                )
                                : null
                        ;
                        if (
                            !string.IsNullOrEmpty(Request.SearchSnapshot)
                            && !IsSyntacticallyValidSnapshot(Request.SearchSnapshot)
                        )

                        {
                            throw new SnapshotException(
                                "InvalidSnapshot",
                                "SearchSnapshot is malformed or corrupted. Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot."
                            );

                        }

                        string CurrentSnapshot = ComputeSnapshotID(
                            StreamObject,
                            HandleFileSize,
                            FullPath,
                            Text,
                            Request.SearchQuery,
                            Request.CaseSensitive,
                            Encoding.WebName,
                            Request.DecodingErrors
                        );
                        ValidateSearchSnapshot(Request.SearchSnapshot, CurrentSnapshot);
                        Stopwatch Stopwatch = Stopwatch.StartNew();
                        Queue<(int, string)> Queue = new();
                        List<string> List = [];
                        List<int> MatchLineIndexes = [];
                        int Number3 = 0;
                        long MatchesSeen = 0;
                        int Number4 = 0;
                        int Number5 = 0;
                        int LastEmittedLineNumber = 0;
                        long? NextScanByteValue = null;
                        bool ScanBoundarySeen = Request.ScanStartByte == 0;
                        bool Flag = false;
                        using StreamReader StreamReader = new(
                            StreamObject,
                            Encoding,
                            detectEncodingFromByteOrderMarks: false,
                            4096,
                            leaveOpen: true
                        );
                        BoundedLineReader LineReader = new(StreamReader, Encoding);
                        long AbsoluteBytes = 0;
                        long RequestBytes = 0;
                        while (true)

                        {
                            long LineStartByte = AbsoluteBytes;

                            if (LineStartByte == Request.ScanStartByte)

                            {

                                ScanBoundarySeen = true;

                            }
                            else if (LineStartByte > Request.ScanStartByte && !ScanBoundarySeen)

                            {

                                throw new InvalidOperationException(
                                    $"ScanStartByte ({Request.ScanStartByte}) does not fall on a line boundary. Restart the search from ScanStartByte 0."
                                );

                            }

                            long LineBudget =
                                LineStartByte < Request.ScanStartByte
                                    ? Math.Max(
                                        0L,
                                        AbsoluteMaxScanBytes - LineStartByte
                                    )
                                    : Number5 > 0
                                        ? AbsoluteMaxScanBytes
                                        : Math.Max(0L, Number - RequestBytes);

                            if (
                                LineStartByte < Request.ScanStartByte && LineBudget <= 0
                            )

                            {
                                throw new InvalidOperationException(
                                    $"ScanStartByte ({Request.ScanStartByte}) is beyond the maximum scannable offset of {AbsoluteMaxScanBytes} bytes. Restart the search from ScanStartByte 0."
                                );

                            }

                            string? Text3 = LineReader.ReadLine(
                                LineBudget,
                                out long LineBytes
                            );

                            if (Text3 == null)

                            {
                                break;

                            }

                            Number4++;
                            AbsoluteBytes += LineBytes;

                            if (LineStartByte < Request.ScanStartByte)

                            {
                                if (ContextBeforeLines > 0)

                                {
                                    Queue.Enqueue((Number4, Text3));

                                    while (Queue.Count > ContextBeforeLines)

                                    {
                                        _ = Queue.Dequeue();

                                    }

                                }

                                continue;

                            }

                            RequestBytes += LineBytes;

                            if (RequestBytes > Number)

                            {
                                if (LineStartByte <= Request.ScanStartByte)

                                {
                                    long MinimumScanBytes =
                                        LineStartByte - Request.ScanStartByte + LineBytes;

                                    throw new InvalidOperationException(
                                        $"MaxScanBytes ({Number}) is too small to scan the next complete line; "
                                        + $"raise MaxScanBytes to at least {MinimumScanBytes} and retry with the same "
                                        + "MatchOffset, ScanStartByte, and SearchSnapshot."
                                    );

                                }

                                Flag = true;
                                NextScanByteValue = LineStartByte;

                                break;

                            }

                            if (
                                (Text == "Regex" || Text == "WholeWord")
                                && Stopwatch.Elapsed > TimeSpan.FromSeconds(10L)
                            )

                            {
                                throw new InvalidOperationException(
                                    "The search pattern took too long to evaluate."
                                );

                            }

                            if (
                                IsSearchMatch(
                                    Text3,
                                    Request.SearchQuery,
                                    Text,
                                    Request.CaseSensitive,
                                    Pattern,
                                    WholeWordPattern
                                )
                            )

                            {
                                MatchesSeen++;

                                if (MatchesSeen <= Request.MatchOffset)

                                {
                                    Number5 = 0;

                                    Queue.Enqueue((Number4, Text3));

                                    while (Queue.Count > ContextBeforeLines)

                                    {
                                        _ = Queue.Dequeue();

                                    }

                                }
                                else

                                {
                                    if (Number3 >= Number2)

                                    {
                                        Flag = true;

                                        break;

                                    }

                                    int FirstBlockLineNumber =
                                        Queue.Count > 0 ? Queue.Peek().Item1 : Number4;

                                    if (
                                        Number3 > 0
                                        && LastEmittedLineNumber > 0
                                        && FirstBlockLineNumber > LastEmittedLineNumber + 1
                                    )

                                    {
                                        List.Add("--");
                                    }

                                    foreach ((int, string) Item in Queue)

                                    {
                                        List.Add(
                                            FormatSingleLine(
                                                Item.Item1,
                                                Item.Item2,
                                                Text2,
                                                NewlineMode2,
                                                IsMatchLine: false
                                            )
                                        );

                                        LastEmittedLineNumber = Item.Item1;

                                    }

                                    MatchLineIndexes.Add(List.Count);
                                    List.Add(
                                        FormatSingleLine(Number4, Text3, Text2, NewlineMode2, IsMatchLine: true)
                                    );

                                    LastEmittedLineNumber = Number4;
                                    Number3++;
                                    Number5 = ContextAfterLines;

                                    Queue.Clear();
                                }

                            }
                            else if (Number5 > 0)

                            {
                                List.Add(
                                    FormatSingleLine(Number4, Text3, Text2, NewlineMode2, IsMatchLine: false)
                                );

                                LastEmittedLineNumber = Number4;
                                Number5--;

                            }
                            else if (ContextBeforeLines > 0)

                            {
                                Queue.Enqueue((Number4, Text3));

                                while (Queue.Count > ContextBeforeLines)

                                {
                                    _ = Queue.Dequeue();

                                }

                            }

                        }

                        if (!ScanBoundarySeen)

                        {

                            throw new InvalidOperationException(
                                $"ScanStartByte ({Request.ScanStartByte}) does not fall on a line boundary. Restart the search from ScanStartByte 0."
                            );

                        }

                        if (
                            !PolicyGuard.TryGetHandleIdentity(
                                "postscan",
                                StreamObject,
                                out string PostScanIdentity,
                                out DateTime PostScanMtime,
                                out int PostScanNativeError
                            )
                        )

                        {
                            throw CreateIdentityFailure(PostScanNativeError);

                        }

                        if (
                            !PolicyGuard.TryGetHandleMetadata(
                                "postscan",
                                StreamObject,
                                out long PostScanSize,
                                out _,
                                out _,
                                out _,
                                out _,
                                out int PostScanMetadataNativeError,
                                out string? PostScanMetadataFailureDetail
                            )
                        )

                        {
                            throw CreateHandleSizeFailure(
                                PostScanMetadataNativeError,
                                PostScanMetadataFailureDetail
                            );

                        }

                        if (
                            PostScanSize != HandleFileSize
                            || !SnapshotPartEquals(
                                PostScanMtime.Ticks.ToString(
                                    "X",
                                    System.Globalization.CultureInfo.InvariantCulture
                                ),
                                CurrentSnapshot.Split(':')[4]
                            )
                            || !SnapshotPartEquals(
                                PostScanIdentity,
                                CurrentSnapshot.Split(':')[5]
                            )
                        )

                        {
                            throw new SnapshotException(
                                "FileChanged",
                                "The file changed during the search, so this page was refused instead of mixing file versions. Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot."
                            );

                        }

                        string Content =
                            (List.Count == 0)
                                ? "No matches found."
                                : string.Join(GetJoinSeparator(NewlineMode2), List)
                        ;
                        return new Result
                        {
                            Path = FullPath,
                            Mode = "Search",
                            FileSizeBytes = HandleFileSize,
                            Encoding = GetEncodingName(Encoding),
                            ContentFormat = Text2,
                            NewlineMode = NewlineMode,
                            MatchCount = Number3,
                            NextMatchOffset = (Flag && Number3 > 0 && NextScanByteValue == null)
                                ? Request.MatchOffset + Number3
                                : null,
                            NextScanByte = NextScanByteValue,
                            SearchSnapshot = CurrentSnapshot,
                            MatchLineIndexes = MatchLineIndexes,
                            Truncated = Flag,
                            Content = Content,
                        };
                    }

            }

        }

        private static bool IsSearchMatch(
            string Line,
            string SearchQuery,
            string SearchMode,
            bool CaseSensitive,
            Regex? Pattern,
            Regex? WholeWordPattern
        )

        {
            return !(SearchMode == "Regex")
                ? SearchMode == "WholeWord"
                    ? WholeWordPattern?.IsMatch(Line) ?? false
                    : Line.Contains(
                        SearchQuery,
                        CaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase
                    )
                : Pattern?.IsMatch(Line) ?? false;

        }

        private sealed class BoundedLineReader

        {
            private int Count;
            private readonly char[] Buffer = new char[4096];
            private int Position;
            private readonly Encoding EncodingObject;
            private readonly StreamReader StreamReaderObject;
            internal BoundedLineReader(StreamReader StreamReaderObject, Encoding EncodingObject)

            {
                this.StreamReaderObject = StreamReaderObject;
                this.EncodingObject = EncodingObject;

            }

            internal bool HasNextLine()

            {
                return Position < Count || StreamReaderObject.Peek() >= 0;

            }

            internal string? ReadLine(long StorageLimitCharacters, out long EstimatedBytes)

            {
                StringBuilder Builder = new();
                long ByteCount = 0;
                bool HasData = false;

                while (true)

                {
                    if (Position >= Count && !FillBuffer())

                    {
                        break;

                    }

                    int Start = Position;
                    int Index = Start;

                    while (Index < Count && Buffer[Index] != '\n' && Buffer[Index] != '\r')

                    {
                        Index++;

                    }

                    if (Index >= Count)

                    {
                        AppendSegment(
                            Builder,
                            Start,
                            Count - Start,
                            StorageLimitCharacters,
                            ref ByteCount
                        );

                        Position = Index;
                        HasData = true;

                        continue;

                    }

                    AppendSegment(
                        Builder,
                        Start,
                        Index - Start,
                        StorageLimitCharacters,
                        ref ByteCount
                    );

                    char Terminator = Buffer[Index];

                    Position = Index + 1;

                    bool ConsumedLineFeed = false;

                    if (Terminator == '\r')

                    {
                        if (Position >= Count)

                        {
                            _ = FillBuffer();

                        }

                        if (Position < Count && Buffer[Position] == '\n')

                        {
                            Position++;
                            ConsumedLineFeed = true;

                        }

                    }

                    EstimatedBytes =
                        ByteCount
                        + EncodingObject.GetByteCount(
                            Terminator == '\r'
                                ? (ConsumedLineFeed ? "\r\n" : "\r")
                                : "\n"
                        );

                    return Builder.ToString();

                }

                if (!HasData)

                {
                    EstimatedBytes = 0;

                    return null;

                }

                EstimatedBytes = ByteCount;

                return Builder.ToString();

            }

            private bool FillBuffer()

            {
                Count = StreamReaderObject.Read(Buffer, 0, Buffer.Length);
                Position = 0;

                return Count > 0;

            }

            private void AppendSegment(
                StringBuilder Builder,
                int Start,
                int Length,
                long StorageLimitCharacters,
                ref long ByteCount
            )

            {
                if (Length <= 0)

                {
                    return;

                }

                ByteCount += EncodingObject.GetByteCount(Buffer.AsSpan(Start, Length));

                long Remaining = StorageLimitCharacters - Builder.Length;

                if (Remaining <= 0)

                {
                    return;

                }

                int AppendCount = (int)Math.Min((long)Length, Remaining);

                _ = Builder.Append(Buffer, Start, AppendCount);

            }

        }

        private static string FormatLines(
            List<string> Lines,
            int StartLineNumber,
            string ContentFormat,
            string NewlineMode
        )

        {
            if (Lines.Count == 0)

            {
                return string.Empty;

            }

            List<string> List = new(Lines.Count);

            for (int Index = 0; Index < Lines.Count; Index++)

            {
                int LineNumber = StartLineNumber + Index;

                List.Add(
                    FormatSingleLine(
                        LineNumber,
                        Lines[Index],
                        ContentFormat,
                        NewlineMode,
                        IsMatchLine: false
                    )
                );
            }

            return string.Join(GetJoinSeparator(NewlineMode), List);

        }

        private static string FormatSingleLine(
            int LineNumber,
            string LineText,
            string ContentFormat,
            string NewlineMode,
            bool IsMatchLine
        )

        {
            string Text = ApplyNewlineMode(LineText, NewlineMode);

            return ContentFormat == "Numbered" ? IsMatchLine ? $">{LineNumber}: {Text}" : $"{LineNumber}: {Text}" : Text;

        }

        private static string ApplyNewlineMode(string Text, string NewlineMode)

        {
            if (NewlineMode == "Preserve")

            {
                return Text;

            }

            string NormalizedText = Text.Replace("\r\n", "\n").Replace("\r", "\n");

            return NewlineMode == "CRLF" ? NormalizedText.Replace("\n", "\r\n") : NormalizedText;

        }

        private static void SeekPastBOM(FileStream StreamObject, Encoding TextEncoding)

        {
            byte[] Array = GetEncodingName(TextEncoding) switch

            {
                "UTF8" => [239, 187, 191],
                "UTF16LE" => [255, 254],
                "UTF16BE" => [254, 255],
                "UTF32LE" => [255, 254, 0, 0],
                "UTF32BE" => [0, 0, 254, 255],
                _ => [],
            };

            _ = StreamObject.Seek(0L, SeekOrigin.Begin);

            if (Array.Length == 0)

            {
                return;

            }

            byte[] Array2 = new byte[Array.Length];
            int Index;
            int Number;

            for (Index = 0; Index < Array2.Length; Index += Number)

            {
                Number = StreamObject.Read(Array2, Index, Array2.Length - Index);

                if (Number == 0)

                {
                    break;

                }

            }

            bool Flag =
                Index == Array.Length
                && Array2.AsSpan().SequenceEqual((ReadOnlySpan<byte>)Array);

            _ = StreamObject.Seek(Flag ? Array.Length : 0, SeekOrigin.Begin);

        }

        private static string ResolveEffectiveNewlineMode(
            string NewlineMode,
            FileStream StreamObject,
            Encoding TextEncoding
        )

        {
            if (NewlineMode != "Preserve")

            {

                return NewlineMode;

            }

            long Position = StreamObject.Position;

            try
            {

                _ = StreamObject.Seek(0L, SeekOrigin.Begin);

                int Number = (int)Math.Min(65536L, StreamObject.Length);

                if (Number <= 0)

                {

                    return "LF";

                }

                byte[] Array = new byte[Number];
                int Index;
                int Number2;

                for (Index = 0; Index < Number; Index += Number2)
                {

                    Number2 = StreamObject.Read(Array, Index, Number - Index);

                    if (Number2 == 0)
                    {

                        break;

                    }

                }

                string EncodingName = GetEncodingName(TextEncoding);

                if (EncodingName == "UTF32LE")
                {

                    for (int UnitIndex = 0; UnitIndex + 3 < Index; UnitIndex += 4)
                    {

                        uint CodeUnit = (uint)(
                            Array[UnitIndex]
                            | (Array[UnitIndex + 1] << 8)
                            | (Array[UnitIndex + 2] << 16)
                            | (Array[UnitIndex + 3] << 24)
                        );

                        if (CodeUnit == 13)
                        {

                            uint Next =
                                UnitIndex + 7 < Index
                                    ? (uint)(
                                        Array[UnitIndex + 4]
                                        | (Array[UnitIndex + 5] << 8)
                                        | (Array[UnitIndex + 6] << 16)
                                        | (Array[UnitIndex + 7] << 24)
                                    )
                                    : 0;

                            return Next == 10 ? "CRLF" : "CR";

                        }

                        if (CodeUnit == 10)
                        {

                            return "LF";

                        }

                    }

                    return "LF";

                }

                if (EncodingName == "UTF32BE")
                {

                    for (int UnitIndex = 0; UnitIndex + 3 < Index; UnitIndex += 4)
                    {

                        uint CodeUnit = (uint)(
                            (Array[UnitIndex] << 24)
                            | (Array[UnitIndex + 1] << 16)
                            | (Array[UnitIndex + 2] << 8)
                            | Array[UnitIndex + 3]
                        );

                        if (CodeUnit == 13)
                        {

                            uint Next =
                                UnitIndex + 7 < Index
                                    ? (uint)(
                                        (Array[UnitIndex + 4] << 24)
                                        | (Array[UnitIndex + 5] << 16)
                                        | (Array[UnitIndex + 6] << 8)
                                        | Array[UnitIndex + 7]
                                    )
                                    : 0;

                            return Next == 10 ? "CRLF" : "CR";

                        }

                        if (CodeUnit == 10)
                        {

                            return "LF";

                        }

                    }

                    return "LF";

                }

                if (EncodingName == "UTF16LE")
                {

                    for (int UnitIndex = 0; UnitIndex + 1 < Index; UnitIndex += 2)
                    {

                        ushort Unit = (ushort)(Array[UnitIndex] | (Array[UnitIndex + 1] << 8));

                        if (Unit == 13)
                        {

                            ushort Next =
                                UnitIndex + 3 < Index
                                    ? (ushort)(
                                        Array[UnitIndex + 2] | (Array[UnitIndex + 3] << 8)
                                    )
                                    : (ushort)0;

                            return Next == 10 ? "CRLF" : "CR";

                        }

                        if (Unit == 10)
                        {

                            return "LF";

                        }

                    }

                    return "LF";

                }

                if (EncodingName == "UTF16BE")
                {

                    for (int UnitIndex = 0; UnitIndex + 1 < Index; UnitIndex += 2)
                    {

                        ushort Unit = (ushort)((Array[UnitIndex] << 8) | Array[UnitIndex + 1]);

                        if (Unit == 13)
                        {

                            ushort Next =
                                UnitIndex + 3 < Index
                                    ? (ushort)(
                                        (Array[UnitIndex + 2] << 8) | Array[UnitIndex + 3]
                                    )
                                    : (ushort)0;

                            return Next == 10 ? "CRLF" : "CR";

                        }

                        if (Unit == 10)
                        {

                            return "LF";

                        }

                    }

                    return "LF";

                }

                for (int ByteIndex = 0; ByteIndex < Index; ByteIndex++)

                {
                    if (Array[ByteIndex] == 13)
                    {

                        return ByteIndex + 1 < Index && Array[ByteIndex + 1] == 10
                            ? "CRLF"
                            : "CR";

                    }

                    if (Array[ByteIndex] == 10)
                    {

                        return "LF";

                    }

                }

                return "LF";

            }
            finally
            {

                _ = StreamObject.Seek(Position, SeekOrigin.Begin);

            }

        }


        private static bool IsLineBoundary(string Text, int Position)

        {
            if (Position <= 0 || Position >= Text.Length)

            {
                return true;
            }

            return Text[Position - 1] == '\n'
                || (Text[Position - 1] == '\r' && Text[Position] != '\n');
        }

        private static int CountLineTerminators(ReadOnlySpan<char> Text)

        {
            int Count = 0;

            for (int Index = 0; Index < Text.Length; Index++)

            {
                if (Text[Index] == '\r')

                {
                    Count++;

                    if (Index + 1 < Text.Length && Text[Index + 1] == '\n')

                    {
                        Index++;
                    }
                }
                else if (Text[Index] == '\n')

                {
                    Count++;
                }
            }

            return Count;
        }

        private static int FindLineStartAtOrAfter(string Text, int Position)

        {
            if (Position <= 0)

            {
                return 0;
            }

            if (IsLineBoundary(Text, Position))

            {
                return Position;
            }

            for (int Index = Position; Index < Text.Length; Index++)

            {
                if (Text[Index] == '\r')

                {
                    return Index + 1 < Text.Length && Text[Index + 1] == '\n'
                        ? Index + 2
                        : Index + 1;
                }

                if (Text[Index] == '\n')

                {
                    return Index + 1;
                }
            }

            return -1;
        }

        private static int FindLastLineStart(string Text)

        {
            for (int Index = Text.Length - 1; Index >= 0; Index--)

            {
                if (Text[Index] == '\n')

                {
                    return Index + 1;
                }

                if (Text[Index] == '\r' && (Index + 1 >= Text.Length || Text[Index + 1] != '\n'))

                {
                    return Index + 1;
                }
            }

            return 0;
        }

        private static string GetJoinSeparator(string NewlineMode)

        {
            return NewlineMode switch
            {
                "CRLF" => "\r\n",
                "CR" => "\r",
                _ => "\n",
            };

        }

        private static void ValidateNewlineMode(string NewlineMode)

        {
            switch (NewlineMode)

            {
                case "Preserve":
                    return;

                case "LF":
                    return;

                case "CRLF":
                    return;

                default:
                    break;

            }

            throw new InvalidOperationException("NewlineMode must be one of: Preserve, LF, CRLF.");

        }

        private static void ValidateMode(string Mode)

        {
            bool Flag = Mode switch

            {
                "Text" or "Lines" or "Tail" or "Bytes" or "Search" or "Metadata" or "Multiple" => true,
                _ => false,
            };

            if (!Flag)

            {
                throw new InvalidOperationException(
                    "Mode must be one of: Text, Lines, Tail, Bytes, Search, Metadata, Multiple."
                );

            }

        }

        private static void ValidateCommonRequest(Request Request, string Mode)

        {
            if (string.IsNullOrWhiteSpace(Request.Path))

            {
                throw new InvalidOperationException("Path is required.");

            }

            bool Flag = NormalizeValue(Request.Encoding, "Auto") switch

            {
                "Auto" or "UTF8" or "UTF16LE" or "UTF16BE" or "UTF32LE" or "UTF32BE" or "ASCII" => true,
                _ => false,
            };

            if (!Flag)

            {
                throw new InvalidOperationException(
                    "Encoding must be one of: Auto, UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, ASCII."
                );

            }

            string Text = NormalizeValue(Request.DecodingErrors, "Replace");

            if (Text is not "Strict" and not "Replace")

            {
                throw new InvalidOperationException("DecodingErrors must be one of: Strict, Replace.");

            }

            string SearchModeValue = NormalizeValue(Request.SearchMode, "Literal");

            if (SearchModeValue is not ("Literal" or "WholeWord" or "Regex"))

            {
                throw new InvalidOperationException(
                    "SearchMode must be one of: Literal, WholeWord, Regex."
                );

            }

            if (
                Request.ContextBeforeLines is < 0
                or > AbsoluteMaxContextLines
            )

            {
                throw new InvalidOperationException(
                    $"ContextBeforeLines must be between 0 and {AbsoluteMaxContextLines}."
                );

            }

            if (
                Request.ContextAfterLines is < 0
                or > AbsoluteMaxContextLines
            )

            {
                throw new InvalidOperationException(
                    $"ContextAfterLines must be between 0 and {AbsoluteMaxContextLines}."
                );

            }

            ValidateNewlineMode(NormalizeValue(Request.NewlineMode, "Preserve"));

            if (
                Request.MaxOutputCharacters.HasValue
                && (
                    Request.MaxOutputCharacters.Value <= 0
                    || Request.MaxOutputCharacters.Value > AbsoluteMaxOutputCharacters
                )
            )

            {
                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );

            }

            if (Mode == "Bytes")

            {
                if (Request.SearchQuery != null || Request.MaxMatches.HasValue)

                {
                    throw new InvalidOperationException(
                        "Search arguments are not valid in Bytes mode."
                    );

                }

                if (
                    Request.StartLine.HasValue
                    || Request.EndLine.HasValue
                    || Request.LineCount.HasValue
                )

                {
                    throw new InvalidOperationException("Line arguments are not valid in Bytes mode.");

                }

            }

            if (Mode == "Search")

            {
                if (Request.StartByte.HasValue || Request.ByteCount.HasValue)

                {
                    throw new InvalidOperationException("Byte arguments are not valid in Search mode.");

                }

                if (
                    Request.StartLine.HasValue
                    || Request.EndLine.HasValue
                    || Request.LineCount.HasValue
                )

                {
                    throw new InvalidOperationException("Line arguments are not valid in Search mode.");

                }

            }

            if (
                Mode == "Metadata"
                && (
                    Request.SearchQuery != null
                    || Request.MaxMatches.HasValue
                    || Request.StartByte.HasValue
                    || Request.ByteCount.HasValue
                    || Request.StartLine.HasValue
                    || Request.EndLine.HasValue
                    || Request.LineCount.HasValue
                )
            )

            {
                throw new InvalidOperationException(
                    "Read-range and search arguments are not valid in Metadata mode."
                );

            }

            if (
                Mode == "Metadata"
                && !string.IsNullOrWhiteSpace(Request.ContentFormat)
                && NormalizeValue(Request.ContentFormat, "Plain") is "Hex" or "Base64"
            )

            {
                throw new InvalidOperationException(
                    "ContentFormat is not valid in Metadata mode."
                );

            }

            if (Mode == "Tail" && (Request.StartLine.HasValue || Request.EndLine.HasValue))

            {
                throw new InvalidOperationException("Line range arguments are not valid in Tail mode.");

            }

            if (
                Mode != "Search"
                && (
                    Request.MatchOffset != 0
                    || Request.ScanStartByte != 0
                    || !string.IsNullOrEmpty(Request.SearchSnapshot)
                )
            )

            {

                throw new InvalidOperationException(
                    "MatchOffset, ScanStartByte, and SearchSnapshot are only valid in Search mode."
                );

            }

            if (
                Mode == "Metadata"
                && !string.IsNullOrWhiteSpace(Request.ContentFormat)
                && NormalizeValue(Request.ContentFormat, "Plain") != "Plain"
            )

            {

                throw new InvalidOperationException(
                    "ContentFormat is not valid in Metadata mode."
                );

            }

            if (Mode == "Bytes" && NormalizeValue(Request.Encoding, "Auto") != "Auto")

            {

                throw new InvalidOperationException(
                    "Encoding is not valid in Bytes mode."
                );

            }

            if (
                Mode == "Bytes"
                && NormalizeValue(Request.NewlineMode, "Preserve") != "Preserve"
            )

            {

                throw new InvalidOperationException(
                    "NewlineMode is not valid in Bytes mode."
                );

            }

            switch (Mode)

            {
                case "Text":
                case "Lines":
                case "Tail":
                    if (Request.SearchQuery != null || Request.MaxMatches.HasValue)

                    {
                        throw new InvalidOperationException(
                            "Search arguments are only valid in Search mode."
                        );

                    }

                    if (Request.StartByte.HasValue || Request.ByteCount.HasValue)

                    {
                        throw new InvalidOperationException(
                            "Byte arguments are only valid in Bytes mode."
                        );

                    }

                    break;

                default:
                    break;

            }

        }

        private static string DetectEncodingName(FileStream StreamObject, string RequestedEncoding)

        {
            string Text = NormalizeValue(RequestedEncoding, "Auto");

            if (Text != "Auto")

            {
                return Text;

            }

            long Position = StreamObject.Position;

            _ = StreamObject.Seek(0L, SeekOrigin.Begin);

            byte[] Array = new byte[4];
            int ReadTotal = 0;

            int Number;

            for (; ReadTotal < Array.Length; ReadTotal += Number)

            {
                Number = StreamObject.Read(Array, ReadTotal, Array.Length - ReadTotal);

                if (Number == 0)

                {
                    break;

                }

            }

            Number = ReadTotal;
            _ = StreamObject.Seek(Position, SeekOrigin.Begin);

            string? BOMName =
                Number >= 4 && Array[0] == byte.MaxValue && Array[1] == 254 && Array[2] == 0 && Array[3] == 0
                    ? "UTF32LE"
                    : Number >= 4 && Array[0] == 0 && Array[1] == 0 && Array[2] == 254 && Array[3] == byte.MaxValue
                    ? "UTF32BE"
                    : Number >= 3 && Array[0] == 239 && Array[1] == 187 && Array[2] == 191
                    ? "UTF8"
                    : Number >= 2 && Array[0] == byte.MaxValue && Array[1] == 254
                    ? "UTF16LE"
                    : Number >= 2 && Array[0] == 254 && Array[1] == byte.MaxValue
                    ? "UTF16BE"
                    : null;

            if (BOMName != null)

            {
                return BOMName;

            }

            _ = StreamObject.Seek(0L, SeekOrigin.Begin);

            byte[] Sample = new byte[1024];
            int SampleTotal = 0;

            for (; SampleTotal < Sample.Length;)

            {
                int ReadNow = StreamObject.Read(
                    Sample,
                    SampleTotal,
                    Sample.Length - SampleTotal
                );

                if (ReadNow == 0)

                {
                    break;

                }

                SampleTotal += ReadNow;

            }

            _ = StreamObject.Seek(Position, SeekOrigin.Begin);

            return PolicyGuard.DetectBOMlessEncoding(Sample.AsSpan(0, SampleTotal)) ?? "UTF8";

        }

        private static Encoding ResolveEncoding(
            FileStream StreamObject,
            string RequestedEncoding,
            string DecodingErrors
        )

        {
            string Text = DetectEncodingName(StreamObject, RequestedEncoding);
            bool Flag = NormalizeValue(DecodingErrors, "Replace") == "Strict";

            return Text switch

            {
                "UTF8" => NewUTF8Encoding(Flag),
                "UTF16LE" => new UnicodeEncoding(bigEndian: false, byteOrderMark: true, Flag),
                "UTF16BE" => new UnicodeEncoding(bigEndian: true, byteOrderMark: true, Flag),
                "UTF32LE" => new UTF32Encoding(bigEndian: false, byteOrderMark: true, Flag),
                "UTF32BE" => new UTF32Encoding(bigEndian: true, byteOrderMark: true, Flag),
                "ASCII" => NewASCIIEncoding(Flag),
                _ => throw new InvalidOperationException(
                    "Encoding must be one of: Auto, UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, ASCII."
                ),
            };

        }

        private static UTF8Encoding NewUTF8Encoding(bool Strict)

        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, Strict);

        }

        private static Encoding NewASCIIEncoding(bool Strict)

        {
            if (!Strict)

            {
                return Encoding.ASCII;

            }

            Encoding ClonedEncoding = (Encoding)Encoding.ASCII.Clone();

            ClonedEncoding.DecoderFallback = DecoderFallback.ExceptionFallback;
            ClonedEncoding.EncoderFallback = EncoderFallback.ExceptionFallback;

            return ClonedEncoding;

        }

        private static string GetEncodingName(Encoding EncodingObject)

        {
            return EncodingObject switch

            {
                UTF8Encoding => "UTF8",
                _ when EncodingObject is UTF32Encoding UTF32Value
                    && UTF32Value.GetPreamble() is { Length: >= 4 } UTF32Preamble
                    && UTF32Preamble[0] == 0
                    && UTF32Preamble[1] == 0 => "UTF32BE",
                UTF32Encoding => "UTF32LE",
                _ when EncodingObject.CodePage == 1201 => "UTF16BE",
                UnicodeEncoding => "UTF16LE",
                _ when EncodingObject.CodePage == Encoding.ASCII.CodePage => "ASCII",
                _ => EncodingObject.WebName.ToUpperInvariant(),
            };

        }

        private static void ApplyOutputLimit(Result Result, Request Request, LimitSettings Limits)

        {
            int Number = Request.MaxOutputCharacters ?? Limits.DefaultMaxOutputCharacters;

            if (Number is <= 0 or > AbsoluteMaxOutputCharacters)

            {
                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );

            }

            if (
                Result.Mode == "Metadata"
                || (Result.Mode == "Search" && Result.MatchCount == 0)
            )

            {

                return;

            }

            if (Result.Content.Length > Number)

            {
                int Number2 = Number;

                if (Number2 > 0 && char.IsHighSurrogate(Result.Content[Number2 - 1]))

                {
                    Number2--;

                }

                if (
                    Number2 > 0
                    && Number2 < Result.Content.Length
                    && Result.Content[Number2 - 1] == '\r'
                    && Result.Content[Number2] == '\n'
                )

                {
                    Number2--;

                }

                if (
                    Result.Mode == "Bytes"
                    && Result.StartByte.HasValue
                    && Result.BytesReturned.HasValue
                )

                {
                    long RepresentedBytes;

                    if (Result.ContentFormat == "Hex")

                    {
                        Number2 -= Number2 % 2;
                        RepresentedBytes = Number2 / 2;

                    }
                    else if (Result.ContentFormat == "Base64")

                    {
                        Number2 -= Number2 % 4;

                        RepresentedBytes = Number2 / 4 * 3L;

                    }
                    else

                    {
                        RepresentedBytes = Result.BytesReturned.Value;

                    }

                    if (RepresentedBytes == 0 && Result.BytesReturned.Value > 0)

                    {
                        int MinimumCharacters = Result.ContentFormat == "Hex" ? 2 : 4;

                        throw new InvalidOperationException(
                            $"MaxOutputCharacters ({Number}) is too small to return a complete {Result.ContentFormat} unit; "
                            + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same StartByte."
                        );

                    }

                    if (RepresentedBytes < Result.BytesReturned.Value)

                    {
                        Result.BytesReturned = RepresentedBytes;
                        Result.NextStartByte = Result.StartByte.Value + RepresentedBytes;

                    }

                }
                else if (
                    (Result.Mode == "Text" || Result.Mode == "Lines" || Result.Mode == "Tail")
                    && Result.StartLine.HasValue
                    && Result.LinesReturned.HasValue
                )

                {
                    int OriginalStartLine = Result.StartLine.Value;

                    if (Result.Mode == "Tail")

                    {

                        int TotalLines = Result.LinesReturned.Value;
                        int EarliestStart = Result.Content.Length - Number;
                        int SuffixStart = FindLineStartAtOrAfter(Result.Content, EarliestStart);

                        if (SuffixStart < 0)

                        {

                            int LastLineStart = FindLastLineStart(Result.Content);
                            int LastLineLength = Result.Content.Length - LastLineStart;

                            if (LastLineLength > Number)

                            {

                                throw new InvalidOperationException(
                                    $"MaxOutputCharacters ({Number}) is too small to return a complete line; "
                                    + $"raise MaxOutputCharacters to at least {LastLineLength} and retry with the same LineCount."
                                );

                            }

                            SuffixStart = LastLineStart;

                        }

                        int DroppedLines = CountLineTerminators(
                            Result.Content.AsSpan()[..SuffixStart]
                        );

                        Result.Content = Result.Content[SuffixStart..];
                        Result.StartLine = OriginalStartLine + DroppedLines;
                        Result.LinesReturned = TotalLines - DroppedLines;
                        Result.NextStartLine = null;
                        Result.Truncated = true;

                        return;

                    }

                    int MinimumCharacters = Result.Content.Length;

                    for (int Index = 0; Index < Result.Content.Length; Index++)

                    {
                        char Current = Result.Content[Index];

                        if (Current is '\r' or '\n')

                        {
                            int TerminatorLength =
                                Current == '\r'
                                && Index + 1 < Result.Content.Length
                                && Result.Content[Index + 1] == '\n'
                                    ? 2
                                    : 1;

                            MinimumCharacters = Index + TerminatorLength;

                            break;

                        }

                    }

                    while (Number2 > 0 && !IsLineBoundary(Result.Content, Number2))

                    {
                        Number2--;
                    }

                    if (Number2 == 0)

                    {
                        throw new InvalidOperationException(
                            $"MaxOutputCharacters ({Number}) is too small to return a complete line; "
                            + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same StartLine and LineCount."
                        );

                    }

                    int CompleteLines = CountLineTerminators(
                        Result.Content.AsSpan()[..Number2]
                    );
                    int LastReturnedLine = OriginalStartLine + CompleteLines - 1;

                    Result.LinesReturned = CompleteLines;
                    Result.EndLine = LastReturnedLine;
                    Result.NextStartLine = OriginalStartLine + CompleteLines;

                }
                else if (Result.Mode == "Search" && Result.MatchCount.HasValue)

                {
                    while (Number2 > 0 && !IsLineBoundary(Result.Content, Number2))

                    {
                        Number2--;
                    }

                    string Candidate = Result.Content[..Number2];
                    int CompleteLines = CountLineTerminators(Candidate);
                    int DeliveredMatches = Result.MatchLineIndexes != null
                        ? Result.MatchLineIndexes.Count(Index => Index < CompleteLines)
                        : Candidate.Split('\n').Count(Line => Line.StartsWith('>'));

                    if (DeliveredMatches == 0)

                    {
                        int MinimumCharacters = Result.Content.Length;

                        if (Result.MatchLineIndexes is { Count: > 0 })

                        {
                            int TargetLine = Result.MatchLineIndexes[0];
                            int SeenLines = 0;

                            for (int Index = 0; Index < Result.Content.Length; Index++)

                            {
                                char Current = Result.Content[Index];

                                if ((Current == '\r' || Current == '\n') && SeenLines == TargetLine)

                                {
                                    MinimumCharacters = Index;

                                    break;

                                }

                                if (Current == '\n')

                                {
                                    SeenLines++;

                                }

                            }

                        }

                        throw new InvalidOperationException(
                            $"MaxOutputCharacters ({Number}) is too small to return a complete line; "
                            + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same "
                            + "MatchOffset, ScanStartByte, and SearchSnapshot."
                        );

                    }

                    Result.MatchCount = DeliveredMatches;

                    Result.NextMatchOffset = Request.MatchOffset + DeliveredMatches;

                }

                Result.Content = Result.Content[..Number2];
                Result.Truncated = true;

            }

        }

        private static string? MintReadSnapshotToken(
            FileStream StreamObject,
            string FinalPath,
            long FileSize,
            string? FullSHA256
        )

        {
            try
            {
                string SnapshotID = ComputeSnapshotID(
                    StreamObject,
                    FileSize,
                    FinalPath,
                    string.Empty,
                    string.Empty,
                    false,
                    string.Empty,
                    string.Empty
                );
                string[] Parts = SnapshotID.Split(':');

                if (Parts.Length != 6)
                {
                    return null;
                }

                if (
                    !ulong.TryParse(
                        Parts[4],
                        System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out ulong MtimeTicks
                    )
                )
                {
                    return null;
                }

                return TokenGuard.MintReadSnapshot(
                    FinalPath,
                    Parts[5],
                    FileSize,
                    (long)MtimeTicks,
                    Parts[1],
                    FullSHA256
                );
            }
            catch (Exception)
            {
                return null;
            }

        }

        private static string ComputeSnapshotID(
            FileStream StreamObject,
            long FileSize,
            string FullPath,
            string SearchMode,
            string SearchQuery,
            bool CaseSensitive,
            string EncodingName,
            string DecodingErrors
        )

        {
            long Position = StreamObject.Position;

            try

            {
                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "presnapshot",
                        StreamObject,
                        out string FileIdentity,
                        out DateTime LastWriteUTC,
                        out int IdentityNativeError
                    )
                )

                {
                    throw CreateIdentityFailure(IdentityNativeError);

                }

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "presnapshot",
                        StreamObject,
                        out long PreSize,
                        out _,
                        out _,
                        out _,
                        out _,
                        out int PreMetadataNativeError,
                        out string? PreMetadataFailureDetail
                    )
                )

                {
                    throw CreateHandleSizeFailure(
                        PreMetadataNativeError,
                        PreMetadataFailureDetail
                    );

                }

                if (PreSize != FileSize)

                {
                    throw new SnapshotException(
                        "FileChanged",
                        "The file changed during snapshot construction, so no snapshot was issued for this file. Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot."
                    );

                }

                using IncrementalHash Hasher = IncrementalHash.CreateHash(
                    HashAlgorithmName.SHA256
                );

                byte[] Buffer = new byte[81920];

                HashExactSnapshotRegion(
                    StreamObject,
                    Hasher,
                    Buffer,
                    0,
                    Math.Min(PreSize, AbsoluteMaxScanBytes),
                    "prefix"
                );

                if (PreSize > AbsoluteMaxScanBytes)

                {
                    long TailStart = Math.Max(AbsoluteMaxScanBytes, PreSize - (1L << 20));
                    long GapLength = TailStart - AbsoluteMaxScanBytes;

                    if (GapLength > 0)

                    {
                        long SampleLength = Math.Min(1L << 20, GapLength);
                        long SampleStart =
                            AbsoluteMaxScanBytes + ((GapLength - SampleLength) / 2);

                        HashExactSnapshotRegion(
                            StreamObject,
                            Hasher,
                            Buffer,
                            SampleStart,
                            SampleLength,
                            "middle"
                        );
                    }

                    HashExactSnapshotRegion(
                        StreamObject,
                        Hasher,
                        Buffer,
                        TailStart,
                        PreSize - TailStart,
                        "tail"
                    );
                }

                string ContentHash = Convert.ToHexString(Hasher.GetCurrentHash())[..16];

                string PathHash = Convert.ToHexString(
                    SHA256.HashData(
                        Encoding.UTF8.GetBytes(FullPath.ToUpperInvariant())
                    )
                )[..16];

                string SearchHash = Convert.ToHexString(
                    SHA256.HashData(
                        Encoding.UTF8.GetBytes(
                            $"{SearchMode}\n{(CaseSensitive ? "1" : "0")}\n{SearchQuery}\n{EncodingName}\n{DecodingErrors.ToUpperInvariant()}"
                        )
                    )
                )[..16];

                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "postsnapshot",
                        StreamObject,
                        out string PostIdentity,
                        out DateTime PostMtime,
                        out int PostIdentityNativeError
                    )
                )

                {
                    throw CreateIdentityFailure(PostIdentityNativeError);

                }

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "postsnapshot",
                        StreamObject,
                        out long PostSize,
                        out _,
                        out _,
                        out _,
                        out _,
                        out int PostMetadataNativeError,
                        out string? PostMetadataFailureDetail
                    )
                )

                {
                    throw CreateHandleSizeFailure(
                        PostMetadataNativeError,
                        PostMetadataFailureDetail
                    );

                }

                if (
                    PostSize != PreSize
                    || !string.Equals(
                        PostIdentity,
                        FileIdentity,
                        StringComparison.OrdinalIgnoreCase
                    )
                    || PostMtime.Ticks != LastWriteUTC.Ticks
                )

                {
                    throw new SnapshotException(
                        "FileChanged",
                        "The file changed during snapshot construction, so no snapshot was issued for this file. Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot."
                    );

                }

                string MtimePart = LastWriteUTC.Ticks.ToString("X", System.Globalization.CultureInfo.InvariantCulture);

                return $"{PreSize}:{ContentHash}:{PathHash}:{SearchHash}:{MtimePart}:{FileIdentity}";

            }
            finally

            {
                _ = StreamObject.Seek(Position, SeekOrigin.Begin);

            }

        }

        private static void HashExactSnapshotRegion(
            FileStream StreamObject,
            IncrementalHash Hasher,
            byte[] Buffer,
            long Start,
            long Length,
            string RegionName
        )

        {
            _ = StreamObject.Seek(Start, SeekOrigin.Begin);

            long Remaining = Length;

            while (Remaining > 0)

            {
                int Read = StreamObject.Read(
                    Buffer,
                    0,
                    (int)Math.Min(Buffer.Length, Remaining)
                );

                if (Read == 0)

                {
                    throw new SnapshotException(
                        "FileChanged",
                        $"Snapshot sampling encountered premature end of file in the {RegionName} region, so no snapshot was issued for this file. Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot."
                    );

                }

                Hasher.AppendData(Buffer, 0, Read);

                Remaining -= Read;

            }

        }

        private static SnapshotException CreateHandleSizeFailure(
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

            Message +=
                ", so the request was refused instead of using path-based metadata.";

            if (!string.IsNullOrEmpty(FailureDetail))

            {
                Message += $" Cause: {FailureDetail}.";

            }

            return new SnapshotException("FileSizeUnavailable", Message);

        }

        private static SnapshotException CreateIdentityFailure(int NativeError)

        {
            return new SnapshotException(
                NativeError != 0 ? "NativeOperationFailed" : "FileIdentityUnavailable",
                NativeError != 0
                    ? $"A verified file identity could not be established for SearchSnapshot (Win32 error {NativeError}), so Search pagination is unavailable for this file."
                    : "A verified file identity could not be established for SearchSnapshot, so Search pagination is unavailable for this file."
            );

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

        private static bool SnapshotPartEquals(string Left, string Right)

        {
            return string.Equals(Left, Right, StringComparison.OrdinalIgnoreCase);

        }

        private static void ValidateSearchSnapshot(string? Supplied, string CurrentSnapshot)

        {
            if (string.IsNullOrEmpty(Supplied))

            {
                return;

            }

            const string Restart =
                "Restart pagination from MatchOffset 0 and ScanStartByte 0 without SearchSnapshot.";

            string[] SuppliedParts = Supplied.Split(':');
            string[] CurrentParts = CurrentSnapshot.Split(':');

            if (SuppliedParts.Length is 2 or 4)

            {
                bool BasicMalformed =
                    !long.TryParse(SuppliedParts[0], out long LegacySize)
                    || LegacySize < 0
                    || !IsSnapshotHexPart(SuppliedParts[1], 16);

                if (BasicMalformed)

                {
                    throw new SnapshotException(
                        "InvalidSnapshot",
                        "SearchSnapshot is malformed or corrupted. " + Restart
                    );

                }

                throw new SnapshotException(
                    "InvalidSnapshot",
                    "SearchSnapshot is a legacy snapshot without full file-identity verification and is no longer accepted; downgraded snapshots are refused. "
                    + Restart
                );

            }

            ulong SuppliedTicks = 0;
            bool MtimeValid =
                SuppliedParts.Length == 6
                && TryParseSnapshotTicks(SuppliedParts[4], out SuppliedTicks);
            bool Malformed =
                SuppliedParts.Length != 6
                || !long.TryParse(SuppliedParts[0], out long SuppliedSize)
                || SuppliedSize < 0
                || !IsSnapshotHexPart(SuppliedParts[1], 16)
                || !IsSnapshotHexPart(SuppliedParts[2], 16)
                || !IsSnapshotHexPart(SuppliedParts[3], 16)
                || !MtimeValid
                || !IsValidSnapshotIdentityPart(SuppliedParts[5]);

            if (Malformed)

            {
                throw new SnapshotException(
                    "InvalidSnapshot",
                    "SearchSnapshot is malformed or corrupted. " + Restart
                );

            }

            if (!SnapshotPartEquals(SuppliedParts[2], CurrentParts[2]))

            {
                throw new SnapshotException(
                    "InvalidSnapshot",
                    "SearchSnapshot belongs to a different file. " + Restart
                );

            }

            bool SizeMatches = SnapshotPartEquals(SuppliedParts[0], CurrentParts[0]);
            bool ContentMatches = SnapshotPartEquals(SuppliedParts[1], CurrentParts[1]);

            if (!SizeMatches || !ContentMatches)

            {
                throw new SnapshotException(
                    "FileChanged",
                    "The file changed since the previous search page. " + Restart
                );

            }

            if (!SnapshotPartEquals(SuppliedParts[3], CurrentParts[3]))

            {
                throw new SnapshotException(
                    "InvalidSnapshot",
                    "SearchSnapshot belongs to a different search (the query or matching options changed). "
                    + Restart
                );

            }

            bool MtimeMatches =
                TryParseSnapshotTicks(CurrentParts[4], out ulong CurrentTicks)
                && SuppliedTicks == CurrentTicks;

            if (
                !MtimeMatches
                || !SnapshotPartEquals(SuppliedParts[5], CurrentParts[5])
            )

            {
                throw new SnapshotException(
                    "FileChanged",
                    "The file changed since the previous search page. " + Restart
                );

            }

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

        private static string ComputeSHA256(FileStream StreamObject)

        {
            _ = StreamObject.Seek(0L, SeekOrigin.Begin);

            return Convert.ToHexString(SHA256.HashData(StreamObject)).ToLowerInvariant();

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
                "TEXT" => "Text",
                "LINES" => "Lines",
                "TAIL" => "Tail",
                "BYTES" => "Bytes",
                "SEARCH" => "Search",
                "METADATA" => "Metadata",
                "LITERAL" => "Literal",
                "WHOLEWORD" => "WholeWord",
                "REGEX" => "Regex",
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
                "PLAIN" => "Plain",
                "NUMBERED" => "Numbered",
                "HEX" => "Hex",
                "BASE64" => "Base64",
                "PRESERVE" => "Preserve",
                "LF" => "LF",
                "CRLF" => "CRLF",
                _ => Text,
            };

        }

        private static Request CloneRequest(Request Request)

        {
            return new Request
            {
                Path = Request.Path,
                Mode = Request.Mode,
                StartLine = Request.StartLine,
                EndLine = Request.EndLine,
                LineCount = Request.LineCount,
                StartByte = Request.StartByte,
                ByteCount = Request.ByteCount,
                MaxScanBytes = Request.MaxScanBytes,
                SearchQuery = Request.SearchQuery,
                SearchMode = Request.SearchMode,
                CaseSensitive = Request.CaseSensitive,
                MaxMatches = Request.MaxMatches,
                MatchOffset = Request.MatchOffset,
                ScanStartByte = Request.ScanStartByte,
                SearchSnapshot = Request.SearchSnapshot,
                ContextBeforeLines = Request.ContextBeforeLines,
                ContextAfterLines = Request.ContextAfterLines,
                Encoding = Request.Encoding,
                DecodingErrors = Request.DecodingErrors,
                ContentFormat = Request.ContentFormat,
                NewlineMode = Request.NewlineMode,
                IncludeMetadata = Request.IncludeMetadata,
                IncludeSHA256 = Request.IncludeSHA256,
                MaxOutputCharacters = Request.MaxOutputCharacters,
            };

        }

        private static LimitSettings ValidateLimits(LimitSettings? Limits)

        {
            return Limits == null
                || Limits.DefaultLineCount < 1
                || Limits.DefaultByteCount < 1
                || Limits.DefaultMaxScanBytes < 1
                || Limits.DefaultMaxOutputCharacters < 1
                || Limits.DefaultMaxMatches < 1
                ? throw new InvalidOperationException("Local configuration is invalid.")
                : Limits;

        }

        private static JsonSerializerOptions CreateJSONOptions()

        {
            return new JsonSerializerOptions
            {
                PropertyNamingPolicy = null,
                WriteIndented = false,
                DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            };

        }

    }

}
