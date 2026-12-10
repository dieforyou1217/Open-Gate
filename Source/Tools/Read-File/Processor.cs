using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ReadFile
{
    internal static class Processor
    {
        // Anti-crash ceilings only: far above any realistic file, they exist
        // so a single read can never exhaust memory or hang the server.
        // Caller-facing maximums were removed; the configured defaults in
        // LimitSettings still paginate typical calls.
        private const int AbsoluteMaxLineCount = 1_000_000;

        private const int AbsoluteMaxByteCount = 8_388_608;

        private const long AbsoluteMaxScanBytes = 536_870_912L;

        private const int AbsoluteMaxOutputCharacters = 8_000_000;

        private const int AbsoluteMaxMatches = 100_000;

        private const int AbsoluteMaxContextLines = 1000;

        internal static Result Execute(Request Request, ServerSettings Settings)
        {
            LimitSettings Limits = ValidateLimits(Settings.Limits);
            // Access is global by default: the ReadFile permission
            // settings ship unrestricted (every capability allowed,
            // sensitive-file blocking off) and only restrict reads when
            // the user explicitly turns them down in Configure
            // Permissions. Windows ACLs still apply at open time, the
            // tool on/off switch in Tool.Execute still applies, and
            // resource limits above still paginate results.
            ReadFilePermissionSettings Permissions =
                Settings.ReadFile
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            string Mode = NormalizeValue(Request.Mode, "Text");
            ValidateMode(Mode);
            ValidateCommonRequest(Request, Limits, Mode);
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
            // Existence is established before the sensitive-file guard so
            // a nonexistent path is diagnosed as not-found (and a
            // directory as a directory), not as a permissions block: the
            // guard cannot verify aliases of a file that does not exist
            // and would otherwise misreport both cases.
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
                Permissions.AllowHiddenOrSystemFiles,
                Permissions.BlockSensitiveFiles || !Permissions.FollowLinks
            );
            if (!Permissions.FollowLinks)
            {
                PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, Text2);
            }
            if (Permissions.BlockSensitiveFiles)
            {
                PolicyGuard.EnsureFileAllowed(FinalPath);
            }
            FileInfo FileInfo = new(Text2);
            // Metadata is taken from the opened handle itself when
            // available, so size/timestamps describe the same file
            // object the content is read from, even if the path is
            // replaced mid-request.
            bool HasHandleMetadata = PolicyGuard.TryGetHandleMetadata(
                StreamObject,
                out long HandleSize,
                out DateTime HandleCreatedUtc,
                out DateTime HandleLastWriteUtc,
                out DateTime HandleLastAccessUtc,
                out bool HandleIsReadOnly
            );
            long EffectiveFileSize = HasHandleMetadata ? HandleSize : FileInfo.Length;
            Result Result = Mode switch
            {
                "Bytes" => Bytes(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    FileInfo,
                    EffectiveFileSize
                ),
                "Metadata" => Metadata(
                    Request,
                    Text2,
                    StreamObject,
                    FileInfo,
                    EffectiveFileSize
                ),
                "Search" => Search(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    FileInfo,
                    EffectiveFileSize
                ),
                "Tail" => Tail(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    FileInfo,
                    EffectiveFileSize
                ),
                "Lines" => Lines(
                    Request,
                    Limits,
                    Text2,
                    StreamObject,
                    FileInfo,
                    EffectiveFileSize
                ),
                _ => Text(Request, Limits, Text2, StreamObject, FileInfo, EffectiveFileSize),
            };
            if (Request.IncludeMetadata && Permissions.AllowMetadata)
            {
                if (HasHandleMetadata)
                {
                    Result.CreatedUTC = HandleCreatedUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.LastModifiedUTC = HandleLastWriteUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.LastAccessUTC = HandleLastAccessUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.IsReadOnly = HandleIsReadOnly;
                }
                else
                {
                    Result.CreatedUTC = FileInfo.CreationTimeUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.LastModifiedUTC = FileInfo.LastWriteTimeUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.LastAccessUTC = FileInfo.LastAccessTimeUtc.ToString(
                        "O",
                        CultureInfo.InvariantCulture
                    );
                    Result.IsReadOnly = FileInfo.IsReadOnly;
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
            }
            ApplyOutputLimit(Result, Request, Limits);
            return Result;
        }

        private sealed class ResponseSerializationException(Exception Inner)
            : Exception("Failed to construct the tool response.", Inner)
        { }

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
                // A serialization failure must never be reported as a
                // configuration or file error (see ClassifyError).
                throw new ResponseSerializationException(Ex);
            }
            CallToolResult.IsError = false;
            return CallToolResult;
        }

        // Structured error classification: every failure is attributed to
        // the stage that actually failed (file, path, permissions,
        // configuration, parameters, decoding, response construction, or
        // an unknown internal fault). Messages keep their established
        // leading text and add the known cause plus a recovery action.
        internal static (string Category, string Message) ClassifyError(Exception ExceptionObject)
        {
            const string ConfigurationMessage =
                "Local configuration is invalid. Read-File refused the request. "
                + "Fix the Open-Gate configuration file or reset it in Open-Gate under Configure Permissions.";
            if (ExceptionObject is McpException McpError)
            {
                return ("ToolError", McpError.Message);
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
                IOException IoException => ClassifyIOException(IoException).Message,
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
                IOException IoException => ClassifyIOException(IoException).Category,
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
            // ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33): the
            // file is open elsewhere with incompatible sharing, so the
            // cause is contention, not a generic read failure.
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
            FileInfo FileInfoObject,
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
            FileInfo FileInfoObject,
            long HandleFileSize
        )
        {
            long ValueOrDefault = Request.StartByte.GetValueOrDefault();
            int Num = Request.ByteCount ?? Limits.DefaultByteCount;
            string Text = NormalizeValue(Request.ContentFormat ?? "Hex", "Hex");
            if (ValueOrDefault < 0)
            {
                throw new InvalidOperationException("StartByte must be greater than or equal to 0.");
            }
            if (Num <= 0)
            {
                throw new InvalidOperationException("ByteCount must be greater than 0.");
            }
            if (Num > AbsoluteMaxByteCount)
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
            byte[] Array = new byte[Num];
            int I;
            int Num2;
            for (I = 0; I < Num; I += Num2)
            {
                Num2 = StreamObject.Read(Array, I, Num - I);
                if (Num2 == 0)
                {
                    break;
                }
            }
            byte[] SubArray = Array[..I];
            string Content =
                (Text == "Base64") ? Convert.ToBase64String(SubArray) : Convert.ToHexString(SubArray)
            ;
            bool Flag = ValueOrDefault + I < HandleFileSize;
            return new Result
            {
                Path = FullPath,
                Mode = "Bytes",
                FileSizeBytes = HandleFileSize,
                Encoding = "Binary",
                ContentFormat = Text,
                NewlineMode = "Preserve",
                StartByte = ValueOrDefault,
                BytesReturned = I,
                Truncated = Flag,
                NextStartByte = Flag ? new long?(ValueOrDefault + I) : null,
                Content = Content,
            };
        }

        private static Result Text(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            FileInfo FileInfoObject,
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
                FileInfoObject,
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
            FileInfo FileInfoObject,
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
                FileInfoObject,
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
            FileInfo FileInfoObject,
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
                FileInfoObject,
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
            FileInfo FileInfoObject,
            long HandleFileSize,
            string ModeName,
            bool UseTail
        )
        {
            int Num = Request.LineCount ?? Limits.DefaultLineCount;
            int Num2 = Request.StartLine ?? 1;
            long Num3 = Request.MaxScanBytes ?? Limits.DefaultMaxScanBytes;
            string Text = NormalizeValue(Request.ContentFormat ?? "Plain", "Plain");
            string NewlineMode = NormalizeValue(Request.NewlineMode, "Preserve");
            if (Num <= 0)
            {
                throw new InvalidOperationException("LineCount must be greater than 0.");
            }
            if (Num > AbsoluteMaxLineCount)
            {
                throw new InvalidOperationException(
                    $"LineCount must be between 1 and {AbsoluteMaxLineCount}."
                );
            }
            if (!UseTail && Num2 <= 0)
            {
                throw new InvalidOperationException("StartLine must be greater than or equal to 1.");
            }
            if (!UseTail && Request.EndLine.HasValue && Request.EndLine.Value < Num2)
            {
                throw new InvalidOperationException(
                    "EndLine must be greater than or equal to StartLine."
                );
            }
            if (Num3 <= 0 || Num3 > AbsoluteMaxScanBytes)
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
            SeekPastBom(StreamObject, Encoding);
            string NewlineMode2 = ResolveEffectiveNewlineMode(NewlineMode, StreamObject, Encoding);
            List<string> List = [];
            int Num4 = 0;
            int Num5 = 0;
            bool Flag = false;
            int Num6 = 0;
            long Num7 = 0L;
            long Num8 = UseTail ? int.MaxValue : (Request.EndLine ?? ((long)Num2 + Num - 1));
            if (!UseTail && Request.EndLine.HasValue && (long)Request.EndLine.Value - Num2 + 1 > Num)
            {
                Num8 = (long)Num2 + Num - 1;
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
                    Math.Max(0L, Num3 - Num7),
                    out long LineBytes
                );
                if (Text2 == null)
                {
                    break;
                }
                Num6++;
                Num7 += LineBytes;
                if (Num7 > Num3)
                {
                    if (UseTail)
                    {
                        throw new InvalidOperationException(
                            $"The file exceeds the MaxScanBytes limit of {Num3} bytes, so the tail cannot be determined reliably. Increase MaxScanBytes."
                        );
                    }
                    Flag = true;
                    break;
                }
                if (UseTail)
                {
                    Queue.Enqueue((Num6, Text2));
                    while (Queue.Count > Num)
                    {
                        _ = Queue.Dequeue();
                        Flag = true;
                    }
                }
                else
                {
                    if (Num6 < Num2)
                    {
                        continue;
                    }
                    if (Num6 > Num8)
                    {
                        Flag = true;
                        break;
                    }
                    if (List.Count == 0)
                    {
                        Num4 = Num6;
                    }
                    List.Add(Text2);
                    Num5 = Num6;
                    if (List.Count >= Num)
                    {
                        if (LineReader.HasNextLine())
                        {
                            Flag = true;
                        }
                        break;
                    }
                }
            }
            if (UseTail)
            {
                List<(int, string)> List3 = [.. Queue];
                if (List3.Count > 0)
                {
                    Num4 = List3[0].Item1;
                    Num5 = List3[^1].Item1;
                    List = [.. List3.Select(((int LineNumber, string Text) Item) => Item.Text)];
                    if (Num4 > 1)
                    {
                        Flag = true;
                    }
                }
            }
            string Content = FormatLines(List, Num4, Text, NewlineMode2);
            return new Result
            {
                Path = FullPath,
                Mode = ModeName,
                FileSizeBytes = HandleFileSize,
                Encoding = GetEncodingName(Encoding),
                ContentFormat = Text,
                NewlineMode = NewlineMode,
                StartLine = (List.Count > 0) ? new int?(Num4) : null,
                EndLine = (List.Count > 0) ? new int?(Num5) : null,
                LinesReturned = List.Count,
                Truncated = Flag,
                NextStartLine = (Flag && !UseTail)
                    ? new int?(Num5 > 0 ? Num5 + 1 : Num6)
                    : null,
                Content = Content,
            };
        }

        private static Result Search(
            Request Request,
            LimitSettings Limits,
            string FullPath,
            FileStream StreamObject,
            FileInfo FileInfoObject,
            long HandleFileSize
        )
        {
            string Text = NormalizeValue(Request.SearchMode, "Literal");
            string NewlineMode = NormalizeValue(Request.NewlineMode, "Preserve");
            string Text2 = NormalizeValue(Request.ContentFormat ?? "Plain", "Plain");
            long Num = Request.MaxScanBytes ?? Limits.DefaultMaxScanBytes;
            int Num2 = Request.MaxMatches ?? Limits.DefaultMaxMatches;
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
                        if (Num2 <= 0 || Num2 > AbsoluteMaxMatches)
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
                        if (ContextBeforeLines < 0 || ContextBeforeLines > AbsoluteMaxContextLines)
                        {
                            throw new InvalidOperationException(
                                $"ContextBeforeLines must be between 0 and {AbsoluteMaxContextLines}."
                            );
                        }
                        if (ContextAfterLines < 0 || ContextAfterLines > AbsoluteMaxContextLines)
                        {
                            throw new InvalidOperationException(
                                $"ContextAfterLines must be between 0 and {AbsoluteMaxContextLines}."
                            );
                        }
                        if (Num <= 0 || Num > AbsoluteMaxScanBytes)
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
                        SeekPastBom(StreamObject, Encoding);
                        string NewlineMode2 = ResolveEffectiveNewlineMode(
                            NewlineMode,
                            StreamObject,
                            Encoding
                        );
                        Regex? Pattern =
                            (Text == "Regex")
                                ? new Regex(
                                    Request.SearchQuery,
                                    (!Request.CaseSensitive) ? RegexOptions.IgnoreCase : RegexOptions.None,
                                    TimeSpan.FromSeconds(2L)
                                )
                                : null
                        ;
                        Regex? WholeWordPattern =
                            (Text == "WholeWord")
                                ? new Regex(
                                    "(?<!\\w)" + Regex.Escape(Request.SearchQuery) + "(?!\\w)",
                                    (!Request.CaseSensitive) ? RegexOptions.IgnoreCase : RegexOptions.None,
                                    TimeSpan.FromSeconds(2L)
                                )
                                : null
                        ;
                        Stopwatch Stopwatch = Stopwatch.StartNew();
                        string CurrentSnapshot = ComputeSnapshotId(
                            StreamObject,
                            HandleFileSize,
                            FullPath,
                            Text,
                            Request.SearchQuery,
                            Request.CaseSensitive
                        );
                        ValidateSearchSnapshot(Request.SearchSnapshot, CurrentSnapshot);
                        Queue<(int, string)> Queue = new();
                        List<string> List = [];
                        List<int> MatchLineIndexes = [];
                        int Num3 = 0;
                        long MatchesSeen = 0;
                        int Num4 = 0;
                        int Num5 = 0;
                        int LastEmittedLineNumber = 0;
                        long? NextScanByteValue = null;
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
                            string? Text3 = LineReader.ReadLine(
                                Math.Max(0L, Num - RequestBytes),
                                out long LineBytes
                            );
                            if (Text3 == null)
                            {
                                break;
                            }
                            Num4++;
                            AbsoluteBytes += LineBytes;
                            if (LineStartByte < Request.ScanStartByte)
                            {
                                // Scan-continuation discard phase: line
                                // numbering is preserved, matches here
                                // belong to earlier scan pages and do not
                                // count against this request's budget.
                                // Lines still slide through the
                                // before-context queue so the first match
                                // in this segment gets its own preceding
                                // context.
                                if (ContextBeforeLines > 0)
                                {
                                    Queue.Enqueue((Num4, Text3));
                                    while (Queue.Count > ContextBeforeLines)
                                    {
                                        _ = Queue.Dequeue();
                                    }
                                }
                                continue;
                            }
                            RequestBytes += LineBytes;
                            if (RequestBytes > Num)
                            {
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
                                    // Paging: this match belongs to an
                                    // earlier page. Do not emit it or its
                                    // after-context, but slide the
                                    // before-context queue through it so
                                    // the next emitted match gets its own
                                    // preceding lines (adjacent matches
                                    // are context for each other).
                                    Num5 = 0;
                                    Queue.Enqueue((Num4, Text3));
                                    while (Queue.Count > ContextBeforeLines)
                                    {
                                        _ = Queue.Dequeue();
                                    }
                                }
                                else
                                {
                                    if (Num3 >= Num2)
                                    {
                                        Flag = true;
                                        break;
                                    }
                                    int FirstBlockLineNumber =
                                        Queue.Count > 0 ? Queue.Peek().Item1 : Num4;
                                    if (
                                        Num3 > 0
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
                                        FormatSingleLine(Num4, Text3, Text2, NewlineMode2, IsMatchLine: true)
                                    );
                                    LastEmittedLineNumber = Num4;
                                    Num3++;
                                    Num5 = ContextAfterLines;
                                    Queue.Clear();
                                }
                            }
                            else if (Num5 > 0)
                            {
                                List.Add(
                                    FormatSingleLine(Num4, Text3, Text2, NewlineMode2, IsMatchLine: false)
                                );
                                LastEmittedLineNumber = Num4;
                                Num5--;
                            }
                            else if (ContextBeforeLines > 0)
                            {
                                Queue.Enqueue((Num4, Text3));
                                while (Queue.Count > ContextBeforeLines)
                                {
                                    _ = Queue.Dequeue();
                                }
                            }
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
                            MatchCount = Num3,
                            NextMatchOffset = (Flag && Num3 > 0 && NextScanByteValue == null)
                                ? Request.MatchOffset + Num3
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
            private readonly StreamReader StreamReaderObject;
            private readonly Encoding EncodingObject;
            private readonly char[] Buffer = new char[4096];
            private int Position;
            private int Count;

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
                    HasData = true;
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
                Builder.Append(Buffer, Start, AppendCount);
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
            for (int I = 0; I < Lines.Count; I++)
            {
                int LineNumber = StartLineNumber + I;
                List.Add(
                    FormatSingleLine(
                        LineNumber,
                        Lines[I],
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

        private static void SeekPastBom(FileStream StreamObject, Encoding TextEncoding)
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
            int I;
            int Num;
            for (I = 0; I < Array2.Length; I += Num)
            {
                Num = StreamObject.Read(Array2, I, Array2.Length - I);
                if (Num == 0)
                {
                    break;
                }
            }
            bool Flag =
                I == Array.Length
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
                int Num = (int)Math.Min(65536L, StreamObject.Length);
                if (Num <= 0)
                {
                    return "LF";
                }
                byte[] Array = new byte[Num];
                int I;
                int Num2;
                for (I = 0; I < Num; I += Num2)
                {
                    Num2 = StreamObject.Read(Array, I, Num - I);
                    if (Num2 == 0)
                    {
                        break;
                    }
                }
                string EncodingName = GetEncodingName(TextEncoding);
                if (EncodingName == "UTF32LE")
                {
                    for (int J = 0; J + 3 < I; J += 4)
                    {
                        uint CodeUnit = (uint)(
                            Array[J]
                            | (Array[J + 1] << 8)
                            | (Array[J + 2] << 16)
                            | (Array[J + 3] << 24)
                        );
                        if (CodeUnit == 10)
                        {
                            uint Previous =
                                J >= 4
                                    ? (uint)(
                                        Array[J - 4]
                                        | (Array[J - 3] << 8)
                                        | (Array[J - 2] << 16)
                                        | (Array[J - 1] << 24)
                                    )
                                    : 0;
                            return Previous == 13 ? "CRLF" : "LF";
                        }
                    }
                    return "LF";
                }
                if (EncodingName == "UTF32BE")
                {
                    for (int K = 0; K + 3 < I; K += 4)
                    {
                        uint CodeUnit = (uint)(
                            (Array[K] << 24)
                            | (Array[K + 1] << 16)
                            | (Array[K + 2] << 8)
                            | Array[K + 3]
                        );
                        if (CodeUnit == 10)
                        {
                            uint Previous =
                                K >= 4
                                    ? (uint)(
                                        (Array[K - 4] << 24)
                                        | (Array[K - 3] << 16)
                                        | (Array[K - 2] << 8)
                                        | Array[K - 1]
                                    )
                                    : 0;
                            return Previous == 13 ? "CRLF" : "LF";
                        }
                    }
                    return "LF";
                }
                if (EncodingName == "UTF16LE")
                {
                    for (int J = 0; J + 1 < I; J += 2)
                    {
                        if ((ushort)(Array[J] | (Array[J + 1] << 8)) == 10)
                        {
                            return (
                                ((J >= 2) ? ((ushort)(Array[J - 2] | (Array[J - 1] << 8))) : 0) == 13
                            )
                                ? "CRLF"
                                : "LF";
                        }
                    }
                    return "LF";
                }
                if (EncodingName == "UTF16BE")
                {
                    for (int K = 0; K + 1 < I; K += 2)
                    {
                        if ((ushort)((Array[K] << 8) | Array[K + 1]) == 10)
                        {
                            return (
                                ((K >= 2) ? ((ushort)((Array[K - 2] << 8) | Array[K - 1])) : 0) == 13
                            )
                                ? "CRLF"
                                : "LF";
                        }
                    }
                    return "LF";
                }
                for (int L = 0; L < I; L++)
                {
                    if (Array[L] == 10)
                    {
                        return (L > 0 && Array[L - 1] == 13) ? "CRLF" : "LF";
                    }
                }
                return "LF";
            }
            finally
            {
                _ = StreamObject.Seek(Position, SeekOrigin.Begin);
            }
        }

        private static string GetJoinSeparator(string NewlineMode)
        {
            return !(NewlineMode == "CRLF") ? "\n" : "\r\n";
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
                "Text" or "Lines" or "Tail" or "Bytes" or "Search" or "Metadata" => true,
                _ => false,
            };
            if (!Flag)
            {
                throw new InvalidOperationException(
                    "Mode must be one of: Text, Lines, Tail, Bytes, Search, Metadata."
                );
            }
        }

        private static void ValidateCommonRequest(Request Request, LimitSettings Limits, string Mode)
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
                Request.ContextBeforeLines < 0
                || Request.ContextBeforeLines > AbsoluteMaxContextLines
            )
            {
                throw new InvalidOperationException(
                    $"ContextBeforeLines must be between 0 and {AbsoluteMaxContextLines}."
                );
            }
            if (
                Request.ContextAfterLines < 0
                || Request.ContextAfterLines > AbsoluteMaxContextLines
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
                && NormalizeValue(Request.ContentFormat, "Plain") != "Plain"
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
            int Num = StreamObject.Read(Array, 0, Array.Length);
            _ = StreamObject.Seek(Position, SeekOrigin.Begin);
            return Num >= 4 && Array[0] == byte.MaxValue && Array[1] == 254 && Array[2] == 0 && Array[3] == 0
                ? "UTF32LE"
                : Num >= 4 && Array[0] == 0 && Array[1] == 0 && Array[2] == 254 && Array[3] == byte.MaxValue
                ? "UTF32BE"
                : Num >= 3 && Array[0] == 239 && Array[1] == 187 && Array[2] == 191
                ? "UTF8"
                : Num >= 2 && Array[0] == byte.MaxValue && Array[1] == 254
                ? "UTF16LE"
                : Num >= 2 && Array[0] == 254 && Array[1] == byte.MaxValue ? "UTF16BE" : "UTF8";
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
                _ when EncodingObject is UTF32Encoding Utf32Encoding
                    && Utf32Encoding.GetPreamble() is { Length: >= 4 } Utf32Preamble
                    && Utf32Preamble[0] == 0
                    && Utf32Preamble[1] == 0 => "UTF32BE",
                UTF32Encoding => "UTF32LE",
                _ when EncodingObject.CodePage == 1201 => "UTF16BE",
                UnicodeEncoding => "UTF16LE",
                _ when EncodingObject.CodePage == Encoding.ASCII.CodePage => "ASCII",
                _ => EncodingObject.WebName.ToUpperInvariant(),
            };
        }

        private static void ApplyOutputLimit(Result Result, Request Request, LimitSettings Limits)
        {
            int Num = Request.MaxOutputCharacters ?? Limits.DefaultMaxOutputCharacters;
            if (Num <= 0 || Num > AbsoluteMaxOutputCharacters)
            {
                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );
            }
            if (Result.Content.Length > Num)
            {
                int Num2 = Num;
                if (Num2 > 0 && char.IsHighSurrogate(Result.Content[Num2 - 1]))
                {
                    Num2--;
                }
                // Never split a CRLF pair: if the cut lands between '\r'
                // and '\n', back off the lone '\r' so the returned text
                // ends at a complete line (or at the line's last
                // character, whose terminator is then excluded whole).
                if (
                    Num2 > 0
                    && Num2 < Result.Content.Length
                    && Result.Content[Num2 - 1] == '\r'
                    && Result.Content[Num2] == '\n'
                )
                {
                    Num2--;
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
                        Num2 -= Num2 % 2;
                        RepresentedBytes = Num2 / 2;
                    }
                    else if (Result.ContentFormat == "Base64")
                    {
                        Num2 -= Num2 % 4;
                        RepresentedBytes = (Num2 / 4) * 3L;
                    }
                    else
                    {
                        RepresentedBytes = Result.BytesReturned.Value;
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
                    if (Num2 == 0)
                    {
                        Result.StartLine = null;
                        Result.EndLine = null;
                        Result.LinesReturned = 0;
                        Result.NextStartLine = OriginalStartLine;
                    }
                    else
                    {
                        string Candidate = Result.Content[..Num2];
                        int NewlineCount = Candidate.Count('\n');
                        int CompleteLines;
                        int LastReturnedLine;
                        if (Candidate.EndsWith('\n'))
                        {
                            CompleteLines = NewlineCount;
                            LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                            Result.NextStartLine = OriginalStartLine + CompleteLines;
                        }
                        else if (
                            Num2 < Result.Content.Length
                            && (Result.Content[Num2] == '\n' || Result.Content[Num2] == '\r')
                        )
                        {
                            CompleteLines = NewlineCount + 1;
                            LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                            Result.NextStartLine = LastReturnedLine + 1;
                        }
                        else
                        {
                            CompleteLines = NewlineCount + 1;
                            LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                            Result.NextStartLine = LastReturnedLine;
                        }
                        Result.LinesReturned = CompleteLines;
                        Result.EndLine = LastReturnedLine;
                    }
                }
                else if (Result.Mode == "Search" && Result.MatchCount.HasValue)
                {
                    // Never end a search page mid-line: trim back to the
                    // last complete line so clients never receive a
                    // partial match or context fragment, a split
                    // line-number prefix, or half of a CRLF pair. A
                    // candidate already ending exactly at a line
                    // terminator is complete as-is and is not trimmed.
                    if (
                        Num2 < Result.Content.Length
                        && Num2 > 0
                        && Result.Content[Num2 - 1] != '\n'
                        && Result.Content[Num2] != '\n'
                        && Result.Content[Num2] != '\r'
                    )
                    {
                        int LastNewline = Result.Content.LastIndexOf('\n', Num2 - 1);
                        if (LastNewline >= 0)
                        {
                            Num2 = LastNewline + 1;
                        }
                    }
                    // Recount matches whose complete formatted line
                    // survived output truncation, for both Plain and
                    // Numbered formats, so NextMatchOffset never advances
                    // past a match that was selected but not delivered.
                    // A candidate that ends exactly at the last character
                    // of a line (separator excluded) also counts that
                    // line as complete.
                    string Candidate = Result.Content[..Num2];
                    int CompleteLines;
                    if (Candidate.EndsWith('\n'))
                    {
                        CompleteLines = Candidate.Count('\n');
                    }
                    else if (
                        Num2 < Result.Content.Length
                        && (Result.Content[Num2] == '\n' || Result.Content[Num2] == '\r')
                    )
                    {
                        CompleteLines = Candidate.Count('\n') + 1;
                    }
                    else
                    {
                        CompleteLines = Candidate.Count('\n');
                    }
                    int DeliveredMatches = Result.MatchLineIndexes != null
                        ? Result.MatchLineIndexes.Count(Index => Index < CompleteLines)
                        : Candidate.Split('\n').Count(Line => Line.StartsWith('>'));
                    if (DeliveredMatches == 0)
                    {
                        // No complete match line fits within the output
                        // budget (only context, a fragment, or nothing
                        // would be returned). Returning that page would
                        // either split a line or repeat identically
                        // forever with an unchanged cursor, so fail with
                        // an actionable error instead: the caller raises
                        // MaxOutputCharacters and retries with the same
                        // continuation state, losing and duplicating
                        // nothing.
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
                            $"MaxOutputCharacters ({Num}) is too small to return a complete line; "
                            + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same "
                            + "MatchOffset, ScanStartByte, and SearchSnapshot."
                        );
                    }
                    Result.MatchCount = DeliveredMatches;
                    // Always (re)set the cursor from delivered matches
                    // when output was cut: the search loop may not have
                    // flagged truncation (EOF reached exactly at the
                    // match cap), yet selected-but-undelivered matches
                    // remain whenever content was cut here.
                    Result.NextMatchOffset = Request.MatchOffset + DeliveredMatches;
                }
                Result.Content = Result.Content[..Num2];
                Result.Truncated = true;
            }
        }

        private static string ComputeSnapshotId(
            FileStream StreamObject,
            long FileSize,
            string FullPath,
            string SearchMode,
            string SearchQuery,
            bool CaseSensitive
        )
        {
            // Snapshot identity v2: "{size}:{contentHash}:{pathHash}:{searchHash}"
            // (16 hex chars per hash). The content hash is over the same
            // opened handle (bounded by the absolute scan ceiling), so a
            // same-size rewrite with restored timestamps is still
            // detected; the path and search fingerprints let validation
            // distinguish a snapshot belonging to another file or search
            // from an actual modification of this file.
            long Position = StreamObject.Position;
            try
            {
                _ = StreamObject.Seek(0L, SeekOrigin.Begin);
                long Remaining = Math.Min(FileSize, AbsoluteMaxScanBytes);
                using IncrementalHash Hasher = IncrementalHash.CreateHash(
                    HashAlgorithmName.SHA256
                );
                byte[] Buffer = new byte[81920];
                while (Remaining > 0)
                {
                    int Read = StreamObject.Read(
                        Buffer,
                        0,
                        (int)Math.Min(Buffer.Length, Remaining)
                    );
                    if (Read == 0)
                    {
                        break;
                    }
                    Hasher.AppendData(Buffer, 0, Read);
                    Remaining -= Read;
                }
                string ContentHash = Convert.ToHexString(Hasher.GetCurrentHash())[..16];
                string PathHash = Convert.ToHexString(
                    SHA256.HashData(Encoding.UTF8.GetBytes(FullPath))
                )[..16];
                string SearchHash = Convert.ToHexString(
                    SHA256.HashData(
                        Encoding.UTF8.GetBytes(
                            $"{SearchMode}\n{(CaseSensitive ? "1" : "0")}\n{SearchQuery}"
                        )
                    )
                )[..16];
                return $"{FileSize}:{ContentHash}:{PathHash}:{SearchHash}";
            }
            finally
            {
                _ = StreamObject.Seek(Position, SeekOrigin.Begin);
            }
        }

        private static bool IsSnapshotHexPart(string Value, int Length)
        {
            return Value.Length == Length && Value.All(Uri.IsHexDigit);
        }

        private static bool SnapshotPartEquals(string Left, string Right)
        {
            return string.Equals(Left, Right, StringComparison.OrdinalIgnoreCase);
        }

        // Classifies snapshot refusal precisely instead of calling every
        // mismatch a file change: malformed/corrupted snapshots, a
        // snapshot belonging to another file, a snapshot from a
        // different search, and an actual modification of this file are
        // reported distinctly. Legacy two-part snapshots (size:hash,
        // issued before path/search fingerprints existed) cannot
        // distinguish modification from a foreign file and say so.
        // Every refusal is a hard error: no partial or mixed results.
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
            bool Malformed =
                SuppliedParts.Length is not (2 or 4)
                || !long.TryParse(SuppliedParts[0], out long SuppliedSize)
                || SuppliedSize < 0
                || !IsSnapshotHexPart(SuppliedParts[1], 16)
                || (
                    SuppliedParts.Length == 4
                    && (!IsSnapshotHexPart(SuppliedParts[2], 16) || !IsSnapshotHexPart(SuppliedParts[3], 16))
                );
            if (Malformed)
            {
                throw new InvalidOperationException(
                    "SearchSnapshot is malformed or corrupted. " + Restart
                );
            }
            bool SizeMatches = SnapshotPartEquals(SuppliedParts[0], CurrentParts[0]);
            bool ContentMatches = SnapshotPartEquals(SuppliedParts[1], CurrentParts[1]);
            if (SuppliedParts.Length == 4)
            {
                if (!SnapshotPartEquals(SuppliedParts[2], CurrentParts[2]))
                {
                    throw new InvalidOperationException(
                        "SearchSnapshot belongs to a different file. " + Restart
                    );
                }
                if (!SizeMatches || !ContentMatches)
                {
                    throw new InvalidOperationException(
                        "The file changed since the previous search page. " + Restart
                    );
                }
                if (!SnapshotPartEquals(SuppliedParts[3], CurrentParts[3]))
                {
                    throw new InvalidOperationException(
                        "SearchSnapshot belongs to a different search (the query or matching options changed). "
                        + Restart
                    );
                }
                return;
            }
            if (!SizeMatches || !ContentMatches)
            {
                throw new InvalidOperationException(
                    "The file changed since the previous search page, or this snapshot belongs to another file. "
                    + Restart
                );
            }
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
            if (
                Limits == null
                || Limits.DefaultLineCount < 1
                || Limits.DefaultByteCount < 1
                || Limits.DefaultMaxScanBytes < 1
                || Limits.DefaultMaxOutputCharacters < 1
                || Limits.DefaultMaxMatches < 1
            )
            {
                throw new InvalidOperationException("Local configuration is invalid.");
            }
            return Limits;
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
