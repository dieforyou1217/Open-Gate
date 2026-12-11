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
            // Metadata is taken from the opened handle itself when
            // available, so size/timestamps describe the same file
            // object the content is read from, even if the path is
            // replaced mid-request.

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
                // Neither handle metadata nor the opened stream's own
                // length could establish the size of the file actually
                // opened. Refuse with a classified size failure instead
                // of substituting a path-based size, which describes
                // whatever the path points at now — potentially a
                // different file object than the stream supplying the
                // content.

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
                    // Handle size is authoritative whenever the handle
                    // information was read; timestamps enrich per-field
                    // and stay null when that native value is invalid.

                    if (HandleCreatedUTC.HasValue)
                    {
                        Result.CreatedUTC = HandleCreatedUTC.Value.ToString(
                            "O",
                            CultureInfo.InvariantCulture
                        );
                    }
                    if (HandleLastWriteUTC.HasValue)
                    {
                        Result.LastModifiedUTC = HandleLastWriteUTC.Value.ToString(
                            "O",
                            CultureInfo.InvariantCulture
                        );
                    }
                    if (HandleLastAccessUTC.HasValue)
                    {
                        Result.LastAccessUTC = HandleLastAccessUTC.Value.ToString(
                            "O",
                            CultureInfo.InvariantCulture
                        );
                    }
                    if (HandleIsReadOnly.HasValue)
                    {
                        Result.IsReadOnly = HandleIsReadOnly.Value;
                    }
                }
                // When handle metadata is unavailable, optional fields
                // stay null: path-derived timestamps or read-only state
                // are never presented as though they described the
                // opened stream, since the path may have been replaced
                // after the stream was opened.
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

        // Snapshot integrity failures carry their own category so the
        // classifier never misattributes concurrent filesystem changes
        // or identity failures to invalid user input.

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
                IOException IoException => ClassifyIOException(IoException).Category,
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
                    if (List.Count == 0)
                    {
                        // No line has been emitted yet in this page, so a
                        // truncated result would point at a line the same
                        // budget can never reach: fail with the exact
                        // budget that makes progress instead.

                        throw new InvalidOperationException(
                            $"MaxScanBytes ({Num3}) is too small to scan the next complete line; "
                            + $"raise MaxScanBytes to at least {Num7} and retry with the same StartLine."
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
                        // Reaching an explicit EndLine bound completes
                        // the requested range; only a LineCount-window
                        // cut counts as truncation.

                        if (
                            !(Request.EndLine.HasValue && Num8 >= Request.EndLine.Value)
                        )
                        {
                            Flag = true;
                        }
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
                        if (
                            LineReader.HasNextLine()
                            && !(
                                Request.EndLine.HasValue && Num6 >= Request.EndLine.Value
                            )
                        )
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
                        string CurrentSnapshot = ComputeSnapshotId(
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
                            // Discard-phase work is bounded by the
                            // absolute scan ceiling even though it does
                            // not count against this segment's budget:
                            // decoding up to ScanStartByte must terminate
                            // within the same anti-hang bound as scanning.
                            // While draining after-context past the
                            // segment budget, storage is capped by the
                            // absolute ceiling instead of the exhausted
                            // remaining budget — otherwise drained lines
                            // are read back truncated/empty (the budget
                            // check below still bounds scan work).

                            long LineBudget =
                                LineStartByte < Request.ScanStartByte
                                    ? Math.Max(
                                        0L,
                                        AbsoluteMaxScanBytes - LineStartByte
                                    )
                                    : Num5 > 0
                                        ? AbsoluteMaxScanBytes
                                        : Math.Max(0L, Num - RequestBytes);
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
                                if (LineStartByte <= Request.ScanStartByte)
                                {
                                    // The next complete line does not fit
                                    // the remaining scan budget and the
                                    // cursor would not advance: fail with
                                    // the exact budget that makes progress
                                    // instead of returning a stuck cursor.

                                    long MinimumScanBytes =
                                        (LineStartByte - Request.ScanStartByte) + LineBytes;
                                    throw new InvalidOperationException(
                                        $"MaxScanBytes ({Num}) is too small to scan the next complete line; "
                                        + $"raise MaxScanBytes to at least {MinimumScanBytes} and retry with the same "
                                        + "MatchOffset, ScanStartByte, and SearchSnapshot."
                                    );
                                }
                                if (Num5 > 0)
                                {
                                    // Drain pending after-context before
                                    // ending the segment: breaking here
                                    // would drop context lines that the
                                    // next page's discard phase skips
                                    // without ever evaluating. The
                                    // overshoot is bounded by
                                    // ContextAfterLines lines; a new match
                                    // during the drain resets it but counts
                                    // toward MaxMatches, which stops the
                                    // loop at the cap check below.
                                }
                                else
                                {
                                    Flag = true;
                                    NextScanByteValue = LineStartByte;
                                    break;
                                }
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
                        // Re-verify handle identity after scanning: a
                        // writer that changed the file between snapshot
                        // construction and scanning must not yield a page
                        // mixing content from two versions under the old
                        // snapshot. (A writer that changes and restores
                        // everything mid-scan remains the documented
                        // same-user residual.)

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
                            // Size could not be re-established at all:
                            // that is a size failure, not evidence the
                            // file changed during the search.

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
                                    CultureInfo.InvariantCulture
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
            // Fill loop: a single Read may return fewer than 4 bytes
            // before EOF on some filesystems (network redirectors,
            // filter drivers), which would misdetect multi-byte BOMs.

            int Num = 0;
            int ReadTotal = 0;
            for (; ReadTotal < Array.Length; ReadTotal += Num)
            {
                Num = StreamObject.Read(Array, ReadTotal, Array.Length - ReadTotal);
                if (Num == 0)
                {
                    break;
                }
            }
            Num = ReadTotal;
            _ = StreamObject.Seek(Position, SeekOrigin.Begin);
            string? BomName =
                Num >= 4 && Array[0] == byte.MaxValue && Array[1] == 254 && Array[2] == 0 && Array[3] == 0
                    ? "UTF32LE"
                    : Num >= 4 && Array[0] == 0 && Array[1] == 0 && Array[2] == 254 && Array[3] == byte.MaxValue
                    ? "UTF32BE"
                    : Num >= 3 && Array[0] == 239 && Array[1] == 187 && Array[2] == 191
                    ? "UTF8"
                    : Num >= 2 && Array[0] == byte.MaxValue && Array[1] == 254
                    ? "UTF16LE"
                    : Num >= 2 && Array[0] == 254 && Array[1] == byte.MaxValue
                    ? "UTF16BE"
                    : null;
            if (BomName != null)
            {
                return BomName;
            }
            // No BOM: fall back to the shared conservative BOM-less
            // pattern check over a leading sample before defaulting UTF-8.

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
            return PolicyGuard.DetectBomlessEncoding(Sample.AsSpan(0, SampleTotal)) ?? "UTF8";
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
                    if (RepresentedBytes == 0 && Result.BytesReturned.Value > 0)
                    {
                        int MinimumCharacters = Result.ContentFormat == "Hex" ? 2 : 4;
                        throw new InvalidOperationException(
                            $"MaxOutputCharacters ({Num}) is too small to return a complete {Result.ContentFormat} unit; "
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
                    // Line-atomic output (the same contract as Search):
                    // trim back to the last complete line and never return
                    // a fragment. When not even one complete line fits,
                    // fail with the exact minimum instead of returning a
                    // partial line whose continuation repeats it.

                    int MinimumCharacters = Result.Content.Length;
                    for (int Index = 0; Index < Result.Content.Length; Index++)
                    {
                        char Current = Result.Content[Index];
                        if (Current == '\r' || Current == '\n')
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
                    if (Num2 == 0)
                    {
                        throw new InvalidOperationException(
                            $"MaxOutputCharacters ({Num}) is too small to return a complete line; "
                            + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same "
                            + (Result.Mode == "Tail" ? "LineCount." : "StartLine and LineCount.")
                        );
                    }
                    string Candidate = Result.Content[..Num2];
                    int NewlineCount = Candidate.Count('\n');
                    int CompleteLines;
                    int LastReturnedLine;
                    if (Candidate.EndsWith('\n'))
                    {
                        CompleteLines = NewlineCount;
                        LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                        Result.NextStartLine =
                            Result.Mode == "Tail" ? null : OriginalStartLine + CompleteLines;
                    }
                    else if (
                        Num2 < Result.Content.Length
                        && (Result.Content[Num2] == '\n' || Result.Content[Num2] == '\r')
                    )
                    {
                        CompleteLines = NewlineCount + 1;
                        LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                        Result.NextStartLine =
                            Result.Mode == "Tail" ? null : LastReturnedLine + 1;
                    }
                    else
                    {
                        int LastNewline = Result.Content.LastIndexOf('\n', Num2 - 1);
                        int TrimmedCut = LastNewline >= 0 ? LastNewline + 1 : 0;
                        if (TrimmedCut == 0)
                        {
                            throw new InvalidOperationException(
                                $"MaxOutputCharacters ({Num}) is too small to return a complete line; "
                                + $"raise MaxOutputCharacters to at least {MinimumCharacters} and retry with the same "
                                + (Result.Mode == "Tail" ? "LineCount." : "StartLine and LineCount.")
                            );
                        }
                        Num2 = TrimmedCut;
                        CompleteLines = Result.Content.AsSpan()[..Num2].Count('\n');
                        LastReturnedLine = OriginalStartLine + CompleteLines - 1;
                        Result.NextStartLine =
                            Result.Mode == "Tail" ? null : OriginalStartLine + CompleteLines;
                    }
                    Result.LinesReturned = CompleteLines;
                    Result.EndLine = LastReturnedLine;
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
            bool CaseSensitive,
            string EncodingName,
            string DecodingErrors
        )
        {
            // Snapshot identity v3:
            // "{size}:{contentHash}:{pathHash}:{searchHash}:{mtimeTicksHex}:{volumeHex16}-{fileIdHex}"
            // (16 hex chars per hash; volume serial is the full 64-bit
            // value; file ID is 128-bit via FileIdInfo, or the 64-bit
            // basic-info index on the documented fallback). The content
            // hash covers the same opened handle: the prefix up to the
            // absolute scan ceiling, a 1 MiB middle sample from the
            // midpoint of the unsampled interval beyond that prefix,
            // and the final 1 MiB. Same-size rewrites with restored
            // timestamps are therefore detected inside sampled regions;
            // edits in unsampled regions are caught by modification
            // time and file identity unless the timestamp is restored
            // (the documented same-user limitation). The path and
            // search fingerprints let validation distinguish a snapshot
            // belonging to another file or search from an actual
            // modification of this file. Identity retrieval failure
            // aborts issuance (fail closed).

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
                    // Never issue a trusted snapshot backed by placeholder
                    // identity values: without a verifiable handle
                    // identity the continuation guarantees cannot be made.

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
                    // Middle sample taken from the midpoint of the
                    // actually-unsampled interval
                    // [AbsoluteMaxScanBytes, FileSize - 1 MiB), never from
                    // the absolute file midpoint (which lies inside the
                    // already-hashed prefix for files under 1 GiB).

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
                // Path identity is case-insensitive on Windows: casing
                // variants of the same path must not read as a
                // different file.

                string PathHash = Convert.ToHexString(
                    SHA256.HashData(
                        Encoding.UTF8.GetBytes(FullPath.ToUpperInvariant())
                    )
                )[..16];
                // The search fingerprint binds the decoding contract as
                // well as the query: changing Encoding/DecodingErrors
                // between pages changes line boundaries and the
                // ScanStartByte coordinate system, so it is a
                // different search, not a continuation.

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
                    // Size could not be re-established at all: that is
                    // a size failure, not evidence the file changed
                    // during snapshot construction.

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
                string MtimePart = LastWriteUTC.Ticks.ToString("X", CultureInfo.InvariantCulture);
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
            // Exact-read contract: short reads are continued, but a zero
            // read before the region is complete (premature EOF from a
            // concurrent truncation) aborts snapshot issuance instead of
            // hashing a partial region under the original size.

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

        // Size-establishment failures are not identity failures: the
        // opened file may be perfectly identifiable while its size
        // could not be read from the handle. Preserve the native cause
        // (Win32 code and/or the failing operation) so size and
        // identity failures stay distinguishable.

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

        // Cheap structural pre-check so a garbage snapshot is refused
        // before snapshot construction hashes up to the scan ceiling.
        // Full classification (including legacy-downgrade refusal)
        // still happens in ValidateSearchSnapshot.

        private static bool IsSyntacticallyValidSnapshot(string Supplied)
        {
            string[] Parts = Supplied.Split(':');
            if (Parts.Length is 2 or 4)
            {
                return long.TryParse(Parts[0], out long LegacySize)
                    && LegacySize >= 0
                    && IsSnapshotHexPart(Parts[1], 16);
            }
            return Parts.Length == 6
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

        // Classifies snapshot refusal precisely instead of calling every
        // mismatch a file change: malformed/corrupted snapshots, a
        // snapshot belonging to another file, a snapshot from a
        // different search, and an actual modification of this file are
        // reported distinctly. Only the current six-component format
        // (size, content, path, search, modification time, and
        // volume+file identity) is accepted: legacy two- and
        // four-component snapshots — including a current snapshot
        // truncated to drop identity components — are refused as
        // downgrades, never silently validated with weaker guarantees.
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

        // Strict snapshot timestamp parsing: 1–16 hex digits (invariant
        // culture), numeric value within the valid .NET DateTime tick
        // range [0, 3155378975999999999]. The snapshot component is
        // .NET DateTime.Ticks (counting from 0001-01-01), not raw
        // FILETIME (counting from 1601-01-01): a token value of 0 is
        // DateTime.MinValue ticks and is syntactically valid, while a
        // native FILETIME of 0 converts to DateTime ticks
        // 504911232000000000 (hex 0701CE1722770000) before serialization.
        // Comparison is numeric, so case and leading-zero padding
        // normalize instead of mismatching as changed files.

        private static bool TryParseSnapshotTicks(string Value, out ulong Ticks)
        {
            Ticks = 0;
            if (Value.Length == 0 || Value.Length > 16)
            {
                return false;
            }
            if (
                !ulong.TryParse(
                    Value,
                    NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture,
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
