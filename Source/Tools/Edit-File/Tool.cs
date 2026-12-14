using System.ComponentModel;

using System.Text.Json;
using System.Text.Json.Serialization;

using Microsoft.AspNetCore.Http;

using Microsoft.Extensions.DependencyInjection;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Authentication;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.EditFile

{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum EditMode

    {
        ReplaceFile,
        ReplaceText,
        InsertText,
        Append,
        Prepend,
        DeleteText,
        EditLines,
        ReplaceRange,
        RegexReplace,
        Patch,
        MultiOperation,
        Bytes,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum OccurrenceKind

    {
        Single,
        First,
        Last,
        All,
        Nth,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum InsertPositionKind

    {
        Before,
        After,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum TextEncodingKind

    {
        Auto,
        UTF8,
        UTF16LE,
        UTF16BE,
        UTF32LE,
        UTF32BE,
        ASCII,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum DecodingErrorKind

    {
        Replace,
        Strict,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum EditNewlineKind

    {
        Preserve,
        KeepText,
        LF,
        CRLF,
        CR,
    }

    [McpServerToolType]
    internal static class Tool

    {
        internal static readonly McpRequestFilter<
            CallToolRequestParams,
            CallToolResult
        > InvalidParameterFilter =
            Next =>
                async (Context, CancellationToken) =>
                {
                    if (Context.Params?.Name == "Edit-File")

                    {
                        IHttpContextAccessor? Accessor =
                            Context.Services?.GetService<IHttpContextAccessor>();
                        HttpContext? Http = Accessor?.HttpContext;
                        bool TrustedLoopback =
                            (Http?.Items[Service.TrustedLoopbackItemKey] as bool?) == true;
                        string? GrantedScope =
                            Http?.Items[Service.GrantedScopeItemKey] as string;
                        bool HasWriteScope =
                            GrantedScope != null
                            && GrantedScope
                                .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                                .Contains(Service.WriteScope);
                        bool HasReadScope =
                            GrantedScope != null
                            && GrantedScope
                                .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                                .Contains(Service.ReadScope);
                        bool RequiresWriteScope = true;

                        if (
                            Context.Params?.Arguments is { } CallArgumentsForScope
                            && !Service
                                .FindArguments(CallArgumentsForScope, "DryRun")
                                .Any(Argument =>
                                    Argument.Value.ValueKind == JsonValueKind.False
                                )
                        )
                        {
                            RequiresWriteScope = false;
                        }

                        if (
                            !TrustedLoopback
                            && !(RequiresWriteScope ? HasWriteScope : HasWriteScope || HasReadScope)
                        )

                        {
                            string Problem = RequiresWriteScope
                                ? "AccessDenied: Edit-File requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Edit-File locally."
                                : "AccessDenied: Edit-File requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Edit-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Edit-File failed [AccessDenied]: "
                                    + TruncateForLog(Problem, 300)
                            );

                            return new CallToolResult
                            {
                                IsError = true,
                                Content = [new TextContentBlock { Text = Problem }],
                            };

                        }

                    }

                    if (
                        Context.Params?.Name == "Edit-File"
                        && Context.Params.Arguments is { } CallArguments
                    )

                    {
                        foreach (
                            (
                                string LegacyName,
                                string CurrentName
                            ) in new[]
                            {
                                ("OperationsJson", "OperationsJSON"),
                                ("LineEditsJson", "LineEditsJSON"),
                            }

                        )

                        {
                            if (
                                CallArguments.TryGetValue(LegacyName, out JsonElement LegacyValue)
                                && !CallArguments.ContainsKey(CurrentName)
                            )

                            {
                                try

                                {
                                    _ = CallArguments.Remove(LegacyName);
                                    CallArguments[CurrentName] = LegacyValue;

                                }
                                catch (NotSupportedException)

                                {
                                    Dictionary<string, JsonElement> Copy = new(
                                        CallArguments,
                                        StringComparer.Ordinal
                                    )

                                    {
                                        [CurrentName] = LegacyValue,
                                    };

                                    _ = Copy.Remove(LegacyName);
                                    Context.Params.Arguments = Copy;
                                    CallArguments = Copy;

                                }

                            }

                        }

                    }

                    string? ArgumentProblem = ValidateArguments(Context.Params);

                    if (ArgumentProblem == null)

                    {
                        return await Next(Context, CancellationToken);

                    }

                    _ = Diagnostics.RecordFailure("InvalidParameters", ArgumentProblem);

                    App.Warning(
                        "Edit-File failed [InvalidParameters]: "
                            + TruncateForLog(ArgumentProblem, 300)
                    );

                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = ArgumentProblem }],
                    };

                };

        private static string? ValidateArguments(CallToolRequestParams? Params)

        {
            if (Params == null || Params.Name != "Edit-File")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            Dictionary<string, string[]> EnumOptions = new(StringComparer.OrdinalIgnoreCase)

            {
                ["Mode"] =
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
                ],
                ["Occurrence"] = ["Single", "First", "Last", "All", "Nth"],
                ["InsertPosition"] = ["Before", "After"],
                ["Encoding"] =
                [
                    "Auto",
                    "UTF8",
                    "UTF16LE",
                    "UTF16BE",
                    "UTF32LE",
                    "UTF32BE",
                    "ASCII",
                ],
                ["DecodingErrors"] = ["Replace", "Strict"],
                ["NewlineMode"] = ["Preserve", "KeepText", "LF", "CRLF", "CR"],
            };

            string[] Int32Fields =
            [
                "OccurrenceIndex",
                "LineNumber",
                "MaxReplacements",
                "MaxOutputCharacters",
            ];
            string[] Int64Fields = ["StartCharacter", "CharacterLength", "StartByte", "ByteLength"];
            string[] BooleanFields =
            [
                "DryRun",
                "CaseSensitive",
                "WholeWord",
                "IncludeMetadata",
                "IncludePreview",
            ];
            string[] StringFields =
            [
                "Path",
                "Text",
                "ReplacementText",
                "SearchText",
                "NewBytesHex",
                "NewBytesBase64",
                "LineEditsJSON",
                "OperationsJSON",
                "PatchText",
                "ExpectedOriginalSHA256",
                "ReadSnapshotToken",
                "PreviewToken",
            ];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {
                    continue;

                }

                if (EnumOptions.TryGetValue(FieldName, out string[]? Allowed))

                {
                    if (Value.ValueKind != JsonValueKind.String)

                    {
                        return $"Invalid request parameters: {FieldName} must be a string.";

                    }

                    string Text = Value.GetString() ?? string.Empty;

                    if (
                        !Allowed.Any(Option =>
                            string.Equals(Option, Text, StringComparison.OrdinalIgnoreCase)
                        )
                    )

                    {
                        return
                            $"Invalid request parameters: {FieldName} '{TruncateForLog(Text, 50)}' "
                            + $"is not supported. Supported values: {string.Join(", ", Allowed)}."
                        ;

                    }

                }
                else if (Int32Fields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (Value.ValueKind != JsonValueKind.Number)

                    {
                        return $"Invalid request parameters: {FieldName} must be a number.";

                    }

                    if (!Value.TryGetInt32(out _))

                    {
                        return
                            $"Invalid request parameters: {FieldName} must be an integer "
                            + "between -2147483648 and 2147483647."
                        ;

                    }

                }
                else if (Int64Fields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (Value.ValueKind != JsonValueKind.Number)

                    {
                        return $"Invalid request parameters: {FieldName} must be a number.";

                    }

                    if (!Value.TryGetInt64(out _))

                    {
                        return $"Invalid request parameters: {FieldName} must be an integer.";

                    }

                }
                else if (BooleanFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (
                        Value.ValueKind is not JsonValueKind.True
                        and not JsonValueKind.False
                    )

                    {
                        return $"Invalid request parameters: {FieldName} must be a boolean.";

                    }

                }
                else if (StringFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (Value.ValueKind != JsonValueKind.String)

                    {
                        return $"Invalid request parameters: {FieldName} must be a string.";

                    }

                }

            }

            return null;

        }

        [McpServerTool(
            Name = "Edit-File",
            Title = "Edit File",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Edits a single regular file on this local computer through precise, transactional operations: whole-file replacement, exact-text replacement with occurrence controls, insertion at anchors/lines/positions, append/prepend, deletion, line-range edits, character/byte range replacement, regex replacement, unified-diff patches, ordered multi-operation transactions, and binary-safe byte edits. Every commit requires the ExpectedOriginalSHA256 of the file as read beforehand and writes through a same-directory temporary file with an atomic replace; the original is never truncated or partially overwritten. DryRun (the default) previews the unified diff and resulting fingerprints without modifying anything and returns a PreviewToken bound to that exact operation. Presenting ReadSnapshotToken from Read-File binds the edit to the inspected file state. Successful commits to pre-existing files return an UndoToken for verified rollback through Undo-Edit; commits that create a file return no undo token. Encoding, BOM, and newline conventions are detected and preserved; inserted text is verbatim apart from newline-convention conversion. Disabled by default: enable Edit-File in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(
            [Description(
                "File path to edit. Device paths, reserved device names, and alternate data streams are rejected. Append, Prepend, InsertText without a search anchor, and ReplaceFile can create a missing file; all other modes require an existing file."
            )]
                string Path,
            [Description(
                "Edit mode: ReplaceFile, ReplaceText, InsertText, Append, Prepend, DeleteText, EditLines, ReplaceRange, RegexReplace, Patch, MultiOperation, or Bytes."
            )]
                EditMode Mode = EditMode.ReplaceText,
            [Description(
                "True (default) previews the edit without modifying the file. Set false to commit; commits require ExpectedOriginalSHA256."
            )]
                bool DryRun = true,
            [Description(
                "New content for ReplaceFile, Append, Prepend, InsertText, and ReplaceRange. Inserted verbatim apart from newline-convention conversion (include newline characters where needed). Mutually exclusive with NewBytesHex/NewBytesBase64."
            )]
                string? Text = null,
            [Description(
                "Replacement text for ReplaceText (literal) and RegexReplace (with $1-style group substitutions and $$ for a literal dollar)."
            )]
                string? ReplacementText = null,
            [Description(
                "Text to find for ReplaceText, DeleteText, InsertText anchors, and RegexReplace (where it is the regular expression pattern). Empty is rejected."
            )]
                string? SearchText = null,
            [Description(
                "Which match to act on: Single (default; exactly one match required), First, Last, All, or Nth (with OccurrenceIndex)."
            )]
                OccurrenceKind Occurrence = OccurrenceKind.Single,
            [Description("1-based match number for Occurrence = Nth.")]
                int? OccurrenceIndex = null,
            [Description(
                "For InsertText with a SearchText anchor: insert Before or After the matched text (default After)."
            )]
                InsertPositionKind InsertPosition = InsertPositionKind.After,
            [Description(
                "Whether matching distinguishes letter case. Default false (case-insensitive, culture-invariant)."
            )]
                bool CaseSensitive = false,
            [Description(
                "Literal matching only: require non-word boundaries around matches. Not supported with RegexReplace."
            )]
                bool WholeWord = false,
            [Description(
                "1-based line for InsertText: insert before this line (lineCount+1 appends at end of file)."
            )]
                int? LineNumber = null,
            [Description(
                "0-based character offset for InsertText or ReplaceRange (decoded text coordinates)."
            )]
                long? StartCharacter = null,
            [Description("Number of characters replaced by ReplaceRange (0 = pure insertion).")]
                long? CharacterLength = null,
            [Description(
                "0-based byte offset for Bytes mode, ReplaceRange byte variant, or InsertText byte anchor (raw file coordinates, BOM included)."
            )]
                long? StartByte = null,
            [Description(
                "Number of bytes replaced/deleted for Bytes mode and ReplaceRange byte variant (0 = pure insertion)."
            )]
                long? ByteLength = null,
            [Description(
                "New bytes as hexadecimal (even length). Mutually exclusive with NewBytesBase64 and Text."
            )]
                string? NewBytesHex = null,
            [Description(
                "New bytes as Base64. Mutually exclusive with NewBytesHex and Text."
            )]
                string? NewBytesBase64 = null,
            [Description(
                "JSON array of line edits for EditLines mode. Each item: {action: replace|insert|delete|append|prepend, startLine, endLine?, text?} with 1-based lines referring to the original file. Overlapping ranges are rejected."
            )]
                string? LineEditsJSON = null,
            [Description(
                "JSON array of operation objects for MultiOperation mode, applied in order as one transaction. Each item accepts the same fields as this tool's parameters by camelCase name (mode, text, replacementText, searchText, occurrence, occurrenceIndex, insertPosition, caseSensitive, wholeWord, lineNumber, startCharacter, characterLength, startByte, byteLength, newBytesHex, newBytesBase64, lineEditsJson, patchText, maxReplacements). Byte content, ReplaceFile, Bytes, and nested MultiOperation are not supported inside a multi-operation."
            )]
                string? OperationsJSON = null,
            [Description(
                "Unified diff for Patch mode. Context and deleted lines must match the file exactly at the hunk positions."
            )]
                string? PatchText = null,
            [Description(
                "Maximum replacements/insertions/deletions for one request (integer, range 1 to 100000, default 1000)."
            )]
                int? MaxReplacements = null,
            [Description(
                "SHA-256 (64 hex) of the file as last read. Required for commits (DryRun = false); mismatches are refused as stale. Optional for dry runs, where a mismatch is reported as a warning."
            )]
                string? ExpectedOriginalSHA256 = null,
            [Description(
                "ReadSnapshotToken returned by a previous Read-File of this file. When present, the target path, filesystem identity, size, modification time, and content fingerprint are verified against it in both preview and commit; mismatches are refused."
            )]
                string? ReadSnapshotToken = null,
            [Description(
                "PreviewToken returned by the dry-run preview of this exact operation. When present on a commit, it is verified (signature, expiry, target identity, original and intended fingerprints, exact parameters) and consumed; mismatches are refused. Dry runs ignore it and mint a fresh token."
            )]
                string? PreviewToken = null,
            [Description(
                "Text encoding: Auto (default; BOM detection, then UTF-8), UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, or ASCII. The detected encoding and BOM are preserved on write."
            )]
                TextEncodingKind Encoding = TextEncodingKind.Auto,
            [Description(
                "Invalid-sequence handling when decoding the existing file: Strict (default; the edit is refused on undecodable content) or Replace (lossy whole-file re-encode, reported in Warnings)."
            )]
                DecodingErrorKind DecodingErrors = DecodingErrorKind.Strict,
            [Description(
                "Newline handling for inserted/replaced text: Preserve (default; convert to the file's dominant convention), KeepText (verbatim), LF, CRLF, or CR."
            )]
                EditNewlineKind NewlineMode = EditNewlineKind.Preserve,
            [Description(
                "Whether resulting-file timestamps and the read-only flag are included. Default true."
            )]
                bool IncludeMetadata = true,
            [Description(
                "Whether a unified-diff preview is included. Default true."
            )]
                bool IncludePreview = true,
            [Description(
                "Maximum characters in the preview (integer, range 1 to 8000000). Longer previews are truncated."
            )]
                int? MaxOutputCharacters = null,
            IProgress<ProgressNotificationValue>? Progress = null
        )

        {
            try

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 0,
                        Total = 100,
                        Message = "Open-Gate: Validating configuration and path...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();
                if (!Settings.Tools.EditFile)

                {
                    throw new InvalidOperationException(
                        "Edit-File is disabled by local permissions in Configure Tools."
                    );

                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Path = Path,
                        Mode = Mode.ToString(),
                        DryRun = DryRun,
                        Text = Text,
                        ReplacementText = ReplacementText,
                        SearchText = SearchText,
                        Occurrence = Occurrence.ToString(),
                        OccurrenceIndex = OccurrenceIndex,
                        InsertPosition = InsertPosition.ToString(),
                        CaseSensitive = CaseSensitive,
                        WholeWord = WholeWord,
                        LineNumber = LineNumber,
                        StartCharacter = StartCharacter,
                        CharacterLength = CharacterLength,
                        StartByte = StartByte,
                        ByteLength = ByteLength,
                        NewBytesHex = NewBytesHex,
                        NewBytesBase64 = NewBytesBase64,
                        LineEditsJSON = LineEditsJSON,
                        OperationsJSON = OperationsJSON,
                        PatchText = PatchText,
                        MaxReplacements = MaxReplacements,
                        ExpectedOriginalSHA256 = ExpectedOriginalSHA256,
                        ReadSnapshotToken = ReadSnapshotToken,
                        PreviewToken = PreviewToken,
                        Encoding = Encoding.ToString(),
                        DecodingErrors = DecodingErrors.ToString(),
                        NewlineMode = NewlineMode.ToString(),
                        IncludeMetadata = IncludeMetadata,
                        IncludePreview = IncludePreview,
                        MaxOutputCharacters = MaxOutputCharacters,
                    },
                    Settings
                );

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = Result.Committed
                            ? $"Open-Gate: Committed {Mode} edit ({Result.FileSizeAfter} bytes)."
                            : $"Open-Gate: Previewed {Mode} edit (no changes made).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);
                Diagnostics.RecordSuccess(
                    "Edit-File " + Mode + (Result.Committed ? " committed." : " previewed.")
                );
                return ToolResult;
            }
            catch (McpException MCPError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Edit-File failed.",
                    }

                );
                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Edit-File failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
                );
                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = MCPError.Message }],
                };

            }
            catch (Exception ExceptionObject)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Edit-File failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.EditException EditError
                        ? (EditError.Category, EditError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);
                App.Error(
                    $"Edit-File failed [{Category}] ref={Reference}: "
                    + ExceptionObject.GetType().Name
                    + ": "
                    + TruncateForLog(ExceptionObject.Message, 300)
                );
                if (Category == "Internal")

                {
                    Message +=
                        $" Reference {Reference}: report this ID if you contact support; "
                        + "the full error was logged in Open-Gate activity.";

                }

                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = Message }],
                };

            }

        }

        private static CallToolResult CreateSuccessResult(Result Result)

        {
            CallToolResult CallToolResult = new();
            List<ContentBlock> Content = [new TextContentBlock { Text = Result.Preview ?? string.Empty }];

            CallToolResult.Content = Content;

            string Json = JsonSerializer.Serialize(Result);

            CallToolResult.StructuredContent = JsonDocument.Parse(Json).RootElement.Clone();
            CallToolResult.IsError = false;

            return CallToolResult;

        }

        private static string TruncateForLog(string Text, int MaxLength)

        {
            string SingleLine = Text.ReplaceLineEndings(" ").Trim();

            return SingleLine.Length <= MaxLength
                ? SingleLine
                : SingleLine[..MaxLength] + '…';

        }

    }

}
