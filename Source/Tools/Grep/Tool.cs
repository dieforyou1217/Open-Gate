using System.ComponentModel;

using System.Text.Json;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.Grep

{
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
                    string? Problem = ValidateArguments(Context.Params);

                    if (Problem == null)
                    {
                        return await Next(Context, CancellationToken);
                    }

                    _ = Diagnostics.RecordFailure("InvalidParameters", Problem);

                    App.Warning(
                        "Grep failed [InvalidParameters]: " + TruncateForLog(Problem, 300)
                    );

                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = Problem }],
                    };

                };

        private static string? ValidateArguments(CallToolRequestParams? Params)

        {
            if (Params == null || Params.Name != "Grep")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] StringFields =
            [
                "Path",
                "Query",
                "SearchMode",
                "IncludePattern",
                "ExcludePattern",
                "OutputMode",
                "DecodingErrors",
                "BinaryPolicy",
                "StartFile",
            ];
            string[] BooleanFields = ["CaseSensitive", "IncludeHidden"];
            string[] IntegerFields =
            [
                "MaxDepth",
                "ContextBeforeLines",
                "ContextAfterLines",
                "MaxMatches",
                "MatchOffset",
                "MaxFiles",
                "MaxOutputCharacters",
            ];
            string[] LongFields = ["MaxScanBytes", "StartByte"];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {
                    continue;

                }

                if (StringFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (Value.ValueKind != JsonValueKind.String)
                    {

                        return $"Invalid request parameters: {FieldName} must be a string.";

                    }

                    continue;
                }

                if (BooleanFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (
                        Value.ValueKind is not JsonValueKind.True
                        and not JsonValueKind.False
                    )
                    {

                        return $"Invalid request parameters: {FieldName} must be a boolean.";

                    }

                    continue;
                }

                if (IntegerFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (
                        Value.ValueKind != JsonValueKind.Number
                        || !Value.TryGetInt32(out _)
                    )
                    {

                        return $"Invalid request parameters: {FieldName} must be an integer.";

                    }

                    continue;
                }

                if (LongFields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (
                        Value.ValueKind != JsonValueKind.Number
                        || !Value.TryGetInt64(out _)
                    )
                    {

                        return $"Invalid request parameters: {FieldName} must be an integer.";

                    }

                }

            }

            return null;

        }

        [McpServerTool(
            Name = "Grep",
            Title = "Grep",
            ReadOnly = true,
            Destructive = false,
            Idempotent = true,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Searches file contents under one local file or directory for a literal, whole-word, or regular-expression query, with glob include/exclude filters, case control, context lines, per-file summaries, and paged results. Hidden, binary, sensitive-named, and undecodable files are handled per the configured permissions and reported when skipped. Editing files and listing directory entries without searching are outside its scope."
        )]

        public static CallToolResult Execute(
            [Description(
                "File or directory to search. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,
            [Description("Text or pattern to search for. Required and non-empty.")]
                string Query,
            [Description("Search mode: Literal, WholeWord, Regex, or RegexMultiline. Default Literal.")]
                string SearchMode = "Literal",
            [Description("Whether matching is case-sensitive. Default false.")]
                bool CaseSensitive = false,
            [Description(
                "Semicolon-separated glob patterns limiting which files are searched, matched against paths relative to Path (for example `**/*.cs;*.md`). Omit to search every file."
            )]
                string? IncludePattern = null,
            [Description("Semicolon-separated glob patterns excluding files, or directories with their contents.")]
                string? ExcludePattern = null,
            [Description("Maximum entry depth when Path is a directory (1 searches files directly in Path). Omit for no explicit limit.")]
                int? MaxDepth = null,
            [Description("Whether hidden and system files are searched. Default false; requires permission.")]
                bool IncludeHidden = false,
            [Description("Context lines emitted before each match block. Default 0.")]
                int ContextBeforeLines = 0,
            [Description("Context lines emitted after each match block. Default 0.")]
                int ContextAfterLines = 0,
            [Description("Maximum matching lines delivered in this page. Defaults to the configured limit.")]
                int? MaxMatches = null,
            [Description(
                "Pagination cursor over matches: pass the previous response's NextMatchOffset to continue. Ignored when StartFile is set (scan resume takes precedence)."
            )]
                int MatchOffset = 0,
            [Description("Maximum files opened and searched. Defaults to the configured limit.")]
                int? MaxFiles = null,
            [Description(
                "Maximum input bytes scanned in total. Defaults to the configured limit."
            )]
                long? MaxScanBytes = null,
            [Description("Output mode: Content, FilesWithMatches, or Count. Default Content.")]
                string OutputMode = "Content",
            [Description("How undecodable bytes are handled: Strict refuses the file, Replace substitutes. Default Replace.")]
                string DecodingErrors = "Replace",
            [Description("How binary files are handled: Skip with a note, or Error. Default Skip.")]
                string BinaryPolicy = "Skip",
            [Description("Maximum characters of result lines returned. Defaults to the configured limit.")]
                int? MaxOutputCharacters = null,
            [Description(
                "Resume cursor file (relative path) from a previous response's NextScanFile; takes precedence over MatchOffset. Omit to start at the beginning."
            )]
                string? StartFile = null,
            [Description("Resume byte offset within StartFile, as previously returned in NextScanByte. Default 0.")]
                long StartByte = 0,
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

                if (!Settings.Tools.Grep)

                {

                    throw new InvalidOperationException(
                        "Grep is disabled by local permissions in Configure Tools."
                    );

                }

                Request ToolRequest = new()
                {
                    Path = Path,
                    Query = Query,
                    SearchMode = SearchMode,
                    CaseSensitive = CaseSensitive,
                    IncludePattern = SplitPatterns(IncludePattern),
                    ExcludePattern = SplitPatterns(ExcludePattern),
                    MaxDepth = MaxDepth,
                    IncludeHidden = IncludeHidden,
                    ContextBeforeLines = ContextBeforeLines,
                    ContextAfterLines = ContextAfterLines,
                    MaxMatches = MaxMatches,
                    MatchOffset = MatchOffset,
                    MaxFiles = MaxFiles,
                    MaxScanBytes = MaxScanBytes,
                    OutputMode = OutputMode,
                    DecodingErrors = DecodingErrors,
                    BinaryPolicy = BinaryPolicy,
                    MaxOutputCharacters = MaxOutputCharacters,
                    StartFile = StartFile,
                    StartByte = StartByte,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = $"Open-Gate: Searched {Result.FilesSearched} files.",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("Grep succeeded.");

                return ToolResult;

            }
            catch (McpException MCPError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Grep failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning("Grep failed [ToolError]: " + TruncateForLog(MCPError.Message, 300));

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
                        Message = "Open-Gate: Grep failed.",
                    }

                );
                (string Category, string Message) =
                    OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                Message = Message
                    .Replace("Read-File refused", "Grep refused", StringComparison.Ordinal)
                    .Replace(
                        "Requested file was not found",
                        "Requested path was not found",
                        StringComparison.Ordinal
                    );
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Grep failed [{Category}] ref={Reference}: "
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

        private static List<string> SplitPatterns(string? Patterns)

        {
            return string.IsNullOrWhiteSpace(Patterns)
                ? []
                : [
                    .. Patterns
                        .Split(
                            ';',
                            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
                        ),
                ];

        }

        private static CallToolResult CreateSuccessResult(Result Result)

        {
            CallToolResult CallToolResult = new();
            List<ContentBlock> Content =
            [
                new TextContentBlock { Text = Result.Content },
            ];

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
