using System.ComponentModel;

using System.Text.Json;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.ListDirectory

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
                        "List-Directory failed [InvalidParameters]: " + TruncateForLog(Problem, 300)
                    );

                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = Problem }],
                    };

                };

        private static string? ValidateArguments(CallToolRequestParams? Params)

        {
            if (Params == null || Params.Name != "List-Directory")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] StringFields = ["Path", "Pattern", "ExcludePattern", "SortBy", "StartAfter", "StartAfterScan"];
            string[] BooleanFields =
            [
                "Recursive",
                "IncludeFiles",
                "IncludeDirectories",
                "IncludeLinks",
                "IncludeHidden",
                "IncludeMetadata",
                "Descending",
            ];
            string[] IntegerFields = ["MaxDepth", "MaxEntries", "MaxScanEntries"];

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

                }

            }

            return null;

        }

        [McpServerTool(
            Name = "List-Directory",
            Title = "List Directory",
            ReadOnly = true,
            Destructive = false,
            Idempotent = true,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Lists files and directories under one local directory with optional recursive traversal, glob include/exclude filters, entry-kind and hidden filtering, sorting, metadata, and paged results. Paths are validated against the configured permissions and sensitive names are skipped when blocking is enabled. Reading file contents, editing, and searching inside files are outside its scope."
        )]

        public static CallToolResult Execute(
            [Description(
                "Directory to list (or a single file to describe). Defaults to the current working directory. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path = ".",
            [Description(
                "Semicolon-separated include glob patterns matched against paths relative to Path, with `**` for any depth (for example `**/*.cs;*.md`). Omit to include everything."
            )]
                string? Pattern = null,
            [Description(
                "Semicolon-separated exclude glob patterns; matching entries, and matching directories with their contents, are skipped."
            )]
                string? ExcludePattern = null,
            [Description("Whether to walk subdirectories. Default false.")]
                bool Recursive = false,
            [Description(
                "Maximum directory depth when Recursive is true (1 lists direct children). Omit for no explicit limit."
            )]
                int? MaxDepth = null,
            [Description("Whether files are listed. Default true.")]
                bool IncludeFiles = true,
            [Description("Whether directories are listed. Default true.")]
                bool IncludeDirectories = true,
            [Description(
                "Whether reparse points (symlinks and junctions) are listed and traversed. Default true."
            )]
                bool IncludeLinks = true,
            [Description(
                "Whether hidden and system entries are listed. Default false; requires permission."
            )]
                bool IncludeHidden = false,
            [Description(
                "Whether size, modification time, and attributes are included per entry. Default true."
            )]
                bool IncludeMetadata = true,
            [Description("Sort order: Name, Size, ModifiedTime, or Path. Default Name.")]
                string SortBy = "Name",
            [Description("Whether the sort order is reversed. Default false.")]
                bool Descending = false,
            [Description("Maximum entries returned in this page. Defaults to the configured limit.")]
                int? MaxEntries = null,
            [Description(
                "Pagination cursor: pass the previous response's NextStartAfter to continue after that entry."
            )]
                string? StartAfter = null,
            [Description(
                "Scan-resume cursor: pass the previous response's NextStartAfterScan to continue scanning after a scan-budget cut."
            )]
                string? StartAfterScan = null,
            [Description(
                "Maximum directory entries examined while walking. Defaults to the configured limit."
            )]
                int? MaxScanEntries = null,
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

                if (!Settings.Tools.ListDirectory)

                {

                    throw new InvalidOperationException(
                        "List-Directory is disabled by local permissions in Configure Tools."
                    );

                }

                Request ToolRequest = new()
                {
                    Path = Path,
                    Pattern = SplitPatterns(Pattern),
                    ExcludePattern = SplitPatterns(ExcludePattern),
                    Recursive = Recursive,
                    MaxDepth = MaxDepth,
                    IncludeFiles = IncludeFiles,
                    IncludeDirectories = IncludeDirectories,
                    IncludeLinks = IncludeLinks,
                    IncludeHidden = IncludeHidden,
                    IncludeMetadata = IncludeMetadata,
                    SortBy = SortBy,
                    Descending = Descending,
                    MaxEntries = MaxEntries,
                    StartAfter = StartAfter,
                    StartAfterScan = StartAfterScan,
                    MaxScanEntries = MaxScanEntries,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = $"Open-Gate: Listed {Result.EntriesReturned} entries.",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("List-Directory succeeded.");

                return ToolResult;

            }
            catch (McpException MCPError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: List-Directory failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "List-Directory failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: List-Directory failed.",
                    }

                );
                (string Category, string Message) =
                    OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                Message = Message
                    .Replace(
                        "Read-File refused",
                        "List-Directory refused",
                        StringComparison.Ordinal
                    )
                    .Replace(
                        "Requested file was not found",
                        "Requested path was not found",
                        StringComparison.Ordinal
                    );
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"List-Directory failed [{Category}] ref={Reference}: "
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
