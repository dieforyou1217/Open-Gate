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

namespace OpenGate.Tools.EditNotebook

{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum NotebookOperationKind

    {
        ReplaceCell,
        InsertCell,
        DeleteCell,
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

                    if (Context.Params?.Name == "Edit-Notebook")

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
                            && (
                                !CallArgumentsForScope.TryGetValue(
                                    "DryRun",
                                    out JsonElement DryRunElement
                                )
                                || DryRunElement.ValueKind != JsonValueKind.False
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
                                ? "AccessDenied: Edit-Notebook requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Edit-File locally."
                                : "AccessDenied: Edit-Notebook requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Edit-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Edit-Notebook failed [AccessDenied]: "
                                    + TruncateForLog(Problem, 300)
                            );

                            return new CallToolResult
                            {
                                IsError = true,
                                Content = [new TextContentBlock { Text = Problem }],
                            };

                        }

                    }

                    string? ArgumentProblem = ValidateArguments(Context.Params);

                    if (ArgumentProblem == null)

                    {
                        return await Next(Context, CancellationToken);

                    }

                    _ = Diagnostics.RecordFailure("InvalidParameters", ArgumentProblem);

                    App.Warning(
                        "Edit-Notebook failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Edit-Notebook")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] Operations = ["ReplaceCell", "InsertCell", "DeleteCell"];
            string[] StringFields =
            [
                "Path",
                "CellId",
                "NewCellId",
                "NewCellType",
                "Source",
                "InsertAfterCellId",
                "InsertBeforeCellId",
                "ExpectedOriginalSHA256",
                "ReadSnapshotToken",
                "PreviewToken",
            ];
            string[] BooleanFields = ["DryRun", "IncludeMetadata", "IncludePreview"];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {
                    continue;

                }

                if (string.Equals(FieldName, "Operation", StringComparison.OrdinalIgnoreCase))

                {

                    if (Value.ValueKind != JsonValueKind.String)
                    {

                        return "Invalid request parameters: Operation must be a string.";

                    }

                    string Text = Value.GetString() ?? string.Empty;

                    if (
                        !Operations.Any(Option =>
                            string.Equals(Option, Text, StringComparison.OrdinalIgnoreCase)
                        )
                    )
                    {

                        return
                            $"Invalid request parameters: Operation '{TruncateForLog(Text, 50)}' "
                            + $"is not supported. Supported values: {string.Join(", ", Operations)}."
                        ;

                    }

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

                }

            }

            return null;

        }

        [McpServerTool(
            Name = "Edit-Notebook",
            Title = "Edit Notebook",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Edits one Jupyter notebook cell through structured operations: ReplaceCell (optionally changing cell type; code output is cleared when a code cell's source changes), InsertCell (after or before an addressed cell, or at the end), and DeleteCell. Cells are addressed by stable cell identifier, with a zero-based index accepted as fallback. Notebook structure, cell order, and unrelated cells and outputs are preserved; the serialized result is revalidated before writing. DryRun (the default) previews without modifying anything and returns a PreviewToken bound to the exact operation; commits require ExpectedOriginalSHA256 and write atomically. Successful commits return an UndoToken for verified rollback through Undo-Edit. Disabled by default: enable Edit-Notebook (and Edit-File) in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(
            [Description(
                "File path to the notebook. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,
            [Description(
                "Notebook operation: ReplaceCell (default), InsertCell, or DeleteCell."
            )]
                NotebookOperationKind Operation = NotebookOperationKind.ReplaceCell,
            [Description(
                "Stable identifier of the target cell for ReplaceCell and DeleteCell (zero-based index accepted as fallback)."
            )]
                string? CellId = null,
            [Description(
                "Identifier for the inserted cell (InsertCell only). Dry runs generate one and return it in the result CellId; pass it back unchanged on commit so the preview token binds exactly."
            )]
                string? NewCellId = null,
            [Description(
                "Cell type for the affected cell: code, markdown, or raw. ReplaceCell keeps the existing type when omitted; InsertCell defaults to code."
            )]
                string? NewCellType = null,
            [Description(
                "New cell source text for ReplaceCell and InsertCell. Changing a code cell's source clears its outputs and execution count."
            )]
                string? Source = null,
            [Description(
                "InsertCell only: insert after the cell with this stable identifier (or index). Mutually exclusive with InsertBeforeCellId; neither appends at the end."
            )]
                string? InsertAfterCellId = null,
            [Description(
                "InsertCell only: insert before the cell with this stable identifier (or index). Mutually exclusive with InsertAfterCellId."
            )]
                string? InsertBeforeCellId = null,
            [Description(
                "SHA-256 (64 hex) of the notebook as last read. Required for commits (DryRun=false); mismatches are refused as stale. Optional for dry runs, where a mismatch is reported as a warning."
            )]
                string? ExpectedOriginalSHA256 = null,
            [Description(
                "ReadSnapshotToken returned by a previous Read-File of this notebook. When present, its path, identity, size, modification time, and fingerprint are verified before preview or commit."
            )]
                string? ReadSnapshotToken = null,
            [Description(
                "PreviewToken returned by the dry-run preview of this exact operation. When present on a commit, it is verified and consumed; mismatches are refused."
            )]
                string? PreviewToken = null,
            [Description(
                "True (default) previews the edit without modifying the file. Set false to commit; commits require ExpectedOriginalSHA256."
            )]
                bool DryRun = true,
            [Description(
                "Whether resulting-file timestamps and the read-only flag are included. Default true."
            )]
                bool IncludeMetadata = true,
            [Description(
                "Whether a cell preview is included. Default true."
            )]
                bool IncludePreview = true,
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

                if (!Settings.Tools.EditFile || !Settings.Tools.EditNotebook)

                {

                    throw new InvalidOperationException(
                        "Edit-Notebook is disabled by local permissions in Configure Tools."
                    );

                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Path = Path,
                        Operation = Operation.ToString(),
                        CellId = CellId,
                        NewCellId = NewCellId,
                        NewCellType = NewCellType,
                        Source = Source,
                        InsertAfterCellId = InsertAfterCellId,
                        InsertBeforeCellId = InsertBeforeCellId,
                        ExpectedOriginalSHA256 = ExpectedOriginalSHA256,
                        ReadSnapshotToken = ReadSnapshotToken,
                        PreviewToken = PreviewToken,
                        DryRun = DryRun,
                        IncludeMetadata = IncludeMetadata,
                        IncludePreview = IncludePreview,
                    },
                    Settings
                );

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = Result.Committed
                            ? $"Open-Gate: Committed notebook {Operation}."
                            : $"Open-Gate: Previewed notebook {Operation} (no changes made).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Edit-Notebook " + Operation + (Result.Committed ? " committed." : " previewed.")
                );

                return ToolResult;
            }
            catch (McpException McpError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Edit-Notebook failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", McpError.Message);
                App.Warning(
                    "Edit-Notebook failed [ToolError]: " + TruncateForLog(McpError.Message, 300)
                );

                return new CallToolResult
                {
                    IsError = true,
                    Content = [new TextContentBlock { Text = McpError.Message }],
                };

            }
            catch (Exception ExceptionObject)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Edit-Notebook failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.NotebookException NotebookError
                        ? (NotebookError.Category, NotebookError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Edit-Notebook failed [{Category}] ref={Reference}: "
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
            List<ContentBlock> Content =
            [
                new TextContentBlock { Text = Result.Preview ?? string.Empty },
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
