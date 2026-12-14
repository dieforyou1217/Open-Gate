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

namespace OpenGate.Tools.EditSymbol

{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum SymbolOperationKind

    {
        Locate,
        Replace,
        Rename,
    }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum SymbolDeclarationKind

    {
        Method,
        Constructor,
        Property,
        Field,
        Type,
        Event,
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

                    if (Context.Params?.Name == "Edit-Symbol")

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
                            Context.Params?.Arguments is { } SymbolArguments
                            && !Service
                                .FindArguments(SymbolArguments, "Operation")
                                .Any(Argument =>
                                    Argument.Value.ValueKind != JsonValueKind.String
                                    || !string.Equals(
                                        Argument.Value.GetString(),
                                        "Locate",
                                        StringComparison.OrdinalIgnoreCase
                                    )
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
                                ? "AccessDenied: Edit-Symbol requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Edit-File locally."
                                : "AccessDenied: Edit-Symbol requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Edit-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Edit-Symbol failed [AccessDenied]: "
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
                        "Edit-Symbol failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Edit-Symbol")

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
                ["Operation"] = ["Locate", "Replace", "Rename"],
                ["SymbolKind"] =
                [
                    "Method",
                    "Constructor",
                    "Property",
                    "Field",
                    "Type",
                ],
            };
            string[] StringFields =
            [
                "Path",
                "SymbolName",
                "ContainingType",
                "NewText",
                "NewName",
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
            Name = "Edit-Symbol",
            Title = "Edit Symbol",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Code-aware editing for C# sources (UTF-8). Locate finds one declaration by symbol name with optional containing type and declaration kind and reports its exact span and text; ambiguity is refused with candidates listed. Replace swaps one complete declaration (method, constructor, property, field, type, or event) for supplied declaration text after parse validation. Rename resolves the declaration semantically and rewrites its identifier across the target file's directory subtree, previewing every affected file before committing file-by-file through atomic replaces. DryRun (the default) previews without modifying anything and returns a PreviewToken bound to the exact operation (Locate is read-only and returns none); commits require ExpectedOriginalSHA256. Disabled by default: enable Edit-Symbol (and Edit-File) in Configure Tools locally; Locate needs only the mcp:read scope remotely, while Replace and Rename need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(
            [Description(
                "File path to the C# source. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,
            [Description(
                "Symbol operation: Locate (default; inspect only), Replace (swap one whole declaration), or Rename (semantically rename across the directory subtree)."
            )]
                SymbolOperationKind Operation = SymbolOperationKind.Locate,
            [Description(
                "Symbol name to find. Required except for Constructor targets addressed by ContainingType alone."
            )]
                string? SymbolName = null,
            [Description(
                "Containing type name restricting the match (for Type targets, the outer type)."
            )]
                string? ContainingType = null,
            [Description(
                "Declaration kind filter: Method, Constructor, Property, Field, Type, or Event. Omitted matches any kind and ambiguity is reported."
            )]
                SymbolDeclarationKind? SymbolKind = null,
            [Description(
                "Complete replacement declaration text for Replace. Must parse as valid C#."
            )]
                string? NewText = null,
            [Description(
                "New identifier for Rename. Must be a valid C# identifier."
            )]
                string? NewName = null,
            [Description(
                "SHA-256 (64 hex) of the primary file as last read. Required for commits (DryRun = false); mismatches are refused as stale. Optional for Locate and dry runs."
            )]
                string? ExpectedOriginalSHA256 = null,
            [Description(
                "ReadSnapshotToken returned by a previous Read-File of the primary file. When present, its path, identity, size, modification time, and fingerprint are verified before preview or commit."
            )]
                string? ReadSnapshotToken = null,
            [Description(
                "PreviewToken returned by the dry-run preview of this exact operation. When present on a commit, it is verified and consumed; mismatches are refused."
            )]
                string? PreviewToken = null,
            [Description(
                "True (default) previews without modifying anything. Set false to commit; commits require ExpectedOriginalSHA256."
            )]
                bool DryRun = true,
            [Description(
                "Whether resulting-file timestamps and the read-only flag are included. Default true."
            )]
                bool IncludeMetadata = true,
            [Description(
                "Whether a declaration preview is included. Default true."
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

                if (!Settings.Tools.EditFile || !Settings.Tools.EditSymbol)

                {

                    throw new InvalidOperationException(
                        "Edit-Symbol is disabled by local permissions in Configure Tools."
                    );

                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Path = Path,
                        Operation = Operation.ToString(),
                        SymbolName = SymbolName,
                        ContainingType = ContainingType,
                        SymbolKind = SymbolKind?.ToString(),
                        NewText = NewText,
                        NewName = NewName,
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
                            ? $"Open-Gate: Committed symbol {Operation}."
                            : $"Open-Gate: Previewed symbol {Operation} (no changes made).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Edit-Symbol " + Operation + (Result.Committed ? " committed." : " previewed.")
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
                        Message = "Open-Gate: Edit-Symbol failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Edit-Symbol failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Edit-Symbol failed.",
                    }

                );
                Processor.SymbolException? SymbolError =
                    ExceptionObject as Processor.SymbolException;
                (string Category, string Message) =
                    SymbolError != null
                        ? (SymbolError.Category, SymbolError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Edit-Symbol failed [{Category}] ref={Reference}: "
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

                if (SymbolError is { CommittedUndoTokens.Length: > 0 })

                {
                    Message +=
                        " Already-committed files: "
                        + string.Join(", ", SymbolError.CommittedFiles)
                        + ". UndoTokens: "
                        + string.Join(", ", SymbolError.CommittedUndoTokens)
                        + ".";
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
