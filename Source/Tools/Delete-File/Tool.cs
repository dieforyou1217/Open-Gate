using System.ComponentModel;

using System.Text.Json;

using Microsoft.AspNetCore.Http;

using Microsoft.Extensions.DependencyInjection;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Authentication;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.DeleteFile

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
                    if (Context.Params?.Name == "Delete-File")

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
                                ? "AccessDenied: Delete-File requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Delete-File locally."
                                : "AccessDenied: Delete-File requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Delete-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Delete-File failed [AccessDenied]: "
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
                        "Delete-File failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Delete-File")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] StringFields = ["Path", "ExpectedSHA256", "PreviewToken"];

            string[] BooleanFields = ["DryRun", "Recursive", "UseRecycleBin", "IncludeEntries", "IncludeMetadata"];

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

                }

            }

            return null;

        }

        [McpServerTool(
            Name = "Delete-File",
            Title = "Delete File",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Deletes one file or directory on this local computer. The recycle bin is used by default (UseRecycleBin = true), so the deletion can be restored through Windows; when the shell cannot recycle the entry and permanent deletion is allowed, the delete falls back to permanent removal with a warning. Directories require Recursive = true and cover a bounded tree: links inside the tree are refused so no target is ever followed, hidden/system or sensitive entries are refused unless their permissions allow them, and trees beyond the entry or size caps are refused. IncludeEntries adds the relative paths covered by the delete to the result. DryRun (the default) previews the delete and returns a PreviewToken without changing anything; commits require ExpectedSHA256 from the preview and re-verify the content hash under a per-path lock. Disabled by default: enable Delete-File in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(

            [Description(
                "File or directory to delete. Device paths, reserved device names and alternate data streams are rejected."
            )]
                string Path,

            [Description(
                "True (default) previews the delete without changing anything. Set false to commit; commits require ExpectedSHA256."
            )]
                bool DryRun = true,

            [Description(
                "Whether a directory is deleted with everything inside it. Required for directories; ignored for files."
            )]
                bool Recursive = false,

            [Description(
                "Whether the shell recycle bin is used. Default true; when recycling fails and permanent deletion is allowed, the delete falls back with a warning."
            )]
                bool UseRecycleBin = true,

            [Description(
                "Whether the relative paths covered by the delete are listed in the result (capped at 200 entries). Default false; useful before committing a directory delete."
            )]
                bool IncludeEntries = false,

            [Description(
                "SHA-256 (64 hex) from the dry-run preview: the file content hash, or the tree digest for a directory. Required for commits."
            )]
                string? ExpectedSHA256 = null,

            [Description(
                "PreviewToken returned by the dry-run preview of this exact delete. When present on a commit, it is verified and consumed; mismatches are refused."
            )]
                string? PreviewToken = null,

            [Description("Whether file metadata is included. Default true.")]
                bool IncludeMetadata = true,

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

                if (!Settings.Tools.DeleteFile)

                {
                    throw new InvalidOperationException(
                        "Delete-File is disabled by local permissions in Configure Tools."
                    );
                }

                Request ToolRequest = new()
                {
                    Path = Path,
                    DryRun = DryRun,
                    Recursive = Recursive,
                    UseRecycleBin = UseRecycleBin,
                    IncludeEntries = IncludeEntries,
                    ExpectedSHA256 = ExpectedSHA256,
                    PreviewToken = PreviewToken,
                    IncludeMetadata = IncludeMetadata,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = Result.Committed
                            ? "Open-Gate: Deleted " + Result.EntriesAffected + " entries."
                            : "Open-Gate: Previewed delete (no changes made).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Delete-File " + (Result.Committed ? "committed." : "previewed.")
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
                        Message = "Open-Gate: Delete-File failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Delete-File failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Delete-File failed.",
                    }

                );
                (string Category, string Message) = ExceptionObject is Processor.DeleteException DeleteError
                    ? (DeleteError.Category, DeleteError.Message)
                    : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                Message = Message.Replace(
                    "Read-File refused",
                    "Delete-File refused",
                    StringComparison.Ordinal
                );
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Delete-File failed [{Category}] ref={Reference}: "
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
