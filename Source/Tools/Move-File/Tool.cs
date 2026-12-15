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

namespace OpenGate.Tools.MoveFile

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
                    if (Context.Params?.Name == "Move-File")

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
                                ? "AccessDenied: Move-File requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Move-File locally."
                                : "AccessDenied: Move-File requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Move-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Move-File failed [AccessDenied]: "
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
                        "Move-File failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Move-File")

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
                "SourcePath",
                "DestinationPath",
                "ExpectedSourceSHA256",
                "PreviewToken",
            ];

            string[] BooleanFields = ["DryRun", "CreateParentDirectories", "IncludeMetadata"];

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
            Name = "Move-File",
            Title = "Move File",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Moves a single regular file on this local computer to a new path, renaming it in place or relocating it between directories. Directories are refused in this version, links are never moved, and an existing destination is always refused (this tool never overwrites), so a rename cannot destroy content; a case-only rename of the source itself is the one allowed exception. DryRun (the default) previews the move and returns a PreviewToken without changing anything; commits require the ExpectedSourceSHA256 reported by the preview and re-verify the source hash under lock before moving. Same-volume moves are atomic renames; cross-volume moves copy to a temporary file in the destination directory, verify its hash against the source, publish it, and only then remove the source. A missing destination parent directory is refused unless CreateParentDirectories is set. Disabled by default: enable Move-File in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(

            [Description(
                "Existing regular file to move. Device paths, reserved device names, alternate data streams, directories, and links are rejected."
            )]
                string SourcePath,

            [Description(
                "New path for the file, including its new name. It must not exist; this tool never overwrites an existing file or directory. A case-only rename of the source (same path with different capitalization) is supported."
            )]
                string DestinationPath,

            [Description(
                "True (default) previews the move without changing anything. Set false to commit; commits require ExpectedSourceSHA256."
            )]
                bool DryRun = true,

            [Description(
                "Whether missing destination parent directories are created. Default false: a missing destination parent directory is refused."
            )]
                bool CreateParentDirectories = false,

            [Description(
                "SHA-256 (64 hex) of the source file as reported by the dry-run preview. Required for commits (DryRun = false) and re-verified against the source under lock; mismatches are refused as stale. Optional for dry runs, where a mismatch is reported as a warning."
            )]
                string? ExpectedSourceSHA256 = null,

            [Description(
                "PreviewToken returned by the dry-run preview of this exact move. When present on a commit, it is verified (signature, expiry, source identity, content fingerprint, exact parameters) and consumed; mismatches are refused. Dry runs ignore it and mint a fresh token."
            )]
                string? PreviewToken = null,

            [Description(
                "Whether resulting-file timestamps and the read-only flag are included. Default true."
            )]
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
                        Message = "Open-Gate: Validating configuration and paths...",

                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.MoveFile)

                {

                    throw new InvalidOperationException(
                        "Move-File is disabled by local permissions in Configure Tools."
                    );

                }

                Request ToolRequest = new()
                {
                    SourcePath = SourcePath,
                    DestinationPath = DestinationPath,
                    DryRun = DryRun,
                    CreateParentDirectories = CreateParentDirectories,
                    ExpectedSourceSHA256 = ExpectedSourceSHA256,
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
                            ? $"Open-Gate: Moved {Result.BytesMoved} bytes."
                            : "Open-Gate: Previewed move (no changes made).",

                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Move-File " + (Result.Committed ? "committed." : "previewed.")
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
                        Message = "Open-Gate: Move-File failed.",

                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Move-File failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Move-File failed.",

                    }

                );
                (string Category, string Message) =
                    OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                Message = Message
                    .Replace(
                        "Read-File refused",
                        "Move-File refused",
                        StringComparison.Ordinal
                    )
                    .Replace(
                        "Requested file was not found",
                        "Source file was not found",
                        StringComparison.Ordinal
                    );
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Move-File failed [{Category}] ref={Reference}: "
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
