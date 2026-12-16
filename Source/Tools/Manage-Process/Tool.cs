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

namespace OpenGate.Tools.ManageProcess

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
                    if (Context.Params?.Name == "Manage-Process")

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
                        string RequestedAction = "List";
                        bool DryRunRequested = true;

                        if (Context.Params?.Arguments is { } CallArgumentsForScope)

                        {
                            foreach (
                                KeyValuePair<string, JsonElement> Argument in CallArgumentsForScope
                            )

                            {
                                if (
                                    string.Equals(
                                        Argument.Key,
                                        "Action",
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                    && Argument.Value.ValueKind == JsonValueKind.String
                                )

                                {
                                    RequestedAction = Argument.Value.GetString() ?? "List";
                                }

                                if (
                                    string.Equals(
                                        Argument.Key,
                                        "DryRun",
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                    && Argument.Value.ValueKind == JsonValueKind.False
                                )

                                {
                                    DryRunRequested = false;
                                }
                            }
                        }

                        bool RequiresWriteScope =
                            RequestedAction is not ("List" or "Read")
                            && (RequestedAction != "Start" || !DryRunRequested);

                        if (
                            !TrustedLoopback
                            && !(RequiresWriteScope ? HasWriteScope : HasWriteScope || HasReadScope)
                        )
                        {
                            string Problem = RequiresWriteScope
                                ? "AccessDenied: Manage-Process requires trusted loopback access or a token granted the mcp:write scope for this action. Reconnect the client with write access or enable Manage-Process locally."
                                : "AccessDenied: Manage-Process requires trusted loopback access or a token granted the mcp:read scope for this action. Reconnect the client with read access or enable Manage-Process locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Manage-Process failed [AccessDenied]: "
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
                        "Manage-Process failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Manage-Process")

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
                "Action",
                "SessionID",
                "CommandLine",
                "Shell",
                "Executable",
                "WorkingDirectory",
                "StandardInput",
            ];

            string[] BooleanFields = ["DryRun", "IncludeMetadata"];

            string[] IntegerFields = ["MaxOutputCharacters"];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {

                    continue;

                }

                if (string.Equals(FieldName, "Arguments", StringComparison.OrdinalIgnoreCase))

                {

                    if (Value.ValueKind != JsonValueKind.Array)
                    {
                        return "Invalid request parameters: Arguments must be an array of strings.";
                    }

                    foreach (JsonElement Item in Value.EnumerateArray())

                    {
                        if (Item.ValueKind != JsonValueKind.String)

                        {
                            return "Invalid request parameters: Arguments must be an array of strings.";
                        }

                    }

                    continue;

                }

                if (string.Equals(FieldName, "Environment", StringComparison.OrdinalIgnoreCase))

                {

                    if (Value.ValueKind != JsonValueKind.Object)
                    {
                        return "Invalid request parameters: Environment must be an object of string values.";
                    }

                    foreach (JsonProperty Item in Value.EnumerateObject())

                    {
                        if (
                            Item.Value.ValueKind != JsonValueKind.String
                            && Item.Value.ValueKind != JsonValueKind.Null
                        )

                        {
                            return "Invalid request parameters: Environment values must be strings or null.";
                        }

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
            Name = "Manage-Process",
            Title = "Manage Process",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = true,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Starts and controls long-running process sessions on this local computer so work can continue after one call returns. Action selects the operation: Start launches a command (same Shell choices as Run-Command: Auto, Cmd, PowerShell, Pwsh, or Direct) and returns a SessionID; List shows every session with its state; Read returns output produced since the previous Read (standard output and standard error separately) plus the exit code once finished; Write sends StandardInput to a running session; Stop kills the session and its process tree; Clean removes exited sessions and their buffered output. Note that ProcessID is the process that was launched - single-instance applications may hand the real work to another process, so a window's owner PID can differ. Start with DryRun (the default) returns the resolved plan without launching anything. Session output is ring-buffered per session, and the session count is capped by the local limits. Disabled by default: enable Manage-Process in Configure Tools locally; remote callers need mcp:write for Start, Write, Stop and Clean, and mcp:read for List and Read."
        )]

        public static CallToolResult Execute(

            [Description(
                "Operation: Start, List, Read, Write, Stop, or Clean."
            )]
                string Action,

            [Description("Session to target for Read, Write and Stop (from Start or List).")]
                string? SessionID = null,

            [Description("Command text for Start when Shell is not Direct.")]
                string? CommandLine = null,

            [Description("Shell for Start: Auto, Cmd, PowerShell, Pwsh, or Direct. Default Auto.")]
                string Shell = "Auto",

            [Description("Executable for Start when Shell is Direct.")]
                string? Executable = null,

            [Description("Arguments for Executable when Shell is Direct.")]
                List<string>? Arguments = null,

            [Description(
                "Working directory for Start; validated against the configured path permissions."
            )]
                string? WorkingDirectory = null,

            [Description("Text written to standard input: sent immediately on Start and on Write.")]
                string? StandardInput = null,

            [Description(
                "Environment variable overrides for Start: each entry sets a variable, and a null value removes it."
            )]
                Dictionary<string, string?>? Environment = null,

            [Description("Maximum characters returned per stream by Read.")]
                int? MaxOutputCharacters = null,

            [Description(
                "True (default) previews a Start plan without launching anything. Ignored by List, Read, Write and Stop."
            )]
                bool DryRun = true,

            [Description("Whether metadata is included in the result. Default true.")]
                bool IncludeMetadata = true,

            IProgress<ProgressNotificationValue>? Progress = null
        )

        {
            _ = IncludeMetadata;

            try

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 0,
                        Total = 100,
                        Message = "Open-Gate: Validating configuration and session...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.ManageProcess)

                {
                    throw new InvalidOperationException(
                        "Manage-Process is disabled by local permissions in Configure Tools."
                    );
                }

                Request ToolRequest = new()
                {
                    Action = Action,
                    SessionID = SessionID,
                    CommandLine = CommandLine,
                    Shell = Shell,
                    Executable = Executable,
                    Arguments = Arguments ?? [],
                    WorkingDirectory = WorkingDirectory,
                    StandardInput = StandardInput,
                    Environment = Environment ?? [],
                    MaxOutputCharacters = MaxOutputCharacters,
                    DryRun = DryRun,
                    IncludeMetadata = IncludeMetadata,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Manage-Process " + Result.Action + ".",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("Manage-Process " + Result.Action + ".");

                return ToolResult;

            }
            catch (McpException MCPError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Manage-Process failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Manage-Process failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Manage-Process failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.ProcessException ProcessError
                        ? (ProcessError.Category, ProcessError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Manage-Process failed [{Category}] ref={Reference}: "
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
