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

namespace OpenGate.Tools.RunCommand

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
                    if (Context.Params?.Name == "Run-Command")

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
                                ? "AccessDenied: Run-Command requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Run-Command locally."
                                : "AccessDenied: Run-Command requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Run-Command locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Run-Command failed [AccessDenied]: "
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
                        "Run-Command failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Run-Command")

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
                "CommandLine",
                "Shell",
                "Executable",
                "WorkingDirectory",
                "StandardInput",
                "PreviewToken",
            ];

            string[] BooleanFields = ["DryRun", "IncludeMetadata"];

            string[] IntegerFields = ["TimeoutSeconds", "MaxOutputCharacters"];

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
            Name = "Run-Command",
            Title = "Run Command",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = true,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Runs one command on this local computer and returns its exit code and captured output. Shell selects the interpreter: Auto (default; PowerShell 7 when present, else Windows PowerShell, else Command Prompt), Cmd (Command Prompt), PowerShell (Windows PowerShell), Pwsh (PowerShell 7), or Direct (start Executable with Arguments and no shell). The working directory is validated against the configured path permissions, and Environment overrides variables for the child process (a null value removes one). DryRun (the default) validates and returns the exact executable, arguments and working directory plus a PreviewToken without starting anything; executions verify that token when it is supplied. StandardOutput and StandardError are each capped at MaxOutputCharacters with the middle elided, so both the beginning and the end of long output survive. A command that exceeds TimeoutSeconds is stopped together with its process tree. Disabled by default: enable Run-Command in Configure Tools locally; remote dry runs need only the mcp:read scope, while executions need a token granted the mcp:write scope. Commands run with the same Windows account and privileges as Open-Gate itself."
        )]

        public static CallToolResult Execute(

            [Description(
                "Command text for the selected shell. Required unless Shell is Direct."
            )]
                string? CommandLine = null,

            [Description(
                "Shell that runs the command: Auto, Cmd, PowerShell, Pwsh, or Direct. Default Auto."
            )]
                string Shell = "Auto",

            [Description(
                "Executable to start when Shell is Direct (a bare name is resolved on PATH)."
            )]
                string? Executable = null,

            [Description(
                "Arguments for Executable when Shell is Direct, one array entry per argument."
            )]
                List<string>? Arguments = null,

            [Description(
                "Working directory of the command. Defaults to the Open-Gate process directory and is validated against the configured path permissions."
            )]
                string? WorkingDirectory = null,

            [Description(
                "Text written to the command's standard input before it is closed."
            )]
                string? StandardInput = null,

            [Description(
                "Environment variable overrides for the child process: each entry sets a variable, and a null value removes it. Names must be non-empty and contain no '='."
            )]
                Dictionary<string, string?>? Environment = null,

            [Description(
                "Seconds the command may run before it and its process tree are stopped."
            )]
                int? TimeoutSeconds = null,

            [Description(
                "Maximum characters kept per output stream; the middle is elided beyond it."
            )]
                int? MaxOutputCharacters = null,

            [Description(
                "True (default) previews the command plan without starting anything. Set false to execute."
            )]
                bool DryRun = true,

            [Description("Whether the command plan metadata is included. Default true.")]
                bool IncludeMetadata = true,

            [Description(
                "PreviewToken returned by the dry-run preview of this exact plan. When present on an execution, it is verified and consumed; mismatches are refused."
            )]
                string? PreviewToken = null,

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
                        Message = "Open-Gate: Validating configuration and command plan...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.RunCommand)

                {
                    throw new InvalidOperationException(
                        "Run-Command is disabled by local permissions in Configure Tools."
                    );
                }

                Request ToolRequest = new()
                {
                    CommandLine = CommandLine ?? string.Empty,
                    Shell = Shell,
                    Executable = Executable,
                    Arguments = Arguments ?? [],
                    WorkingDirectory = WorkingDirectory,
                    StandardInput = StandardInput,
                    Environment = Environment ?? [],
                    TimeoutSeconds = TimeoutSeconds,
                    MaxOutputCharacters = MaxOutputCharacters,
                    DryRun = DryRun,
                    IncludeMetadata = IncludeMetadata,
                    PreviewToken = PreviewToken,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = Result.Committed
                            ? "Open-Gate: Command finished with exit code " + Result.ExitCode + "."
                            : "Open-Gate: Previewed command (nothing was started).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Run-Command " + (Result.Committed ? "executed." : "previewed.")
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
                        Message = "Open-Gate: Run-Command failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Run-Command failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Run-Command failed.",
                    }

                );
                (string Category, string Message) = ExceptionObject is Processor.CommandException CommandError
                    ? (CommandError.Category, CommandError.Message)
                    : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Run-Command failed [{Category}] ref={Reference}: "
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
