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

namespace OpenGate.Tools.SendInput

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
                    if (Context.Params?.Name == "Send-Input")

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
                                ? "AccessDenied: Send-Input requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Send-Input locally."
                                : "AccessDenied: Send-Input requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Send-Input locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Send-Input failed [AccessDenied]: "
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
                        "Send-Input failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Send-Input")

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
                "Mode",
                "Action",
                "WindowTitle",
                "WindowClass",
                "Text",
                "Keys",
                "Button",
                "PreviewToken",
            ];

            string[] BooleanFields = [
                "DoubleClick",
                "Horizontal",
                "IncludeChildren",
                "DryRun",
                "IncludeMetadata",
            ];

            string[] IntegerFields =
            [
                "MouseX",
                "MouseY",
                "EndX",
                "EndY",
                "ScrollDelta",
                "DelayMilliseconds",
            ];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {

                    continue;

                }

                if (string.Equals(FieldName, "WindowHandle", StringComparison.OrdinalIgnoreCase))

                {

                    if (Value.ValueKind != JsonValueKind.Number || !Value.TryGetInt64(out _))
                    {
                        return "Invalid request parameters: WindowHandle must be an integer.";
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
            Name = "Send-Input",
            Title = "Send Input",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Sends keyboard or mouse input to one window on this local computer without taking over the desktop: messages are posted directly to the target window's message queue, so the window does not need to be foreground, the mouse cursor never moves, focus is never changed, and the user's own typing and clicking are never interleaved with. Mode selects the domain - Keyboard: TypeText (Text), PressKeys (Keys, for example Ctrl+Shift+S), KeyDown and KeyUp (Keys, to hold and release across calls); Mouse: Click (MouseX/MouseY in client coordinates, Button, DoubleClick), Drag (MouseX/MouseY to EndX/EndY), Scroll (MouseX/MouseY, ScrollDelta, Horizontal), Hover (MouseX/MouseY) - and Action defaults to the mode's first action when omitted. The window is targeted by WindowHandle or by part of its title and class (the shortest visible match wins), and IncludeChildren lets the search descend into child controls so text can be delivered to an editor inside a frame window. Ctrl-based accelerator shortcuts are best-effort: posted key messages do not change the application's real modifier state, so a shortcut that the app resolves through its accelerator table may not trigger - target the control that handles the key, or use TypeText. DryRun (the default) returns the exact message sequence and a PreviewToken without posting anything; commits verify that token when supplied. Applications that ignore synthetic window messages (some games and GPU-only surfaces) will not react - this tool never falls back to global input injection. Disabled by default: enable Send-Input in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(

            [Description(
                "Input domain: Keyboard (TypeText, PressKeys, KeyDown, KeyUp) or Mouse (Click, Drag, Scroll, Hover). Default Keyboard."
            )]
                string Mode = "Keyboard",

            [Description(
                "Action within the mode. Defaults to TypeText for Keyboard and Click for Mouse."
            )]
                string? Action = null,

            [Description("Part of the target window's title; the shortest visible match wins.")]
                string? WindowTitle = null,

            [Description("Part of the target window's class name, for example RichEditD2DPT or Button.")]
                string? WindowClass = null,

            [Description("Whether child windows are searched too, so an editor control inside a frame window can be targeted. Default false.")]
                bool IncludeChildren = false,

            [Description("Target window handle (from Take-Screenshot or another tool); takes precedence over WindowTitle.")]
                long? WindowHandle = null,

            [Description("Text to type for TypeText.")]
                string? Text = null,

            [Description("Key chord for PressKeys, for example Ctrl+Shift+S or Enter.")]
                string? Keys = null,

            [Description("Client-area X coordinate for Click, Scroll, and Hover.")]
                int? MouseX = null,

            [Description("Client-area Y coordinate for Click, Drag, Scroll, and Hover.")]
                int? MouseY = null,

            [Description("End X coordinate for Drag, in client coordinates.")]
                int? EndX = null,

            [Description("End Y coordinate for Drag, in client coordinates.")]
                int? EndY = null,

            [Description("Mouse button for Click: Left (default), Right, or Middle.")]
                string Button = "Left",

            [Description("Whether Click sends a double click. Default false.")]
                bool DoubleClick = false,

            [Description("Wheel delta for Scroll; 120 is one notch toward the user's default. Default 120.")]
                int? ScrollDelta = null,

            [Description("Whether Scroll goes horizontally (WM_MOUSEHWHEEL). Default false.")]
                bool Horizontal = false,

            [Description("Milliseconds slept between posted messages, 0-1000. Default 0.")]
                int DelayMilliseconds = 0,

            [Description(
                "True (default) previews the message sequence without posting anything. Set false to post."
            )]
                bool DryRun = true,

            [Description("Whether the plan metadata is included. Default true.")]
                bool IncludeMetadata = true,

            [Description(
                "PreviewToken returned by the dry-run preview of this exact plan. When present on a commit, it is verified and consumed; mismatches are refused."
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
                        Message = "Open-Gate: Validating configuration and target window...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.SendInput)

                {
                    throw new InvalidOperationException(
                        "Send-Input is disabled by local permissions in Configure Tools."
                    );
                }

                Request ToolRequest = new()
                {
                    Mode = Mode,
                    Action = Action,
                    WindowTitle = WindowTitle,
                    WindowClass = WindowClass,
                    IncludeChildren = IncludeChildren,
                    WindowHandle = WindowHandle,
                    Text = Text,
                    Keys = Keys,
                    MouseX = MouseX,
                    MouseY = MouseY,
                    EndX = EndX,
                    EndY = EndY,
                    Button = Button,
                    DoubleClick = DoubleClick,
                    ScrollDelta = ScrollDelta,
                    Horizontal = Horizontal,
                    DelayMilliseconds = DelayMilliseconds,
                    DryRun = DryRun,
                    IncludeMetadata = IncludeMetadata,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = Result.DryRun
                            ? "Open-Gate: Previewed input (nothing was posted)."
                            : "Open-Gate: Posted " + Result.MessagesPosted + " message(s).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Send-Input " + (Result.DryRun ? "previewed." : "posted.")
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
                        Message = "Open-Gate: Send-Input failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Send-Input failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Send-Input failed.",
                    }

                );
                (string Category, string Message) = ExceptionObject is Processor.InputException InputError
                    ? (InputError.Category, InputError.Message)
                    : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Send-Input failed [{Category}] ref={Reference}: "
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
