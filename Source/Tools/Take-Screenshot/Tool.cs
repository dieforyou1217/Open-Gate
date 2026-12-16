using System.ComponentModel;

using System.Text.Json;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.Screenshot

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
                        "Take-Screenshot failed [InvalidParameters]: "
                            + TruncateForLog(Problem, 300)
                    );

                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = Problem }],
                    };

                };

        private static string? ValidateArguments(CallToolRequestParams? Params)

        {
            if (Params == null || Params.Name != "Take-Screenshot")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] StringFields = ["Target", "WindowTitle", "Format"];

            string[] BooleanFields = ["IncludeCursor"];

            string[] IntegerFields =
            [
                "MonitorIndex",
                "RegionX",
                "RegionY",
                "RegionWidth",
                "RegionHeight",
                "MaxLongEdge",
                "Quality",
            ];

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
                    if (Value.ValueKind != JsonValueKind.Number || !Value.TryGetInt32(out _))
                    {
                        return $"Invalid request parameters: {FieldName} must be an integer.";
                    }
                }

            }

            return null;

        }

        [McpServerTool(
            Name = "Take-Screenshot",
            Title = "Take Screenshot",
            ReadOnly = true,
            Destructive = false,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Captures a screenshot of this computer's screen and returns it as an image. Target selects what is captured: Primary (default; the primary display), All (every display as one virtual-desktop image), Monitor (zero-based MonitorIndex), Region (RegionX/Y/Width/Height in screen coordinates), or Window (the visible window whose title contains WindowTitle; captured with PrintWindow so occluded content is included, with an automatic on-screen fallback). The image is downscaled so its longest edge is at most MaxLongEdge pixels (0 keeps native size) and encoded as Png or Jpeg with Quality. Every result also reports each display's bounds so screen coordinates can be interpreted, plus the capture route and a blank-frame flag for minimized or empty windows. The capture shows whatever is on screen - including private content - so it is disabled by default: enable Take-Screenshot in Configure Tools, and window capture, cursor drawing and all-monitor capture can each be turned off in Configure Permissions."
        )]

        public static CallToolResult Execute(

            [Description(
                "What to capture: Primary (default), All, Monitor, Region, or Window."
            )]
                string Target = "Primary",

            [Description("Zero-based display index for Target = Monitor.")]
                int? MonitorIndex = null,

            [Description("Left edge for Target = Region, in screen coordinates.")]
                int? RegionX = null,

            [Description("Top edge for Target = Region, in screen coordinates.")]
                int? RegionY = null,

            [Description("Width for Target = Region.")]
                int? RegionWidth = null,

            [Description("Height for Target = Region.")]
                int? RegionHeight = null,

            [Description(
                "Part of the window title for Target = Window; the shortest matching visible window wins."
            )]
                string? WindowTitle = null,

            [Description("Whether the mouse cursor is drawn into the capture. Default false.")]
                bool IncludeCursor = false,

            [Description(
                "Longest edge of the returned image in pixels; 0 keeps native size. Defaults from the local limits."
            )]
                int? MaxLongEdge = null,

            [Description("Image format: Png (default) or Jpeg.")]
                string Format = "Png",

            [Description("JPEG quality 1-100 (used only when Format = Jpeg). Default 90.")]
                int? Quality = null,

            IProgress<ProgressNotificationValue>? Progress = null
        )

        {
            if (!OperatingSystem.IsWindows())

            {
                return new CallToolResult
                {
                    IsError = true,
                    Content =
                    [
                        new TextContentBlock
                        {
                            Text = "Take-Screenshot is supported on Windows only.",
                        },
                    ],
                };
            }

            try

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 0,
                        Total = 100,
                        Message = "Open-Gate: Validating configuration and capture target...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.TakeScreenshot)

                {
                    throw new InvalidOperationException(
                        "Take-Screenshot is disabled by local permissions in Configure Tools."
                    );
                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Target = Target,
                        MonitorIndex = MonitorIndex,
                        RegionX = RegionX,
                        RegionY = RegionY,
                        RegionWidth = RegionWidth,
                        RegionHeight = RegionHeight,
                        WindowTitle = WindowTitle,
                        IncludeCursor = IncludeCursor,
                        MaxLongEdge = MaxLongEdge,
                        Format = Format,
                        Quality = Quality,
                    },
                    Settings
                );

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = $"Open-Gate: Captured {Result.Width}x{Result.Height}.",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("Take-Screenshot captured.");

                return ToolResult;
            }
            catch (McpException MCPError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Take-Screenshot failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Take-Screenshot failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Take-Screenshot failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.ScreenshotException CaptureError
                        ? (CaptureError.Category, CaptureError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Take-Screenshot failed [{Category}] ref={Reference}: "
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
                new ImageContentBlock { Data = Result.ImageBytes, MimeType = Result.MimeType },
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
