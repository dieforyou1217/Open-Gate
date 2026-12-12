using System.ComponentModel;

using System.Text.Json;
using System.Text.Json.Serialization;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.ReadStructured

{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    internal enum StructuredFormatKind

    {
        Auto,
        JSON,
        XML,
        YAML,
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
                    string? Problem = ValidateArguments(Context.Params);

                    if (Problem == null)

                    {
                        return await Next(Context, CancellationToken);

                    }

                    _ = Diagnostics.RecordFailure("InvalidParameters", Problem);

                    App.Warning(
                        "Read-Structured failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Read-Structured")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] Formats = ["Auto", "JSON", "XML", "YAML"];
            string[] StringFields = ["Path", "PathExpression"];
            string[] BooleanFields = ["IncludeMetadata"];

            foreach (KeyValuePair<string, JsonElement> Entry in Arguments)

            {
                string FieldName = Entry.Key;
                JsonElement Value = Entry.Value;

                if (Value.ValueKind == JsonValueKind.Null)

                {
                    continue;

                }

                if (string.Equals(FieldName, "Format", StringComparison.OrdinalIgnoreCase))

                {

                    if (Value.ValueKind != JsonValueKind.String)
                    {

                        return "Invalid request parameters: Format must be a string.";

                    }

                    string Text = Value.GetString() ?? string.Empty;

                    if (
                        !Formats.Any(Option =>
                            string.Equals(Option, Text, StringComparison.OrdinalIgnoreCase)
                        )
                    )
                    {

                        return
                            $"Invalid request parameters: Format '{TruncateForLog(Text, 50)}' "
                            + $"is not supported. Supported values: {string.Join(", ", Formats)}."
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
            Name = "Read-Structured",
            Title = "Read Structured",
            ReadOnly = true,
            Destructive = false,
            Idempotent = true,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Reads a JSON, XML, or YAML file as structured data and returns the node selected by a structural path (dot/bracket syntax for JSON and YAML, slash syntax with one-based sibling indexes and @attribute finals for XML), rendered as indented JSON or format-native XML text, plus the selected node's child paths. The root is returned when no path is given. Malformed documents and missing paths are refused with typed errors. Byte-exact raw reading remains Read-File's job."
        )]

        public static CallToolResult Execute(
            [Description(
                "File path to the structured document. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,
            [Description(
                "Document format: Auto (default; by extension, then content sniffing), JSON, XML, or YAML."
            )]
                StructuredFormatKind Format = StructuredFormatKind.Auto,
            [Description(
                "Structural path to select: dot/bracket syntax for JSON and YAML (for example store.book[0].author), slash syntax for XML (for example /store/book[1]/@lang), or empty for the document root."
            )]
                string? PathExpression = null,
            [Description(
                "Whether file size is included in the structured result. Default true."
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
                        Message = "Open-Gate: Validating configuration and path...",
                    }

                );
                ServerSettings Settings = SettingsLoader.LoadOrCreate();

                if (!Settings.Tools.ReadStructured)

                {

                    throw new InvalidOperationException(
                        "Read-Structured is disabled by local permissions in Configure Tools."
                    );

                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Path = Path,
                        Format = Format.ToString(),
                        PathExpression = PathExpression,
                        IncludeMetadata = IncludeMetadata,
                    },
                    Settings
                );

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = $"Open-Gate: Read {Result.Format} structure.",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("Read-Structured succeeded.");

                return ToolResult;
            }
            catch (McpException McpError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Read-Structured failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", McpError.Message);
                App.Warning(
                    "Read-Structured failed [ToolError]: " + TruncateForLog(McpError.Message, 300)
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
                        Message = "Open-Gate: Read-Structured failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.StructuredException StructuredError
                        ? (StructuredError.Category, StructuredError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Read-Structured failed [{Category}] ref={Reference}: "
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
                new TextContentBlock { Text = Result.ValueText },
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
