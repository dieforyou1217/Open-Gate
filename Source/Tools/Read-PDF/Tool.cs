using System.ComponentModel;

using System.Text.Json;

using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tools.ReadPdf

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
                        "Read-PDF failed [InvalidParameters]: " + TruncateForLog(Problem, 300)
                    );

                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = Problem }],
                    };

                };

        private static string? ValidateArguments(CallToolRequestParams? Params)

        {
            if (Params == null || Params.Name != "Read-PDF")

            {
                return null;

            }

            System.Collections.Generic.IDictionary<string, JsonElement>? Arguments =
                Params.Arguments;

            if (Arguments == null)

            {
                return null;

            }

            string[] StringFields = ["Path"];
            string[] Int32Fields = ["StartPage", "EndPage", "MaxEmbeddedImages"];
            string[] BooleanFields = ["IncludeEmbeddedImages"];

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

                if (Int32Fields.Contains(FieldName, StringComparer.OrdinalIgnoreCase))

                {
                    if (Value.ValueKind != JsonValueKind.Number || !Value.TryGetInt32(out _))
                    {

                        return $"Invalid request parameters: {FieldName} must be an integer.";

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
            Name = "Read-PDF",
            Title = "Read PDF",
            ReadOnly = true,
            Destructive = false,
            Idempotent = true,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]
        [Description(
            "Reads a PDF document from this local computer: extracted text per page in a page range, each page classified as Text, Scanned (images without a text layer), Mixed, Empty, or Error, plus embedded images returned as visual content when they can be losslessly re-encoded (reported by metadata otherwise). Encrypted PDFs are refused. Rendered page images are outside its scope; scanned pages surface their embedded images instead."
        )]

        public static CallToolResult Execute(
            [Description(
                "File path to the PDF. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,
            [Description(
                "First page to return (1-based). Default 1."
            )]
                int? StartPage = null,
            [Description(
                "Last page to return (1-based, inclusive). Default the final page."
            )]
                int? EndPage = null,
            [Description(
                "Whether embedded page images are returned as visual content (PNG re-encodes). Default true."
            )]
                bool IncludeEmbeddedImages = true,
            [Description(
                "Maximum embedded images returned as visual content across the range (integer, range 0 to 32). Default 8."
            )]
                int MaxEmbeddedImages = 8,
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

                if (!Settings.Tools.ReadPdf)

                {

                    throw new InvalidOperationException(
                        "Read-PDF is disabled by local permissions in Configure Tools."
                    );

                }

                Result Result = Processor.Execute(
                    new Request
                    {
                        Path = Path,
                        StartPage = StartPage,
                        EndPage = EndPage,
                        IncludeEmbeddedImages = IncludeEmbeddedImages,
                        MaxEmbeddedImages = MaxEmbeddedImages,
                    },
                    Settings
                );

                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = $"Open-Gate: Read PDF ({Result.PageCount} pages).",
                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess("Read-PDF succeeded.");

                return ToolResult;
            }
            catch (McpException McpError)

            {
                Progress?.Report(
                    new ProgressNotificationValue
                    {
                        Progress = 100,
                        Total = 100,
                        Message = "Open-Gate: Read-PDF failed.",
                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", McpError.Message);
                App.Warning(
                    "Read-PDF failed [ToolError]: " + TruncateForLog(McpError.Message, 300)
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
                        Message = "Open-Gate: Read-PDF failed.",
                    }

                );
                (string Category, string Message) =
                    ExceptionObject is Processor.PdfException PdfError
                        ? (PdfError.Category, PdfError.Message)
                        : OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Read-PDF failed [{Category}] ref={Reference}: "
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

            foreach (byte[] ImageBytes in Result.EmbeddedImageBytes)
            {
                Content.Add(
                    new ImageContentBlock { Data = ImageBytes, MimeType = "image/png" }
                );
            }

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
