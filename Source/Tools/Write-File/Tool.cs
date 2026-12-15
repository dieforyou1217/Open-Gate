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

namespace OpenGate.Tools.WriteFile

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
                    if (Context.Params?.Name == "Write-File")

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
                                ? "AccessDenied: Write-File requires trusted loopback access or a token granted the mcp:write scope. Reconnect the client with write access or enable Write-File locally."
                                : "AccessDenied: Write-File requires trusted loopback access or a token granted the mcp:read scope. Reconnect the client with read access or enable Write-File locally.";

                            _ = Diagnostics.RecordFailure("AccessDenied", Problem);

                            App.Warning(
                                "Write-File failed [AccessDenied]: "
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
                        "Write-File failed [InvalidParameters]: "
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
            if (Params == null || Params.Name != "Write-File")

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

                ["Encoding"] =
                [
                    "Auto",
                    "UTF8",
                    "UTF16LE",
                    "UTF16BE",
                    "UTF32LE",
                    "UTF32BE",
                    "ASCII",
                ],
                ["NewlineMode"] = ["Preserve", "KeepText", "LF", "CRLF", "CR"],
            };

            string[] StringFields =
            [
                "Path",
                "Content",
                "ExpectedOriginalSHA256",
                "PreviewToken",
            ];

            string[] BooleanFields =
            [
                "DryRun",
                "Overwrite",
                "CreateParentDirectories",
                "IncludeMetadata",
                "IncludePreview",
            ];

            string[] IntegerFields = ["MaxOutputCharacters"];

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
            Name = "Write-File",
            Title = "Write File",
            ReadOnly = false,
            Destructive = true,
            Idempotent = false,
            OpenWorld = false,
            UseStructuredContent = true,
            OutputSchemaType = typeof(Result)
        )]

        [Description(
            "Writes a whole text file on this local computer: creates a new file, or replaces an existing file's entire content when Overwrite is set. Content is supplied in full; partial edits belong to Edit-File, and directories are never written through this tool. DryRun (the default) previews the result and returns a PreviewToken without modifying anything; commits require the ExpectedOriginalSHA256 of the file as last read (the empty-file hash for a new file) and write through a same-directory temporary file with an atomic replace, so previous content is never truncated on failure. Overwriting a pre-existing file returns an UndoToken for verified rollback through Undo-Edit; creating a file returns none. A missing parent directory is refused unless CreateParentDirectories is set. Disabled by default: enable Write-File in Configure Tools locally; remote dry runs need only the mcp:read scope, while commits need a token granted the mcp:write scope."
        )]

        public static CallToolResult Execute(

            [Description(
                "File path to write. Device paths, reserved device names, and alternate data streams are rejected."
            )]
                string Path,

            [Description(
                "Full file content to write, verbatim apart from newline-convention conversion. Empty content creates an empty file."
            )]
                string Content,

            [Description(
                "True (default) previews the write without modifying anything. Set false to commit; commits require ExpectedOriginalSHA256."
            )]
                bool DryRun = true,

            [Description(
                "Whether an existing file may be replaced. Default false: an existing target is refused, and surgical changes to existing files belong to Edit-File. Overwriting also requires the AllowOverwrite permission."
            )]
                bool Overwrite = false,

            [Description(
                "Whether missing parent directories are created. Default false: a missing parent directory is refused. Requires the AllowParentCreation permission."
            )]
                bool CreateParentDirectories = false,

            [Description(
                "SHA-256 (64 hex) of the file as last read. Required for commits (DryRun = false) and checked against the current file under lock; for a new file pass the empty-file hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. Optional for dry runs, where a mismatch is reported as a warning."
            )]
                string? ExpectedOriginalSHA256 = null,

            [Description(
                "PreviewToken returned by the dry-run preview of this exact write. When present on a commit, it is verified (signature, expiry, target identity, before/after fingerprints, exact parameters) and consumed; mismatches are refused. Dry runs ignore it and mint a fresh token."
            )]
                string? PreviewToken = null,

            [Description(
                "Text encoding: Auto (default; preserves an existing file's byte-order mark and encoding, UTF-8 without BOM for new files), UTF8, UTF16LE, UTF16BE, UTF32LE, UTF32BE, or ASCII (strict; unencodable characters are refused)."
            )]
                OpenGate.Tools.EditFile.TextEncodingKind Encoding =
                    OpenGate.Tools.EditFile.TextEncodingKind.Auto,

            [Description(
                "Newline handling for the written content: Preserve (default; the existing file's dominant convention, verbatim for new files), KeepText (verbatim), LF, CRLF, or CR."
            )]
                OpenGate.Tools.EditFile.EditNewlineKind NewlineMode =
                    OpenGate.Tools.EditFile.EditNewlineKind.Preserve,

            [Description(
                "Whether resulting-file timestamps and the read-only flag are included. Default true."
            )]
                bool IncludeMetadata = true,

            [Description(
                "Whether a content preview (new file) or unified diff (overwrite) is included. Default true."
            )]
                bool IncludePreview = true,

            [Description(
                "Maximum characters in the preview. Longer previews are truncated."
            )]
                int? MaxOutputCharacters = null,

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

                if (!Settings.Tools.WriteFile)

                {

                    throw new InvalidOperationException(
                        "Write-File is disabled by local permissions in Configure Tools."
                    );

                }

                Request ToolRequest = new()
                {
                    Path = Path,
                    Content = Content ?? string.Empty,
                    DryRun = DryRun,
                    Overwrite = Overwrite,
                    CreateParentDirectories = CreateParentDirectories,
                    ExpectedOriginalSHA256 = ExpectedOriginalSHA256,
                    PreviewToken = PreviewToken,
                    Encoding = Encoding.ToString(),
                    NewlineMode = NewlineMode.ToString(),
                    IncludeMetadata = IncludeMetadata,
                    IncludePreview = IncludePreview,
                    MaxOutputCharacters = MaxOutputCharacters,
                };
                Result Result = Processor.Execute(ToolRequest, Settings);

                Progress?.Report(
                    new ProgressNotificationValue
                    {

                        Progress = 100,
                        Total = 100,
                        Message = Result.Committed
                            ? $"Open-Gate: Wrote {Result.FileSizeAfter} bytes."
                            : "Open-Gate: Previewed write (no changes made).",

                    }

                );
                CallToolResult ToolResult = CreateSuccessResult(Result);

                Diagnostics.RecordSuccess(
                    "Write-File " + (Result.Committed ? "committed." : "previewed.")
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
                        Message = "Open-Gate: Write-File failed.",

                    }

                );

                _ = Diagnostics.RecordFailure("ToolError", MCPError.Message);
                App.Warning(
                    "Write-File failed [ToolError]: " + TruncateForLog(MCPError.Message, 300)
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
                        Message = "Open-Gate: Write-File failed.",

                    }

                );
                (string Category, string Message) =
                    OpenGate.Tools.ReadFile.Processor.ClassifyError(ExceptionObject);
                Message = Message.Replace(
                    "Read-File refused",
                    "Write-File refused",
                    StringComparison.Ordinal
                );
                string Reference = Diagnostics.RecordFailure(Category, Message);

                App.Error(
                    $"Write-File failed [{Category}] ref={Reference}: "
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
