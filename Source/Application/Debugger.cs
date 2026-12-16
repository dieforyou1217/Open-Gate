using System.Text.Json;

using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

using OpenGate.Display;
using OpenGate.Menu;

namespace OpenGate

{
    internal static class Debugger

    {
        internal sealed record ToolCallRecord(
            DateTime TimestampUTC,
            string ToolName,
            string Summary,
            bool Flagged = false,
            string Outcome = ""
        )

        {
            internal string TimeText =>
                TimestampUTC
                    .ToLocalTime()
                    .ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        }

        private const int MaxRecordCount = 200;
        private static readonly Queue<ToolCallRecord> Records = [];
        private static readonly Lock SyncRoot = new();
        private static readonly Dictionary<
            string,
            (string Key, string Label, string? PairKey)[]
        > SpecsByTool = new(StringComparer.Ordinal)
        {
            ["Read-File"] =
            [
                ("Mode", "Mode", null),
                ("StartLine", "Start/End Line", "EndLine"),
                ("LineCount", "Count", null),
                ("StartByte", "Start Byte", null),
                ("ByteCount", "Byte Count", null),
                ("SearchQuery", "Query", null),
                ("SearchMode", "Match", null),
                ("CaseSensitive", "Case Sensitive", null),
                ("MaxMatches", "Max Matches", null),
                ("MatchOffset", "Match Offset", null),
                ("ScanStartByte", "Scan Start", null),
                ("SearchSnapshot", "Snapshot", null),
                ("ContextBeforeLines", "Context Before/After", "ContextAfterLines"),
                ("MaxScanBytes", "Scan Limit", null),
                ("Encoding", "Encoding", null),
                ("DecodingErrors", "Errors", null),
                ("ContentFormat", "Format", null),
                ("NewlineMode", "New Line", null),
                ("IncludeMetadata", "Metadata", null),
                ("IncludeSHA256", "SHA-256", null),
                ("MaxOutputCharacters", "Max Output", null),
                ("Path", "Path", null),
                ("Paths", "Paths", null),
            ],
            ["Edit-File"] =
            [
                ("Mode", "Mode", null),
                ("Path", "Path", null),
                ("DryRun", "Dry Run", null),
                ("SearchText", "Search", null),
                ("ReplacementText", "Replacement", null),
                ("Text", "Text", null),
                ("Occurrence", "Occurrence", null),
                ("OccurrenceIndex", "Occurrence Index", null),
                ("InsertPosition", "Insert", null),
                ("CaseSensitive", "Case Sensitive", null),
                ("WholeWord", "Whole Word", null),
                ("LineNumber", "Line", null),
                ("StartCharacter", "Character", "CharacterLength"),
                ("StartByte", "Byte", "ByteLength"),
                ("NewBytesHex", "New Bytes Hex", null),
                ("NewBytesBase64", "New Bytes Base64", null),
                ("LineEditsJSON", "Line Edits", null),
                ("OperationsJSON", "Operations", null),
                ("PatchText", "Patch", null),
                ("MaxReplacements", "Max Replacements", null),
                ("ExpectedOriginalSHA256", "Expected SHA-256", null),
                ("ReadSnapshotToken", "Read Snapshot", null),
                ("PreviewToken", "Preview Token", null),
                ("Encoding", "Encoding", null),
                ("DecodingErrors", "Errors", null),
                ("NewlineMode", "New Line", null),
                ("IncludeMetadata", "Metadata", null),
                ("IncludePreview", "Preview", null),
                ("MaxOutputCharacters", "Max Output", null),
            ],
            ["Edit-Notebook"] =
            [
                ("Operation", "Operation", null),
                ("Path", "Path", null),
                ("CellID", "Cell", null),
                ("NewCellID", "New Cell ID", null),
                ("NewCellType", "New Type", null),
                ("Source", "Source", null),
                ("InsertAfterCellID", "After Cell", null),
                ("InsertBeforeCellID", "Before Cell", null),
                ("ExpectedOriginalSHA256", "Expected SHA-256", null),
                ("ReadSnapshotToken", "Read Snapshot", null),
                ("PreviewToken", "Preview Token", null),
                ("DryRun", "Dry Run", null),
                ("IncludeMetadata", "Metadata", null),
                ("IncludePreview", "Preview", null),
            ],
            ["Edit-Symbol"] =
            [
                ("Operation", "Operation", null),
                ("Path", "Path", null),
                ("SymbolName", "Symbol", null),
                ("ContainingType", "Containing Type", null),
                ("SymbolKind", "Kind", null),
                ("NewName", "New Name", null),
                ("NewText", "New Text", null),
                ("ExpectedOriginalSHA256", "Expected SHA-256", null),
                ("ReadSnapshotToken", "Read Snapshot", null),
                ("PreviewToken", "Preview Token", null),
                ("DryRun", "Dry Run", null),
                ("IncludeMetadata", "Metadata", null),
                ("IncludePreview", "Preview", null),
            ],
            ["Read-Image"] =
            [
                ("Path", "Path", null),
                ("IncludeMetadata", "Metadata", null),
            ],
            ["Read-Notebook"] =
            [
                ("Path", "Path", null),
                ("IncludeOutputs", "Outputs", null),
            ],
            ["Read-PDF"] =
            [
                ("Path", "Path", null),
                ("StartPage", "Pages", "EndPage"),
                ("IncludeEmbeddedImages", "Embedded Images", null),
                ("MaxEmbeddedImages", "Max Images", null),
            ],
            ["Read-Structured"] =
            [
                ("Path", "Path", null),
                ("Format", "Format", null),
                ("PathExpression", "Path Expression", null),
                ("IncludeMetadata", "Metadata", null),
            ],
            ["Undo-Edit"] =
            [
                ("Path", "Path", null),
                ("UndoToken", "Undo Token", null),
                ("IncludeMetadata", "Metadata", null),
            ],
            ["List-Directory"] =
            [
                ("Path", "Path", null),
                ("Pattern", "Pattern", null),
                ("ExcludePattern", "Exclude", null),
                ("Recursive", "Recursive", null),
                ("MaxDepth", "Max Depth", null),
                ("IncludeFiles", "Files", null),
                ("IncludeDirectories", "Directories", null),
                ("IncludeLinks", "Links", null),
                ("IncludeHidden", "Hidden", null),
                ("IncludeMetadata", "Metadata", null),
                ("SortBy", "Sort", null),
                ("Descending", "Descending", null),
                ("MaxEntries", "Max Entries", null),
                ("StartAfter", "Start After", null),
                ("StartAfterScan", "Scan Resume", null),
                ("MaxScanEntries", "Scan Limit", null),
            ],
            ["Grep"] =
            [
                ("Path", "Path", null),
                ("Query", "Query", null),
                ("SearchMode", "Mode", null),
                ("CaseSensitive", "Case Sensitive", null),
                ("IncludePattern", "Include", null),
                ("ExcludePattern", "Exclude", null),
                ("MaxDepth", "Max Depth", null),
                ("IncludeHidden", "Hidden", null),
                ("ContextBeforeLines", "Context Before/After", "ContextAfterLines"),
                ("MaxMatches", "Max Matches", null),
                ("MatchOffset", "Match Offset", null),
                ("MaxFiles", "Max Files", null),
                ("MaxScanBytes", "Scan Limit", null),
                ("OutputMode", "Output", null),
                ("DecodingErrors", "Errors", null),
                ("BinaryPolicy", "Binary", null),
                ("MaxOutputCharacters", "Max Output", null),
                ("StartFile", "Start File", null),
                ("StartByte", "Start Byte", null),
            ],
            ["Write-File"] =
            [
                ("Path", "Path", null),
                ("Content", "Content", null),
                ("DryRun", "Dry Run", null),
                ("Overwrite", "Overwrite", null),
                ("CreateParentDirectories", "Create Parents", null),
                ("ExpectedOriginalSHA256", "Expected SHA-256", null),
                ("PreviewToken", "Preview Token", null),
                ("Encoding", "Encoding", null),
                ("NewlineMode", "New Line", null),
                ("IncludeMetadata", "Metadata", null),
                ("IncludePreview", "Preview", null),
                ("MaxOutputCharacters", "Max Output", null),
            ],
            ["Move-File"] =
            [
                ("SourcePath", "Source", null),
                ("DestinationPath", "Destination", null),
                ("DryRun", "Dry Run", null),
                ("CreateParentDirectories", "Create Parents", null),
                ("ExpectedSourceSHA256", "Expected SHA-256", null),
                ("PreviewToken", "Preview Token", null),
                ("IncludeMetadata", "Metadata", null),
            ],
            ["Run-Command"] =
            [
                ("Shell", "Shell", null),
                ("Executable", "Executable", null),
                ("CommandLine", "Command", null),
                ("Arguments", "Arguments", null),
                ("WorkingDirectory", "Working Directory", null),
                ("StandardInput", "Input", null),
                ("Environment", "Environment", null),
                ("TimeoutSeconds", "Timeout", null),
                ("MaxOutputCharacters", "Max Output", null),
                ("DryRun", "Dry Run", null),
                ("PreviewToken", "Preview Token", null),
            ],
            ["Delete-File"] =
            [
                ("Path", "Path", null),
                ("DryRun", "Dry Run", null),
                ("Recursive", "Recursive", null),
                ("UseRecycleBin", "Recycle Bin", null),
                ("IncludeEntries", "Entries", null),
                ("ExpectedSHA256", "Expected SHA-256", null),
                ("PreviewToken", "Preview Token", null),
                ("IncludeMetadata", "Metadata", null),
            ],
            ["Manage-Process"] =
            [
                ("Action", "Action", null),
                ("SessionID", "Session", null),
                ("Shell", "Shell", null),
                ("CommandLine", "Command", null),
                ("Executable", "Executable", null),
                ("Arguments", "Arguments", null),
                ("WorkingDirectory", "Working Directory", null),
                ("StandardInput", "Input", null),
                ("Environment", "Environment", null),
                ("MaxOutputCharacters", "Max Output", null),
                ("DryRun", "Dry Run", null),
            ],
            ["Take-Screenshot"] =
            [
                ("Target", "Target", null),
                ("MonitorIndex", "Monitor", null),
                ("RegionX", "Region X/Y", "RegionY"),
                ("RegionWidth", "Region W/H", "RegionHeight"),
                ("WindowTitle", "Window", null),
                ("IncludeCursor", "Cursor", null),
                ("MaxLongEdge", "Max Long Edge", null),
                ("Format", "Format", null),
                ("Quality", "Quality", null),
            ],
            ["Send-Input"] =
            [
                ("Mode", "Mode", null),
                ("Action", "Action", null),
                ("WindowTitle", "Window", null),
                ("WindowClass", "Class", null),
                ("IncludeChildren", "Children", null),
                ("WindowHandle", "Handle", null),
                ("Text", "Text", null),
                ("Keys", "Keys", null),
                ("MouseX", "Mouse X/Y", "MouseY"),
                ("EndX", "End X/Y", "EndY"),
                ("Button", "Button", null),
                ("DoubleClick", "Double Click", null),
                ("ScrollDelta", "Scroll", null),
                ("Horizontal", "Horizontal", null),
                ("DelayMilliseconds", "Delay", null),
                ("DryRun", "Dry Run", null),
                ("PreviewToken", "Preview Token", null),
            ],
            ["Create-Directory"] =
            [
                ("Path", "Path", null),
                ("DryRun", "Dry Run", null),
                ("CreateParents", "Parents", null),
                ("IncludeMetadata", "Metadata", null),
            ],
        };

        internal static readonly McpRequestFilter<CallToolRequestParams, CallToolResult> ToolCallFilter =
            Next =>
                async (Context, CancellationToken) =>
                {

                    CallToolResult ToolResult;

                    try
                    {

                        ToolResult = await Next(Context, CancellationToken);

                    }
                    catch (Exception Ex)
                    {

                        Record(
                            Context.Params,
                            "Error: " + Ex.GetType().Name + ": " + SingleLine(Ex.Message, 160),
                            true
                        );

                        throw;

                    }

                    (string OutcomeText, bool OutcomeFlagged) = FormatOutcome(ToolResult);

                    Record(Context.Params, OutcomeText, OutcomeFlagged);

                    return ToolResult;
                };

        internal static bool ShowProgress(Status ServerStatus, Status TunnelStatus)

        {
            bool ExitRequested = false;

            _ = Runner.ShowInteractiveMenu(
                "View Progress",
                BuildOptions,
                Option =>
                {
                    if (Option.OptionKey == "1")

                    {
                        return false;

                    }

                    if (Option.OptionKey == "2")

                    {
                        ExitRequested = true;

                        return false;

                    }

                    return true;

                },
                ServerStatus,
                TunnelStatus,
                ShowHeaderDivider: true,
                GetCtrlClickCopyText: BuildCopyText
            );

            return ExitRequested;

        }

        internal static bool ShowUsage(Status ServerStatus, Status TunnelStatus)

        {
            bool ExitRequested = false;

            _ = Runner.ShowInteractiveMenu(
                "View Usage",
                BuildUsageOptions,
                Option =>
                {
                    if (Option.OptionKey == "1")

                    {
                        return false;

                    }

                    if (Option.OptionKey == "2")

                    {
                        ExitRequested = true;

                        return false;

                    }

                    return true;

                },
                ServerStatus,
                TunnelStatus,
                ShowHeaderDivider: true
            );

            return ExitRequested;

        }

        private static void Record(CallToolRequestParams? Params, string Outcome, bool Flagged)

        {
            if (Params?.Name is not { Length: > 0 } ToolName)

            {
                return;

            }

            string Summary = Params.Arguments is { Count: > 0 } Arguments
                ? FormatSummary(ToolName, Arguments)
                : "no arguments";

            if (Outcome.Length > 0)

            {

                Summary += ", " + Outcome;

            }

            lock (SyncRoot)

            {
                Records.Enqueue(new(DateTime.UtcNow, ToolName, Summary, Flagged, Outcome));

                while (Records.Count > MaxRecordCount)

                {
                    _ = Records.Dequeue();

                }

            }

        }

        private static string SingleLine(string Text, int MaximumLength)

        {
            char[] Characters = Text.ToCharArray();

            for (int Index = 0; Index < Characters.Length; Index++)

            {

                if (char.IsControl(Characters[Index]))

                {

                    Characters[Index] = ' ';

                }

            }

            return TruncateText(new string(Characters), MaximumLength);

        }

        private static (string Text, bool Flagged) FormatOutcome(CallToolResult Result)

        {
            if (Result.IsError == true)

            {

                string ErrorText =
                    Result.Content?.OfType<TextContentBlock>().FirstOrDefault()?.Text ?? "error";

                return ("Error: " + SingleLine(ErrorText, 160), true);

            }

            if (Result.StructuredContent is { } Structured)
            {

                List<string> Parts = [];

                void AddField(string Name, string Label)
                {

                    if (
                        Structured.TryGetProperty(Name, out JsonElement Value)
                        && Value.ValueKind != JsonValueKind.Null
                    )
                    {

                        Parts.Add(Label + ": " + Value.GetRawText().Trim('"'));

                    }

                }

                AddField("Status", "Status");
                AddField("LinesReturned", "Lines");
                AddField("BytesReturned", "Bytes");
                AddField("MatchCount", "Matches");
                AddField("ReplacementsMade", "Replacements");
                AddField("ReferencesUpdated", "References");
                AddField("CellCount", "Cells");
                AddField("EntriesReturned", "Entries");
                AddField("TotalMatched", "Total");
                AddField("MatchesFound", "Matches");
                AddField("FilesSearched", "Files searched");
                AddField("FilesWithMatches", "Matched files");
                AddField("BytesWritten", "Bytes written");
                AddField("BytesMoved", "Bytes moved");
                AddField("ExitCode", "Exit");
                AddField("Shell", "Shell");
                AddField("OutputCharacters", "Output Characters");
                AddField("DurationMilliseconds", "Duration Milliseconds");
                AddField("EntriesAffected", "Entries");
                AddField("RecycleBinUsed", "Recycled");
                AddField("State", "State");
                AddField("ProcessID", "PID");
                AddField("CaptureRoute", "Route");
                AddField("BlankDetected", "Blank");
                AddField("MessagesPosted", "Messages");
                AddField("MessagesFailed", "Refused");
                AddField("CharactersSent", "Characters");
                AddField("KeysSent", "Keys");
                AddField("ClicksSent", "Clicks");
                AddField("FilesRead", "Files read");
                AddField("FilesFailed", "File failures");
                AddField("TotalCharacters", "Characters");
                AddField("Created", "Created");
                AddField("ExistedBefore", "Existed");
                AddField("CreatedParents", "Parents created");

                if (
                    Structured.TryGetProperty("Truncated", out JsonElement TruncatedValue)
                    && TruncatedValue.ValueKind == JsonValueKind.True
                )

                {

                    Parts.Add("Truncated");

                }

                bool TimedOut =
                    Structured.TryGetProperty("TimedOut", out JsonElement TimedOutValue)
                    && TimedOutValue.ValueKind == JsonValueKind.True;

                if (TimedOut)

                {
                    Parts.Add("Timed out");
                }

                int SkippedCount = 0;

                foreach (string SkippedField in new[] { "SkippedFiles", "SkippedDirectories" })
                {

                    if (
                        Structured.TryGetProperty(SkippedField, out JsonElement SkippedValue)
                        && SkippedValue.ValueKind == JsonValueKind.Array
                    )
                    {

                        SkippedCount += SkippedValue.GetArrayLength();

                    }

                }

                bool HasListWarnings =
                    Structured.TryGetProperty("Warnings", out JsonElement WarningsValue)
                    && WarningsValue.ValueKind == JsonValueKind.Array
                    && WarningsValue.GetArrayLength() > 0;

                if (HasListWarnings)
                {

                    string FirstWarning =
                        WarningsValue[0].ValueKind == JsonValueKind.String
                            ? WarningsValue[0].GetString() ?? string.Empty
                            : WarningsValue[0].GetRawText();

                    Parts.Add("Warning: " + SingleLine(FirstWarning, 120));

                }

                if (SkippedCount > 0)
                {

                    Parts.Add("Skipped: " + SkippedCount);

                }

                bool HasWarnings = HasListWarnings || SkippedCount > 0 || TimedOut;

                if (Parts.Count > 0)
                {

                    return (string.Join(", ", Parts), HasWarnings);

                }

            }

            return (string.Empty, false);

        }

        private static string FormatSummary(
            string ToolName,
            System.Collections.Generic.IDictionary<string, JsonElement> Arguments
        )

        {
            if (SpecsByTool.TryGetValue(ToolName, out var ToolSpec))

            {

                return FormatSpecSummary(Arguments, ToolSpec);

            }

            List<string> Parts = [];
            IEnumerable<KeyValuePair<string, JsonElement>> Ordered = Arguments
                .OrderBy(Argument =>
                    string.Equals(Argument.Key, "Mode", StringComparison.OrdinalIgnoreCase) ? 0
                    : string.Equals(Argument.Key, "Operation", StringComparison.OrdinalIgnoreCase) ? 0
                    : string.Equals(Argument.Key, "Path", StringComparison.OrdinalIgnoreCase) ? 1
                    : 2
                );

            foreach (KeyValuePair<string, JsonElement> Argument in Ordered)

            {
                string Text = Argument.Value.ValueKind switch

                {
                    JsonValueKind.String => FormatStringValue(
                        Argument.Key,
                        Argument.Value.GetString() ?? string.Empty
                    ),
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    JsonValueKind.Null => "null",
                    _ => Argument.Value.GetRawText(),
                };


                Parts.Add(Argument.Key + ": " + Text);

            }

            return string.Join(", ", Parts);

        }

        private static string FormatSpecSummary(
            System.Collections.Generic.IDictionary<string, JsonElement> Arguments,
            (string Key, string Label, string? PairKey)[] Spec
        )

        {
            List<string> Parts = [];
            HashSet<string> Consumed = new(StringComparer.OrdinalIgnoreCase);

            string ElementText(string Key, JsonElement Value)
            {
                return Value.ValueKind == JsonValueKind.String
                    ? FormatStringValue(Key, Value.GetString() ?? string.Empty)
                    : Value.GetRawText();
            }

            string PairText(string Key, string? PairKey)
            {
                string PrimaryText = Arguments.TryGetValue(Key, out JsonElement Primary)
                    ? ElementText(Key, Primary)
                    : "-";
                if (PairKey == null)
                {
                    return PrimaryText;
                }
                string PairValueText = Arguments.TryGetValue(PairKey, out JsonElement PairValue)
                    ? ElementText(PairKey, PairValue)
                    : "-";

                return PrimaryText + "/" + PairValueText;
            }

            foreach ((string Key, string Label, string? PairKey) in Spec)
            {
                if (!Arguments.ContainsKey(Key) && (PairKey == null || !Arguments.ContainsKey(PairKey)))
                {
                    continue;
                }

                _ = Consumed.Add(Key);
                if (PairKey != null)
                {
                    _ = Consumed.Add(PairKey);
                }
                Parts.Add(Label + ": " + PairText(Key, PairKey));
            }

            foreach (KeyValuePair<string, JsonElement> Argument in Arguments)

            {
                if (!Consumed.Contains(Argument.Key))

                {
                    Parts.Add(Argument.Key + ": " + ElementText(Argument.Key, Argument.Value));
                }
            }

            return string.Join(", ", Parts);

        }

        private static string FormatStringValue(string Key, string Value)

        {
            if (Value.Length > 400)
            {

                return Value[..400] + "… (" + Value.Length + " chars)";

            }

            if (Key is "Path" or "FromPath" or "ToPath")

            {
                try

                {
                    string FullPath = System.IO.Path.GetFullPath(Value);
                    string RelativePath = System.IO.Path.GetRelativePath(Environment.CurrentDirectory, FullPath);

                    if (System.IO.Path.IsPathRooted(RelativePath))

                    {
                        string? Root = System.IO.Path.GetPathRoot(FullPath);

                        if (!string.IsNullOrEmpty(Root) && FullPath.StartsWith(Root, StringComparison.OrdinalIgnoreCase))

                        {
                            RelativePath = FullPath[Root.Length..];
                        }
                    }

                    return RelativePath.Length > 0 ? RelativePath : Value;
                }
                catch (Exception)

                {
                    return Value;
                }

            }

            return Value;

        }

        private static string TruncateText(string Text, int MaximumLength)

        {
            if (Text.Length <= MaximumLength)

            {
                return Text;

            }

            int Length = Math.Max(0, MaximumLength - 1);

            if (Length > 0 && char.IsHighSurrogate(Text[Length - 1]))

            {
                Length--;

            }

            if (Length > 1)

            {
                int LastSpace = Text.LastIndexOf(' ', Length - 1);

                if (LastSpace > Length / 2)

                {
                    Length = LastSpace;
                }
            }

            return Text[..Length] + '…';

        }

        private static string FlaggedTagOf(ToolCallRecord Record)

        {
            return Record.Outcome.StartsWith("Error: ", StringComparison.Ordinal)
                ? "ERROR"
                : "WARNING";

        }

        private static string GroupKeyOf(ToolCallRecord Record)

        {
            if (!Record.Flagged)
            {

                return Record.ToolName;

            }

            return FlaggedTagOf(Record);

        }

        private static ConsoleColor LevelColorOf(string Label)

        {
            return Label.Contains("[ERROR]", StringComparison.Ordinal)
                ? ConsoleColor.Red
                : ConsoleColor.Magenta;

        }

        private static string FormatFlaggedLabel(ToolCallRecord Record)

        {
            string Tag = FlaggedTagOf(Record);
            string Message = Record.Outcome;

            if (Message.StartsWith("Error: ", StringComparison.Ordinal))
            {

                Message = Message["Error: ".Length..];

            }
            else
            {

                int WarningIndex = Message.IndexOf("Warning: ", StringComparison.Ordinal);

                if (WarningIndex >= 0)
                {

                    Message = Message[(WarningIndex + "Warning: ".Length)..];

                }

            }

            return Record.TimeText + " [" + Tag + "] Tool: " + Record.ToolName + ", " + Message;

        }

        private static string ClipForDisplay(string Text)

        {
            int Limit = Math.Max(1, Painter.SafeWindowWidth() - 4);

            return SingleLine(Text, Limit);
        }

        private static string? BuildCopyText()

        {
            List<ToolCallRecord> Snapshot;
            lock (SyncRoot)

            {

                Snapshot = [.. Records];

            }

            if (Snapshot.Count == 0)
            {

                return null;

            }

            System.Text.StringBuilder Builder = new();
            string? PreviousTool = null;

            for (int Index = Snapshot.Count - 1; Index >= 0; Index--)
            {

                ToolCallRecord Record = Snapshot[Index];
                string GroupKey = GroupKeyOf(Record);

                if (PreviousTool != null && PreviousTool != GroupKey)
                {

                    Builder.AppendLine();

                }

                if (Record.Flagged)
                {

                    Builder.AppendLine(FormatFlaggedLabel(Record));

                }
                else
                {

                    Builder.Append(Record.TimeText);
                    Builder.Append(" [");
                    Builder.Append(Record.ToolName);
                    Builder.Append("] ");
                    Builder.AppendLine(Record.Summary);

                }

                PreviousTool = GroupKey;

            }

            return Builder.ToString();
        }

        private static List<Option> BuildOptions()

        {
            List<Option> Options = [];
            List<ToolCallRecord> Snapshot;
            lock (SyncRoot)

            {

                Snapshot = [.. Records];

            }

            int WindowHeight = Painter.SafeWindowHeight();
            int HeaderLines = 3;
            int FooterLines = 8 + (WindowHeight >= 32 ? 1 : 0);
            int OptionsBudget = WindowHeight - HeaderLines - FooterLines - 2;
            List<(string Label, string GroupKey, bool Flagged, int Count)> Entries = [];
            string? PreviousTool = null;
            int ProjectedRows = 3;

            for (int Index = Snapshot.Count - 1; Index >= 0; Index--)

            {

                ToolCallRecord Record = Snapshot[Index];
                string GroupKey = GroupKeyOf(Record);
                string Label = Record.Flagged
                    ? FormatFlaggedLabel(Record)
                    : Record.TimeText + " [" + Record.ToolName + "] " + Record.Summary;

                if (
                    Record.Flagged
                    && Entries.Count > 0
                    && Entries[^1].Flagged
                    && string.Equals(Entries[^1].GroupKey, GroupKey, StringComparison.Ordinal)
                    && string.Equals(
                        Entries[^1].Label[(Entries[^1].Label.IndexOf("] ", StringComparison.Ordinal) + 2)..],
                        Label[(Label.IndexOf("] ", StringComparison.Ordinal) + 2)..],
                        StringComparison.Ordinal
                    )
                )

                {
                    Entries[^1] = (Entries[^1].Label, GroupKey, true, Entries[^1].Count + 1);

                    continue;

                }

                bool ToolChange = PreviousTool != null && PreviousTool != GroupKey;
                int AddedRows = 1 + (ToolChange ? 1 : 0);

                if (ProjectedRows + AddedRows > OptionsBudget)

                {

                    break;

                }

                Entries.Add((Label, GroupKey, Record.Flagged, 1));
                ProjectedRows += AddedRows;
                PreviousTool = GroupKey;

            }

            List<Option> EntryOptions = [];
            string? RenderedTool = null;

            foreach ((string Label, string GroupKey, bool Flagged, int Count) in Entries)

            {

                if (RenderedTool != null && RenderedTool != GroupKey)

                {

                    EntryOptions.Add(new("", string.Empty, Selectable: false));

                }

                string RenderedLabel = Label;

                if (Count > 1)

                {
                    int ToolPrefixEnd = Label.IndexOf("Tool: ", StringComparison.Ordinal);
                    int CommaIndex = ToolPrefixEnd >= 0
                        ? Label.IndexOf(", ", ToolPrefixEnd, StringComparison.Ordinal)
                        : -1;

                    if (CommaIndex >= 0)

                    {
                        RenderedLabel = Label.Insert(CommaIndex, " (×" + Count + ")");
                    }

                }

                EntryOptions.Add(
                    new(
                        "",
                        ClipForDisplay(RenderedLabel),
                        Color: Flagged ? LevelColorOf(Label) : null,
                        Selectable: false,
                        Error: Flagged
                    )
                );
                RenderedTool = GroupKey;

            }

            if (EntryOptions.Count == 0)
            {

                Options.Add(
                    new(
                        "",
                        Snapshot.Count > 0
                            ? "Terminal too short to show tool calls."
                            : "No tool calls recorded yet.",
                        Selectable: false
                    )
                );

            }
            else
            {

                Options.AddRange(EntryOptions);

            }

            Options.Add(new("1", "Return to Menu"));
            Options.Add(new("2", "Exit"));

            return Options;

        }

        private static List<Option> BuildUsageOptions()

        {
            List<ToolCallRecord> Snapshot;

            lock (SyncRoot)

            {

                Snapshot = [.. Records];

            }

            int ErrorCount = Snapshot.Count(Record =>
                Record.Flagged && FlaggedTagOf(Record) == "ERROR"
            );
            int WarningCount = Snapshot.Count(Record =>
                Record.Flagged && FlaggedTagOf(Record) == "WARNING"
            );
            List<Option> Options = [];

            int WindowHeight = Painter.SafeWindowHeight();
            int FooterLines = 8 + (WindowHeight >= 32 ? 1 : 0);
            int ToolLineBudget = Math.Max(1, WindowHeight - FooterLines - 11);
            List<(string ToolName, int Calls)> Tools = Snapshot
                .GroupBy(Record => Record.ToolName, StringComparer.Ordinal)
                .Select(Group => (ToolName: Group.Key, Calls: Group.Count()))
                .OrderBy(Entry => Entry.ToolName.Length)
                .ThenBy(Entry => Entry.ToolName, StringComparer.Ordinal)
                .Take(ToolLineBudget)
                .ToList();

            foreach ((string ToolName, int Calls) in Tools)

            {
                Options.Add(
                    new("", ToolName + ": " + Calls, Color: ConsoleColor.Cyan, Selectable: false)
                );

            }

            if (Tools.Count == 0)

            {
                Options.Add(new("", "No tool calls recorded yet.", Selectable: false));

            }

            Options.Add(new("", string.Empty, Selectable: false));
            Options.Add(
                new("", "Warnings: " + WarningCount, Color: ConsoleColor.Yellow, Selectable: false)
            );
            Options.Add(new("", "Errors: " + ErrorCount, Color: ConsoleColor.Red, Selectable: false));
            Options.Add(new("1", "Return to Menu"));
            Options.Add(new("2", "Exit"));

            return Options;

        }

    }

}
