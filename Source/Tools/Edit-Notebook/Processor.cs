using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.EditNotebook

{
    internal static class Processor

    {
        private const long AbsoluteMaxNotebookBytes = 16L * 1024 * 1024;

        internal sealed class NotebookException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            EditNotebookPermissionSettings Permissions =
                Settings.EditNotebook
                ?? throw new NotebookException(
                    "AccessDenied",
                    "Local configuration is invalid. Edit-Notebook refused the request."
                );
            string Operation = NormalizeOperation(Request.Operation);

            EnsureOperationAllowed(Operation, Permissions);

            if (
                !string.IsNullOrWhiteSpace(Request.NewCellType)
                && !Permissions.AllowCellTypeChange
            )

            {

                throw new NotebookException(
                    "AccessDenied",
                    "Cell type changes are disabled by local permissions in Configure Permissions."
                );

            }

            if (!Permissions.AllowMetadata)

            {

                Request.IncludeMetadata = false;

            }

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "Requested path is a directory, not a file."
                );

            }

            if (!File.Exists(ResolvedPath))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "Requested notebook was not found; Edit-Notebook requires an existing notebook."
                );

            }

            if (Permissions.BlockSensitiveFiles)
            {

                PolicyGuard.EnsureFileAllowed(ResolvedPath);

            }

            string FinalPath;
            string CurrentIdentity;
            DateTime CurrentMtime;
            long FileSizeBefore;
            bool PreviousIsReadOnly;
            byte[] OriginalBytes;

            {
                using FileStream StreamObject = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );
                FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                    StreamObject,
                    Permissions.AllowNetworkPaths,
                    Permissions.AllowHiddenOrSystemFiles
                );

                if (!Permissions.FollowLinks)
                {

                    PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);

                }

                if (Permissions.BlockSensitiveFiles)
                {

                    PolicyGuard.EnsureFileAllowed(FinalPath);

                }

                if (
                    !PolicyGuard.TryGetHandleIdentity(
                        "initial",
                        StreamObject,
                        out CurrentIdentity,
                        out CurrentMtime,
                        out int IdentityNativeError
                    )
                )
                {

                    throw new NotebookException(
                        "InvalidParameters",
                        $"A verified file identity could not be established (Win32 error {IdentityNativeError})."
                    );

                }

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "initial",
                        StreamObject,
                        out long HandleSize,
                        out _,
                        out _,
                        out _,
                        out bool? HandleIsReadOnly,
                        out int MetadataNativeError,
                        out string? MetadataFailureDetail
                    )
                )
                {

                    throw new NotebookException(
                        "FileSizeUnavailable",
                        MetadataFailureDetail
                            ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                    );

                }

                if (HandleSize > AbsoluteMaxNotebookBytes)
                {

                    throw new NotebookException(
                        "InvalidParameters",
                        $"Notebook size {HandleSize} bytes exceeds the maximum editable notebook size of {AbsoluteMaxNotebookBytes} bytes."
                    );

                }

                FileSizeBefore = HandleSize;
                PreviousIsReadOnly = HandleIsReadOnly == true;
                OriginalBytes = ReadAllBytes(StreamObject, HandleSize);
            }

            string SHA256Before = Convert.ToHexStringLower(SHA256.HashData(OriginalBytes));
            string OriginalText;

            try
            {

                OriginalText = new UTF8Encoding(false, true).GetString(OriginalBytes);

            }
            catch (DecoderFallbackException)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook content is not valid UTF-8."
                );

            }

            JsonObject Root;

            try
            {

                Root =
                    JsonNode.Parse(OriginalBytes) as JsonObject
                    ?? throw new NotebookException(
                        "InvalidNotebook",
                        "Notebook root is not a JSON object."
                    );

            }
            catch (JsonException Ex)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook JSON is malformed: " + Ex.Message
                );

            }

            ValidateNotebookShape(Root);
            JsonObject Proposed = (JsonObject)Root.DeepClone();
            JsonArray Cells = (JsonArray)Proposed["cells"]!;
            string AffectedCellId;
            string PreviewText;

            if (Operation == "ReplaceCell")
            {
                (AffectedCellId, PreviewText) = ApplyReplaceCell(Request, Cells);
            }
            else if (Operation == "InsertCell")
            {
                (AffectedCellId, PreviewText) = ApplyInsertCell(Request, Cells);
            }
            else
            {
                (AffectedCellId, PreviewText) = ApplyDeleteCell(Request, Cells);
            }

            byte[] ProposedBytes = SerializeNotebook(Proposed, OriginalText);
            ValidateNotebookShape(ParseProposed(ProposedBytes));
            string SHA256After = Convert.ToHexStringLower(SHA256.HashData(ProposedBytes));
            List<string> Warnings = [];

            string? Expected = Request.ExpectedOriginalSHA256?.Trim().ToLowerInvariant();

            if (Expected != null && Expected.Length > 0)
            {

                if (Expected.Length != 64 || !Expected.All(Uri.IsHexDigit))
                {

                    throw new NotebookException(
                        "InvalidParameters",
                        "ExpectedOriginalSHA256 must be a 64-character hexadecimal SHA-256."
                    );

                }

                if (!string.Equals(Expected, SHA256Before, StringComparison.Ordinal))
                {

                    if (!Request.DryRun)
                    {

                        throw new NotebookException(
                            "StaleFingerprint",
                            "The file changed since ExpectedOriginalSHA256 was taken (expected "
                                + Expected
                                + ", actual "
                                + SHA256Before
                                + "). Re-read the file and retry; nothing was modified."
                        );

                    }

                    Warnings.Add(
                        "ExpectedOriginalSHA256 does not match the current file; a commit with this fingerprint would be refused as stale."
                    );
                }

            }
            else if (!Request.DryRun)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "ExpectedOriginalSHA256 is required to commit an edit. Read the notebook first and pass its SHA-256 back."
                );

            }

            if (!string.IsNullOrEmpty(Request.ReadSnapshotToken))

            {
                (string Category, string Message)? SnapshotError =
                    OperationTokens.VerifyReadSnapshot(
                        Request.ReadSnapshotToken,
                        FinalPath,
                        CurrentIdentity,
                        FileSizeBefore,
                        CurrentMtime.Ticks,
                        SHA256Before.Substring(0, 16),
                        SHA256Before
                    );

                if (SnapshotError != null)
                {

                    throw new NotebookException(
                        SnapshotError.Value.Category,
                        SnapshotError.Value.Message
                    );

                }

            }

            if (!Request.DryRun && !string.IsNullOrEmpty(Request.PreviewToken))

            {
                (string Category, string Message)? PreviewError =
                    OperationTokens.VerifyPreview(
                        Request.PreviewToken,
                        FinalPath,
                        CurrentIdentity,
                        SHA256Before,
                        SHA256After,
                        "EditNotebook:" + Operation,
                        ComputeParamsHash(Request, Operation, AffectedCellId),
                        Consume: true
                    );

                if (PreviewError != null)
                {

                    throw new NotebookException(
                        PreviewError.Value.Category,
                        PreviewError.Value.Message
                    );

                }

            }

            Result Result = new()
            {
                Path = ResolvedPath,
                Operation = Operation,
                CellId = AffectedCellId,
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                FileSizeBefore = FileSizeBefore,
                FileSizeAfter = ProposedBytes.Length,
                SHA256Before = SHA256Before,
                SHA256After = SHA256After,
                Preview = Request.IncludePreview ? PreviewText : null,
                Warnings = Warnings,
            };

            if (Request.DryRun)
            {

                try
                {
                    Result.PreviewToken = OperationTokens.MintPreview(
                        FinalPath,
                        CurrentIdentity,
                        SHA256Before,
                        SHA256After,
                        "EditNotebook:" + Operation,
                        ComputeParamsHash(Request, Operation, AffectedCellId)
                    );
                }
                catch (Exception)
                {
                    Result.PreviewToken = null;
                }

                return Result;

            }

            OpenGate.Tools.EditFile.Processor.CommitResult Commit =
                OpenGate.Tools.EditFile.Processor.CommitAtomic(
                    ResolvedPath,
                    FinalPath,
                    true,
                    ProposedBytes,
                    SHA256After,
                    SHA256Before,
                    CurrentIdentity,
                    Permissions
                );

            Result.AtomicReplaceUsed = Commit.AtomicReplaceUsed;
            Result.MetadataPreserved = Commit.MetadataPreserved;
            Warnings.AddRange(Commit.Warnings);
            string ResultingIdentity = CaptureResultingIdentity(ResolvedPath, Permissions);

            if (ResultingIdentity.Length > 0)
            {

                string UndoId = Guid.NewGuid().ToString("N");
                OperationTokens.UndoMaterialMetadata UndoMetadata = new()
                {
                    Path = FinalPath,
                    ResultingIdentity = ResultingIdentity,
                    PreviousSHA256 = SHA256Before,
                    ResultSHA256 = SHA256After,
                    PreviousSize = FileSizeBefore,
                    PreviousMtimeTicks = CurrentMtime.Ticks,
                    PreviousIsReadOnly = PreviousIsReadOnly,
                    Encoding = "UTF8",
                    NewlineMode = OriginalText.Contains("\r\n") ? "CRLF" : "LF",
                    HadBOM = OriginalBytes.Length >= 3
                        && OriginalBytes[0] == 0xEF
                        && OriginalBytes[1] == 0xBB
                        && OriginalBytes[2] == 0xBF,
                    CreatedUnixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                };

                if (OperationTokens.TrySaveUndoMaterial(UndoId, OriginalBytes, UndoMetadata))
                {

                    try
                    {
                        Result.UndoToken = OperationTokens.MintUndo(
                            UndoId,
                            FinalPath,
                            ResultingIdentity,
                            SHA256Before,
                            SHA256After
                        );
                    }
                    catch (Exception)
                    {
                        Result.UndoToken = null;
                    }

                }

            }

            if (Request.IncludeMetadata)
            {

                Result.CreatedUTC = Commit.CreatedUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastModifiedUTC = Commit.LastWriteUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastAccessUTC = Commit.LastAccessUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.IsReadOnly = Commit.IsReadOnly;

            }

            return Result;
        }

        private static string NormalizeOperation(string? Operation)

        {
            string Text = Operation?.Trim() ?? string.Empty;

            if (string.Equals(Text, "ReplaceCell", StringComparison.OrdinalIgnoreCase))
            {
                return "ReplaceCell";
            }

            if (string.Equals(Text, "InsertCell", StringComparison.OrdinalIgnoreCase))
            {
                return "InsertCell";
            }

            if (string.Equals(Text, "DeleteCell", StringComparison.OrdinalIgnoreCase))
            {
                return "DeleteCell";
            }

            throw new NotebookException(
                "InvalidParameters",
                $"Operation '{Operation}' is not supported. Supported values: ReplaceCell, InsertCell, DeleteCell."
            );
        }

        private static void EnsureOperationAllowed(
            string Operation,
            EditNotebookPermissionSettings Permissions
        )

        {
            bool Allowed = Operation switch

            {
                "ReplaceCell" => Permissions.AllowReplaceCell,
                "InsertCell" => Permissions.AllowInsertCell,
                "DeleteCell" => Permissions.AllowDeleteCell,
                _ => false,
            };

            if (!Allowed)

            {

                throw new NotebookException(
                    "AccessDenied",
                    Operation
                        + " is disabled by local permissions in Configure Permissions."
                );

            }

        }

        private static void ValidateNotebookShape(JsonObject Root)

        {
            if (
                Root["nbformat"] is not JsonValue NbformatValue
                || !NbformatValue.TryGetValue<int>(out _)
            )
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook is missing a numeric nbformat field."
                );

            }

            if (Root["cells"] is not JsonArray)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook is missing a cells array."
                );

            }

        }

        private static JsonObject ParseProposed(byte[] Bytes)

        {
            try
            {

                return JsonNode.Parse(Bytes) as JsonObject
                    ?? throw new NotebookException(
                        "InvalidNotebook",
                        "Generated notebook root is not a JSON object."
                    );

            }
            catch (JsonException Ex)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Generated notebook JSON is malformed: " + Ex.Message
                );

            }

        }

        private static (string CellId, string Preview) ApplyReplaceCell(Request Request, JsonArray Cells)

        {
            if (string.IsNullOrEmpty(Request.CellId))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "ReplaceCell requires CellId (the target cell's stable identifier, or its zero-based index)."
                );

            }

            if (Request.Source == null)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "ReplaceCell requires Source with the new cell source text."
                );

            }

            int Index = FindCellIndex(Cells, Request.CellId);
            JsonObject Cell = (JsonObject)Cells[Index]!;
            string OldType = GetCellString(Cell, "cell_type") ?? "raw";
            string NewType = OldType;

            if (!string.IsNullOrEmpty(Request.NewCellType))
            {

                NewType = NormalizeCellType(Request.NewCellType);

            }

            string OldSource = ReadCellSourceText(Cell);
            SetCellSource(Cell, Request.Source);
            ApplyCellType(Cell, NewType);
            string NewCellId = GetCellString(Cell, "id") ?? Request.CellId;
            string Preview =
                $"Replace cell {NewCellId} ({OldType} -> {NewType}):\n--- before ---\n{TruncatePreview(OldSource)}\n--- after ---\n{TruncatePreview(Request.Source)}";

            return (NewCellId, Preview);
        }

        private static (string CellId, string Preview) ApplyInsertCell(Request Request, JsonArray Cells)

        {
            if (Request.Source == null)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "InsertCell requires Source with the new cell source text."
                );

            }

            if (
                !string.IsNullOrEmpty(Request.InsertAfterCellId)
                && !string.IsNullOrEmpty(Request.InsertBeforeCellId)
            )
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "InsertCell accepts at most one of InsertAfterCellId and InsertBeforeCellId."
                );

            }

            string NewType = string.IsNullOrEmpty(Request.NewCellType)
                ? "code"
                : NormalizeCellType(Request.NewCellType);
            int InsertIndex = Cells.Count;
            string PositionDescription = "at end";

            if (!string.IsNullOrEmpty(Request.InsertAfterCellId))
            {
                InsertIndex = FindCellIndex(Cells, Request.InsertAfterCellId) + 1;
                PositionDescription = "after " + Request.InsertAfterCellId;
            }
            else if (!string.IsNullOrEmpty(Request.InsertBeforeCellId))
            {
                InsertIndex = FindCellIndex(Cells, Request.InsertBeforeCellId);
                PositionDescription = "before " + Request.InsertBeforeCellId;
            }

            string NewId = string.IsNullOrWhiteSpace(Request.NewCellId)
                ? Guid.NewGuid().ToString()
                : Request.NewCellId.Trim();
            JsonObject NewCell = new()
            {
                ["cell_type"] = NewType,
                ["id"] = NewId,
                ["metadata"] = new JsonObject(),
                ["source"] = Request.Source,
            };

            if (NewType == "code")
            {
                NewCell["execution_count"] = null;
                NewCell["outputs"] = new JsonArray();
            }

            Cells.Insert(InsertIndex, NewCell);
            string Preview =
                $"Insert {NewType} cell {NewId} {PositionDescription}:\n{TruncatePreview(Request.Source)}";

            return (NewId, Preview);
        }

        private static (string CellId, string Preview) ApplyDeleteCell(Request Request, JsonArray Cells)

        {
            if (string.IsNullOrEmpty(Request.CellId))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "DeleteCell requires CellId (the target cell's stable identifier, or its zero-based index)."
                );

            }

            int Index = FindCellIndex(Cells, Request.CellId);
            JsonObject Cell = (JsonObject)Cells[Index]!;
            string OldSource = ReadCellSourceText(Cell);
            string DeletedId = GetCellString(Cell, "id") ?? Request.CellId;

            Cells.RemoveAt(Index);

            string Preview =
                $"Delete cell {DeletedId}:\n{TruncatePreview(OldSource)}";

            return (DeletedId, Preview);
        }

        private static void ApplyCellType(JsonObject Cell, string NewType)

        {
            Cell["cell_type"] = NewType;

            if (NewType == "code")
            {
                Cell["outputs"] = new JsonArray();
                Cell["execution_count"] = null;
            }
            else
            {
                _ = Cell.Remove("outputs");
                _ = Cell.Remove("execution_count");
            }

        }

        private static void SetCellSource(JsonObject Cell, string Source)

        {
            if (Cell["source"] is JsonArray)
            {
                JsonArray Lines = [];

                foreach (string Line in SplitLinesKeepEnds(Source))
                {
                    Lines.Add(JsonValue.Create(Line));
                }

                Cell["source"] = Lines;
            }
            else
            {
                Cell["source"] = Source;
            }

        }

        private static List<string> SplitLinesKeepEnds(string Text)

        {
            List<string> Lines = [];
            int Start = 0;

            for (int Index = 0; Index < Text.Length; Index++)
            {

                if (Text[Index] == '\n')
                {
                    Lines.Add(Text.Substring(Start, Index - Start + 1));
                    Start = Index + 1;
                }

            }

            if (Start < Text.Length)
            {
                Lines.Add(Text.Substring(Start));
            }

            return Lines;
        }

        private static int FindCellIndex(JsonArray Cells, string CellId)

        {
            for (int Index = 0; Index < Cells.Count; Index++)
            {

                if (Cells[Index] is JsonObject CellObj)
                {

                    string? ExistingId = GetCellString(CellObj, "id");

                    if (
                        ExistingId != null
                        && string.Equals(ExistingId, CellId, StringComparison.Ordinal)
                    )
                    {
                        return Index;
                    }

                }

            }

            if (
                int.TryParse(
                    CellId,
                    System.Globalization.NumberStyles.Integer,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out int ParsedIndex
                )
                && ParsedIndex >= 0
                && ParsedIndex < Cells.Count
            )
            {
                return ParsedIndex;
            }

            throw new NotebookException(
                "CellNotFound",
                $"No cell with id '{CellId}' exists in this notebook ({Cells.Count} cells)."
            );
        }

        private static string? GetCellString(JsonObject Cell, string PropertyName)

        {
            return Cell[PropertyName] is JsonValue Value && Value.TryGetValue<string>(out string? Text)
                ? Text
                : null;
        }

        private static string ReadCellSourceText(JsonObject Cell)

        {
            JsonNode? SourceNode = Cell["source"];

            if (SourceNode is null)
            {
                return string.Empty;
            }

            if (SourceNode is JsonValue Value && Value.TryGetValue<string>(out string? Text))
            {
                return Text ?? string.Empty;
            }

            if (SourceNode is JsonArray Lines)
            {
                StringBuilder Builder = new();

                foreach (JsonNode? Line in Lines)
                {

                    if (Line is JsonValue LineValue && LineValue.TryGetValue<string>(out string? LineText))
                    {
                        _ = Builder.Append(LineText ?? string.Empty);
                    }

                }

                return Builder.ToString();
            }

            return string.Empty;
        }

        private static string NormalizeCellType(string? CellType)

        {
            string Text = CellType?.Trim() ?? string.Empty;

            if (string.Equals(Text, "code", StringComparison.OrdinalIgnoreCase))
            {
                return "code";
            }

            if (string.Equals(Text, "markdown", StringComparison.OrdinalIgnoreCase))
            {
                return "markdown";
            }

            if (string.Equals(Text, "raw", StringComparison.OrdinalIgnoreCase))
            {
                return "raw";
            }

            throw new NotebookException(
                "InvalidParameters",
                $"Cell type '{CellType}' is not supported. Supported values: code, markdown, raw."
            );
        }

        private static byte[] SerializeNotebook(JsonObject Root, string OriginalText)

        {
            bool Indented = OriginalText.Contains('\n');
            int IndentSize = 1;

            if (Indented)
            {
                string[] Lines = OriginalText.Split('\n');

                foreach (string Line in Lines)
                {

                    if (Line.Length > 0 && Line[0] == ' ')
                    {
                        int Spaces = 0;

                        while (Spaces < Line.Length && Line[Spaces] == ' ')
                        {
                            Spaces++;
                        }

                        if (Spaces >= 1 && Spaces <= 8 && Spaces < Line.Length && Line[Spaces] == '"')
                        {
                            IndentSize = Spaces;
                        }

                        break;
                    }

                }

            }

            using MemoryStream Stream = new();

            using (Utf8JsonWriter Writer = new(
                Stream,
                new JsonWriterOptions
                {
                    Indented = Indented,
                    IndentSize = IndentSize,
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                }
            ))
            {
                Root.WriteTo(Writer);
            }

            string Serialized = Encoding.UTF8.GetString(Stream.ToArray());

            if (OriginalText.EndsWith('\n'))
            {
                Serialized += "\n";
            }

            return new UTF8Encoding(false).GetBytes(Serialized);
        }

        private static string ComputeParamsHash(Request Request, string Operation, string? EffectiveNewCellId = null)

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(
                    Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                );
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(Operation);
            AppendField(Request.CellId);
            AppendField(EffectiveNewCellId ?? Request.NewCellId);
            AppendField(Request.NewCellType);
            AppendField(Request.Source);
            AppendField(Request.InsertAfterCellId);
            AppendField(Request.InsertBeforeCellId);

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        private static string CaptureResultingIdentity(
            string ResolvedPath,
            EditNotebookPermissionSettings Permissions
        )

        {
            try
            {

                using FileStream Stream = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );

                return PolicyGuard.TryGetHandleIdentity(
                    "postcommit",
                    Stream,
                    out string Identity,
                    out _,
                    out _
                )
                    ? Identity
                    : string.Empty;

            }
            catch (Exception)
            {
                return string.Empty;
            }

        }

        private static string TruncatePreview(string Text)

        {
            const int MaxPreviewCharacters = 4000;

            return Text.Length <= MaxPreviewCharacters
                ? Text
                : Text.Substring(0, MaxPreviewCharacters) + '…';
        }

        private static byte[] ReadAllBytes(FileStream StreamObject, long Size)

        {
            _ = StreamObject.Seek(0, SeekOrigin.Begin);
            byte[] Bytes = new byte[(int)Size];
            int Total = 0;

            while (Total < Bytes.Length)
            {
                int ReadNow = StreamObject.Read(Bytes, Total, Bytes.Length - Total);

                if (ReadNow == 0)
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        "The file ended before the declared notebook size; it may be truncated."
                    );

                }

                Total += ReadNow;
            }

            return Bytes;
        }

    }

}
