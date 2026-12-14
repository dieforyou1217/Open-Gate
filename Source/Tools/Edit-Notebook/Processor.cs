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

            try
            {

                using JsonDocument DuplicateCheck = JsonDocument.Parse(
                    OriginalText.TrimStart('\uFEFF')
                );

                EnsureNoDuplicateNotebookProperties(DuplicateCheck.RootElement);

            }
            catch (JsonException Ex)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook JSON is malformed: " + Ex.Message
                );

            }

            JsonObject Root;

            try
            {

                Root =
                    JsonNode.Parse(OriginalText.TrimStart('\uFEFF')) as JsonObject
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
            int NbformatMinor = Root["nbformat_minor"] is JsonValue MinorValue
                && MinorValue.TryGetValue<int>(out int MinorParsed)
                    ? MinorParsed
                    : 0;
            JsonObject Proposed = (JsonObject)Root.DeepClone();
            JsonArray Cells = (JsonArray)Proposed["cells"]!;
            string AffectedCellID;
            string PreviewText;

            if (Operation == "ReplaceCell")
            {
                (AffectedCellID, PreviewText) = ApplyReplaceCell(Request, Cells);
            }
            else if (Operation == "InsertCell")
            {
                (AffectedCellID, PreviewText) = ApplyInsertCell(
                    Request,
                    Cells,
                    SHA256Before,
                    NbformatMinor
                );
            }
            else
            {
                (AffectedCellID, PreviewText) = ApplyDeleteCell(Request, Cells);
            }

            bool OriginalHadBOM = OriginalBytes.Length >= 3
                && OriginalBytes[0] == 0xEF
                && OriginalBytes[1] == 0xBB
                && OriginalBytes[2] == 0xBF;
            byte[] ProposedBytes = SerializeNotebook(Proposed, OriginalText, OriginalHadBOM);

            if (ProposedBytes.Length > AbsoluteMaxNotebookBytes)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    $"The edited notebook would be {ProposedBytes.Length} bytes, exceeding the maximum editable notebook size of {AbsoluteMaxNotebookBytes} bytes."
                );

            }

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
                    TokenGuard.VerifyReadSnapshot(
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
                    TokenGuard.VerifyPreview(
                        Request.PreviewToken,
                        FinalPath,
                        CurrentIdentity,
                        SHA256Before,
                        SHA256After,
                        "EditNotebook:" + Operation,
                        ComputeParamsHash(Request, Operation, AffectedCellID),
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
                CellID = AffectedCellID,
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
                    Result.PreviewToken = TokenGuard.MintPreview(
                        FinalPath,
                        CurrentIdentity,
                        SHA256Before,
                        SHA256After,
                        "EditNotebook:" + Operation,
                        ComputeParamsHash(Request, Operation, AffectedCellID)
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

            if (ResultingIdentity.Length == 0)
            {

                Warnings.Add("Undo token could not be issued (resulting identity unavailable).");

            }
            else
            {

                string UndoID = Guid.NewGuid().ToString("N");
                TokenGuard.UndoMaterialMetadata UndoMetadata = new()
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

                if (TokenGuard.TrySaveUndoMaterial(UndoID, OriginalBytes, UndoMetadata))
                {

                    try
                    {
                        Result.UndoToken = TokenGuard.MintUndo(
                            UndoID,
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

                    if (Result.UndoToken == null)
                    {

                        Warnings.Add("Undo token could not be issued.");

                    }

                }
                else
                {

                    Warnings.Add(
                        "Undo recovery material could not be stored; no undo token was issued."
                    );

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

            if (Root["cells"] is not JsonArray Cells)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook is missing a cells array."
                );

            }

            for (int Index = 0; Index < Cells.Count; Index++)
            {

                if (Cells[Index] is not JsonObject)
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        $"Notebook cell at index {Index} is not a JSON object."
                    );

                }

            }

        }

        private static JsonObject ParseProposed(byte[] Bytes)

        {
            try
            {

                return JsonNode.Parse(Encoding.UTF8.GetString(Bytes).TrimStart('\uFEFF'))
                    as JsonObject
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

        private static (string CellID, string Preview) ApplyReplaceCell(Request Request, JsonArray Cells)

        {
            if (string.IsNullOrEmpty(Request.CellID))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "ReplaceCell requires CellID (the target cell's stable identifier, or its zero-based index)."
                );

            }

            int Index = FindCellIndex(Cells, Request.CellID);
            JsonObject Cell = (JsonObject)Cells[Index]!;
            string OldType = GetCellString(Cell, "cell_type") ?? "raw";
            string NewType = OldType;

            if (!string.IsNullOrEmpty(Request.NewCellType))
            {

                NewType = NormalizeCellType(Request.NewCellType);

            }

            string OldSource = ReadCellSourceText(Cell);
            bool SourceChanged = Request.Source != null
                && !string.Equals(Request.Source, OldSource, StringComparison.Ordinal);

            if (Request.Source != null)
            {

                SetCellSource(Cell, Request.Source);

            }

            ApplyCellType(
                Cell,
                NewType,
                ClearCodeOutputs: SourceChanged || (NewType == "code" && OldType != "code")
            );
            string NewCellID = GetCellString(Cell, "id") ?? Request.CellID;
            string Preview =
                $"Replace cell {NewCellID} ({OldType} -> {NewType}):\n--- before ---\n{TruncatePreview(OldSource)}\n--- after ---\n{TruncatePreview(Request.Source ?? OldSource)}";

            return (NewCellID, Preview);
        }

        private static (string CellID, string Preview) ApplyInsertCell(
            Request Request,
            JsonArray Cells,
            string SHA256Before,
            int NbformatMinor
        )

        {
            if (Request.Source == null)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "InsertCell requires Source with the new cell source text."
                );

            }

            if (
                !string.IsNullOrEmpty(Request.InsertAfterCellID)
                && !string.IsNullOrEmpty(Request.InsertBeforeCellID)
            )
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "InsertCell accepts at most one of InsertAfterCellID and InsertBeforeCellID."
                );

            }

            string NewType = string.IsNullOrEmpty(Request.NewCellType)
                ? "code"
                : NormalizeCellType(Request.NewCellType);
            int InsertIndex = Cells.Count;
            string PositionDescription = "at end";

            if (!string.IsNullOrEmpty(Request.InsertAfterCellID))
            {
                InsertIndex = FindCellIndex(Cells, Request.InsertAfterCellID) + 1;
                PositionDescription = "after " + Request.InsertAfterCellID;
            }
            else if (!string.IsNullOrEmpty(Request.InsertBeforeCellID))
            {
                InsertIndex = FindCellIndex(Cells, Request.InsertBeforeCellID);
                PositionDescription = "before " + Request.InsertBeforeCellID;
            }

            string NewID;

            if (NbformatMinor < 5)
            {

                if (!string.IsNullOrWhiteSpace(Request.NewCellID))
                {

                    throw new NotebookException(
                        "InvalidParameters",
                        "NewCellID is only supported for notebooks at nbformat_minor 5 or later; this notebook stores no cell ids. The inserted cell is addressed by index."
                    );

                }

                NewID = string.Empty;

            }
            else
            {

                if (!string.IsNullOrWhiteSpace(Request.NewCellID))
                {

                    NewID = Request.NewCellID.Trim();

                    if (!IsValidCellID(NewID))
                    {

                        throw new NotebookException(
                            "InvalidParameters",
                            $"NewCellID '{NewID}' is not a valid notebook cell id (letters, digits, '-' and '_' only)."
                        );

                    }

                }
                else
                {

                    byte[] IdentityBytes = SHA256.HashData(
                        Encoding.UTF8.GetBytes(
                            SHA256Before
                                + "|"
                                + InsertIndex.ToString(
                                    System.Globalization.CultureInfo.InvariantCulture
                                )
                                + "|"
                                + NewType
                                + "|"
                                + (Request.Source ?? string.Empty)
                        )
                    );
                    byte[] GuidBytes = IdentityBytes[..16];

                    GuidBytes[7] = (byte)((GuidBytes[7] & 0x0F) | 0x50);
                    GuidBytes[8] = (byte)((GuidBytes[8] & 0x3F) | 0x80);
                    NewID = new Guid(GuidBytes).ToString();

                }

                foreach (JsonNode? ExistingCell in Cells)
                {

                    if (
                        ExistingCell is JsonObject ExistingObject
                        && string.Equals(
                            GetCellString(ExistingObject, "id"),
                            NewID,
                            StringComparison.Ordinal
                        )
                    )
                    {

                        throw new NotebookException(
                            "InvalidParameters",
                            $"A cell with id '{NewID}' already exists in this notebook; supply a distinct NewCellID."
                        );

                    }

                }

            }

            JsonObject NewCell = new()
            {
                ["cell_type"] = NewType,
                ["metadata"] = new JsonObject(),
                ["source"] = Request.Source,
            };

            if (NbformatMinor >= 5)
            {

                NewCell["id"] = NewID;

            }

            if (NewType == "code")
            {
                NewCell["execution_count"] = null;
                NewCell["outputs"] = new JsonArray();
            }

            Cells.Insert(InsertIndex, NewCell);
            string ReturnedID = NbformatMinor >= 5
                ? NewID
                : InsertIndex.ToString(System.Globalization.CultureInfo.InvariantCulture);
            string Preview =
                $"Insert {NewType} cell {ReturnedID} {PositionDescription}:\n{TruncatePreview(Request.Source ?? string.Empty)}";

            return (ReturnedID, Preview);
        }

        private static (string CellID, string Preview) ApplyDeleteCell(Request Request, JsonArray Cells)

        {
            if (string.IsNullOrEmpty(Request.CellID))
            {

                throw new NotebookException(
                    "InvalidParameters",
                    "DeleteCell requires CellID (the target cell's stable identifier, or its zero-based index)."
                );

            }

            int Index = FindCellIndex(Cells, Request.CellID);
            JsonObject Cell = (JsonObject)Cells[Index]!;
            string OldSource = ReadCellSourceText(Cell);
            string DeletedID = GetCellString(Cell, "id") ?? Request.CellID;

            Cells.RemoveAt(Index);

            string Preview =
                $"Delete cell {DeletedID}:\n{TruncatePreview(OldSource)}";

            return (DeletedID, Preview);
        }

        private static void ApplyCellType(JsonObject Cell, string NewType, bool ClearCodeOutputs)

        {
            Cell["cell_type"] = NewType;

            if (NewType == "code")
            {

                if (ClearCodeOutputs)
                {

                    Cell["outputs"] = new JsonArray();
                    Cell["execution_count"] = null;

                }
                else
                {

                    if (!Cell.ContainsKey("outputs"))
                    {

                        Cell["outputs"] = new JsonArray();

                    }

                    if (!Cell.ContainsKey("execution_count"))
                    {

                        Cell["execution_count"] = null;

                    }

                }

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

        private static void EnsureNoDuplicateNotebookProperties(JsonElement Element)

        {
            if (Element.ValueKind == JsonValueKind.Object)
            {

                HashSet<string> Names = new(StringComparer.Ordinal);

                foreach (JsonProperty Property in Element.EnumerateObject())
                {

                    if (!Names.Add(Property.Name))
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook JSON object contains duplicate property '{Property.Name}'."
                        );

                    }

                    EnsureNoDuplicateNotebookProperties(Property.Value);

                }

            }
            else if (Element.ValueKind == JsonValueKind.Array)
            {

                foreach (JsonElement Child in Element.EnumerateArray())
                {

                    EnsureNoDuplicateNotebookProperties(Child);

                }

            }

        }

        private static bool IsValidCellID(string CellID)

        {
            return CellID.Length > 0
                && CellID.All(Character =>
                    char.IsLetterOrDigit(Character) || Character is '-' or '_'
                );

        }

        private static int FindCellIndex(JsonArray Cells, string CellID)

        {
            int MatchedIndex = -1;
            int MatchCount = 0;

            for (int Index = 0; Index < Cells.Count; Index++)
            {

                if (Cells[Index] is JsonObject CellObj)
                {

                    string? ExistingID = GetCellString(CellObj, "id");

                    if (
                        ExistingID != null
                        && string.Equals(ExistingID, CellID, StringComparison.Ordinal)
                    )
                    {
                        MatchedIndex = Index;
                        MatchCount++;
                    }

                }

            }

            if (MatchCount > 1)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    $"Cell id '{CellID}' is ambiguous: {MatchCount} cells share this id. Address the cell by its zero-based index instead."
                );

            }

            if (MatchedIndex >= 0)
            {

                return MatchedIndex;

            }

            if (
                int.TryParse(
                    CellID,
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
                $"No cell with id '{CellID}' exists in this notebook ({Cells.Count} cells)."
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

        private static byte[] SerializeNotebook(JsonObject Root, string OriginalText, bool HadBOM)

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

                            break;
                        }
                    }

                }

            }

            using MemoryStream Stream = new();

            string WriterNewLine = OriginalText.Contains("\r\n") ? "\r\n" : "\n";

            using (Utf8JsonWriter Writer = new(
                Stream,
                new JsonWriterOptions
                {
                    Indented = Indented,
                    IndentSize = IndentSize,
                    NewLine = WriterNewLine,
                    Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                }
            ))
            {
                Root.WriteTo(Writer);
            }

            string Serialized = Encoding.UTF8.GetString(Stream.ToArray());

            if (OriginalText.EndsWith("\r\n"))
            {
                Serialized += "\r\n";
            }
            else if (OriginalText.EndsWith('\n'))
            {
                Serialized += "\n";
            }

            byte[] SerializedBytes = new UTF8Encoding(false).GetBytes(Serialized);

            return HadBOM ? [0xEF, 0xBB, 0xBF, .. SerializedBytes] : SerializedBytes;
        }

        private static string ComputeParamsHash(Request Request, string Operation, string? EffectiveNewCellID = null)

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
            AppendField(Request.CellID);
            AppendField(EffectiveNewCellID ?? Request.NewCellID);
            AppendField(Request.NewCellType);
            AppendField(Request.Source);
            AppendField(Request.InsertAfterCellID);
            AppendField(Request.InsertBeforeCellID);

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
