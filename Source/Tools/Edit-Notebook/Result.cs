using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.EditNotebook

{
    internal sealed class Result

    {
        [Description("Full path of the notebook edited.")]
        public string Path { get; set; } = string.Empty;

        [Description("Notebook operation that produced this result: ReplaceCell, InsertCell, or DeleteCell.")]
        public string Operation { get; set; } = string.Empty;

        [Description("Identifier of the affected cell (the new cell's identifier for inserts).")]
        [JsonPropertyName("CellId")]
        public string CellID { get; set; } = string.Empty;

        [Description(
            "Committed when the edit was atomically written; Preview when DryRun prevented any modification."
        )]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the edit was committed to disk (false for dry runs).")]
        public bool Committed { get; set; }

        [Description("Whether this request ran as a dry run (preview only, file unmodified).")]
        public bool DryRun { get; set; }

        [Description("File size in bytes before the edit.")]
        public long FileSizeBefore { get; set; }

        [Description("File size in bytes after the edit (for previews, the would-be size).")]
        public long FileSizeAfter { get; set; }

        [Description("SHA-256 of the full original notebook content (lowercase hex).")]
        public string SHA256Before { get; set; } = string.Empty;

        [Description(
            "SHA-256 of the resulting notebook content (lowercase hex). For previews this is the would-be result; for commits it is re-verified from disk after replacement."
        )]
        public string SHA256After { get; set; } = string.Empty;

        [Description(
            "Whether the commit used the atomic same-directory replace. Always true for commits; false for previews."
        )]
        public bool AtomicReplaceUsed { get; set; }

        [Description("Whether file attributes and ACLs were preserved by the commit.")]
        public bool MetadataPreserved { get; set; }

        [Description("Creation timestamp (UTC) of the resulting file, when metadata is included.")]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC) of the resulting file, when metadata is included.")]
        public string? LastModifiedUTC { get; set; }

        [Description("Last-access timestamp (UTC) of the resulting file, when metadata is included.")]
        public string? LastAccessUTC { get; set; }

        [Description("Read-only attribute of the resulting file, when metadata is included.")]
        public bool? IsReadOnly { get; set; }

        [Description(
            "Preview of the cell change: the affected cell's before/after source. Null when IncludePreview is false."
        )]
        public string? Preview { get; set; }

        [Description(
            "Opaque token returned by dry runs binding this exact previewed notebook operation. Present it on the commit to prove the committed operation is the previewed one; the token is single-use."
        )]
        public string? PreviewToken { get; set; }

        [Description(
            "Opaque undo token returned by successful commits. Present it to Undo-Edit to restore the previous contents; undo is refused unless the file still matches the committed result exactly."
        )]
        public string? UndoToken { get; set; }

        [Description("Non-fatal notices about the edit.")]
        public List<string> Warnings { get; set; } = [];
    }

}
