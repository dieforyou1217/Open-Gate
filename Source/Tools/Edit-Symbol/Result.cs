using System.ComponentModel;

namespace OpenGate.Tools.EditSymbol

{
    internal sealed class Result

    {
        [Description("Full path of the primary file the operation targeted.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation performed: Locate, Replace, or Rename.")]
        public string Operation { get; set; } = string.Empty;

        [Description(
            "Committed when the edit was atomically written; Preview otherwise (dry runs and Locate write nothing)."
        )]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the edit was committed to disk.")]
        public bool Committed { get; set; }

        [Description("Whether this request ran as a dry run (preview only, files unmodified).")]
        public bool DryRun { get; set; }

        [Description("Resolved symbol name when a single declaration matched.")]
        public string? SymbolName { get; set; }

        [Description("Resolved declaration kind: Method, Constructor, Property, Field, Type, or Event.")]
        public string? SymbolKind { get; set; }

        [Description("Containing type name when the declaration is nested in a type.")]
        public string? ContainingType { get; set; }

        [Description("Zero-based character offset of the declaration span in the primary file.")]
        public int SpanStart { get; set; }

        [Description("Length in characters of the declaration span in the primary file.")]
        public int SpanLength { get; set; }

        [Description("1-based first line of the declaration in the primary file.")]
        public int StartLine { get; set; }

        [Description("1-based last line of the declaration in the primary file.")]
        public int EndLine { get; set; }

        [Description("Declaration text as found (for Locate and Replace previews).")]
        public string? SignatureText { get; set; }

        [Description(
            "Files changed by a Rename commit (the primary file plus every file holding a reference), in the order committed."
        )]
        public List<string> AffectedFiles { get; set; } = [];

        [Description("Total identifier replacements applied by a Rename (declaration plus references).")]
        public int ReferencesUpdated { get; set; }

        [Description("Primary file size in bytes before the operation.")]
        public long FileSizeBefore { get; set; }

        [Description("Primary file size in bytes after the operation (would-be size for previews).")]
        public long FileSizeAfter { get; set; }

        [Description("SHA-256 of the primary file content before the operation (lowercase hex).")]
        public string SHA256Before { get; set; } = string.Empty;

        [Description(
            "SHA-256 of the primary file content after the operation (lowercase hex; would-be result for previews)."
        )]
        public string SHA256After { get; set; } = string.Empty;

        [Description(
            "Whether the commit used the atomic same-directory replace. Always true for commits; false for previews and Locate."
        )]
        public bool AtomicReplaceUsed { get; set; }

        [Description("Whether file attributes and ACLs were preserved by the commit.")]
        public bool MetadataPreserved { get; set; }

        [Description("Creation timestamp (UTC) of the primary resulting file, when metadata is included.")]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC) of the primary resulting file, when metadata is included.")]
        public string? LastModifiedUTC { get; set; }

        [Description("Last-access timestamp (UTC) of the primary resulting file, when metadata is included.")]
        public string? LastAccessUTC { get; set; }

        [Description("Read-only attribute of the primary resulting file, when metadata is included.")]
        public bool? IsReadOnly { get; set; }

        [Description(
            "Preview of the change: declaration text for Locate, before/after declaration text for Replace, per-file replacement counts for Rename. Null when IncludePreview is false."
        )]
        public string? Preview { get; set; }

        [Description(
            "Opaque token returned by dry runs binding this exact previewed symbol operation. Present it on the commit to prove the committed operation is the previewed one; the token is single-use."
        )]
        public string? PreviewToken { get; set; }

        [Description(
            "Undo token for the primary file (Replace commits), or null for Rename."
        )]
        public string? UndoToken { get; set; }

        [Description(
            "Undo tokens for Rename commits, one per affected file in AffectedFiles order, for verified rollback through Undo-Edit. An empty string appears where that file's token could not be minted."
        )]
        public List<string> UndoTokens { get; set; } = [];

        [Description("Non-fatal notices about the operation.")]
        public List<string> Warnings { get; set; } = [];
    }

}
