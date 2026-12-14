using System.ComponentModel;

namespace OpenGate.Tools.EditFile

{
    internal sealed class Result

    {
        [Description("Full path of the file edited.")]
        public string Path { get; set; } = string.Empty;

        [Description("Edit mode that produced this result.")]
        public string Mode { get; set; } = string.Empty;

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

        [Description("Number of matches found by the search/anchor criteria.")]
        public long MatchesFound { get; set; }

        [Description("Number of replacements/insertions/deletions applied.")]
        public long ReplacementsMade { get; set; }

        [Description(
            "Byte offset in the ORIGINAL file where the first affected span starts (BOM included), or null when nothing was affected. For MultiOperation this describes the first operation's span in original coordinates."
        )]
        public long? AffectedStartByte { get; set; }

        [Description(
            "Byte offset in the ORIGINAL file where the last affected span ends (exclusive), or null when nothing was affected. For MultiOperation this is the first operation's span end in original coordinates."
        )]
        public long? AffectedEndByte { get; set; }

        [Description("First affected 1-based line number in the original file, when known.")]
        public int? AffectedStartLine { get; set; }

        [Description("Last affected 1-based line number in the original file, when known.")]
        public int? AffectedEndLine { get; set; }

        [Description(
            "Encoding of the file content: Auto-detected name for text modes, or Binary for byte modes."
        )]
        public string Encoding { get; set; } = string.Empty;

        [Description("Whether the original file carried a byte-order mark.")]
        public bool HadBOM { get; set; }

        [Description(
            "Dominant newline convention detected in the original text: CRLF, LF, CR, Mixed, or None (binary/empty)."
        )]
        public string NewlineMode { get; set; } = string.Empty;

        [Description("SHA-256 of the full original file content (lowercase hex).")]
        public string SHA256Before { get; set; } = string.Empty;

        [Description(
            "SHA-256 of the resulting file content (lowercase hex). For previews this is the would-be result; for commits it is re-verified from disk after replacement."
        )]
        public string SHA256After { get; set; } = string.Empty;

        [Description(
            "Whether the commit used an atomic same-directory replace (ReplaceFile). Always true for commits; false for previews and new-file creation via exclusive move."
        )]
        public bool AtomicReplaceUsed { get; set; }

        [Description(
            "Whether file attributes and ACLs were preserved by the commit. Atomic replacement preserves attributes, ACLs, and creation time (ReplaceFile) but the file receives the replacement file's identity (new file ID); see Warnings."
        )]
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
            "Preview of the change: a unified diff for text edits (truncated at MaxOutputCharacters), or a short note for binary edits. Null when IncludePreview is false."
        )]
        public string? Preview { get; set; }

        [Description(
            "Opaque token returned by dry runs binding this exact previewed operation (target identity, original and intended fingerprints, mode, and exact parameters). Present it on the commit to prove the committed operation is the previewed one; the token is single-use."
        )]
        public string? PreviewToken { get; set; }

        [Description(
            "Opaque undo token returned by successful commits to pre-existing files (commits that create a file return none; see Warnings). Present it to Undo-Edit to restore the previous contents; undo is refused unless the file still matches the committed result exactly."
        )]
        public string? UndoToken { get; set; }

        [Description(
            "Non-fatal notices about the edit (for example metadata that cannot be preserved, or a dry-run fingerprint mismatch that would block a commit)."
        )]
        public List<string> Warnings { get; set; } = [];
    }

}
