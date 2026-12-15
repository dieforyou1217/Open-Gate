using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.WriteFile

{

    internal sealed class Result

    {

        [Description("Full path of the written file.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Write-File";

        [Description("Preview for a dry run, Committed for an applied write.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the file was actually written.")]
        public bool Committed { get; set; }

        [Description("Whether this call was a dry run (no changes made).")]
        public bool DryRun { get; set; }

        [Description("Whether the file existed before this call.")]
        public bool FileExistedBefore { get; set; }

        [Description("Whether missing parent directories were created, or would be created by a commit of this preview.")]
        public bool CreatedParents { get; set; }

        [Description("Size of the file before this call, or 0 for a new file.")]
        public long FileSizeBefore { get; set; }

        [Description("Size of the file after this call, or the would-be size for a preview.")]
        public long FileSizeAfter { get; set; }

        [Description("Bytes written by a commit. Omitted for previews.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? BytesWritten { get; set; }

        [Description("SHA-256 of the file before this call (the empty-file hash for a new file).")]
        public string SHA256Before { get; set; } = string.Empty;

        [Description("SHA-256 of the resulting file content.")]
        public string SHA256After { get; set; } = string.Empty;

        [Description("Encoding actually used for the written bytes.")]
        public string Encoding { get; set; } = string.Empty;

        [Description("Whether a byte-order mark was written (preserved when overwriting a file that has one).")]
        public bool HadBOM { get; set; }

        [Description("Newline convention actually applied to the written content.")]
        public string NewlineMode { get; set; } = string.Empty;

        [Description("Token returned by a dry run, bound to this exact write. Present it on the commit to prove the previewed operation is the one applied.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PreviewToken { get; set; }

        [Description("Undo token for verified rollback through Undo-Edit. Present only when an existing file was overwritten; creating a file returns no token.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? UndoToken { get; set; }

        [Description("Preview of the written content: the content itself for a new file, a unified diff when overwriting. Omitted when previews are disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Preview { get; set; }

        [Description("Creation timestamp (UTC) of the resulting file. Omitted when metadata is disabled, or for a create preview.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC) of the resulting file. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? LastModifiedUTC { get; set; }

        [Description("Whether the resulting file is read-only. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? IsReadOnly { get; set; }

        [Description("Notes about the operation, such as why no undo token was issued.")]
        public List<string> Warnings { get; set; } = [];

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
