using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.DeleteFile

{
    internal sealed class Result

    {
        [Description("Full path that was deleted or previewed.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Delete-File";

        [Description("Preview for a dry run, Committed for an applied delete.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the entry was actually deleted.")]
        public bool Committed { get; set; }

        [Description("Whether this call was a dry run (no changes made).")]
        public bool DryRun { get; set; }

        [Description("Whether the target existed before this call.")]
        public bool FileExistedBefore { get; set; }

        [Description("Whether the target is a directory.")]
        public bool IsDirectory { get; set; }

        [Description("Files and directories covered by this delete (1 for a single file).")]
        public int EntriesAffected { get; set; }

        [Description("Total size in bytes of the deleted content.")]
        public long FileSizeBytes { get; set; }

        [Description("SHA-256 of the file content, or the tree digest for a directory. The commit must present it back as ExpectedSHA256.")]
        public string SHA256Before { get; set; } = string.Empty;

        [Description("Whether the shell recycle bin was used (the delete can be restored from it) or the delete was permanent.")]
        public bool RecycleBinUsed { get; set; }

        [Description("Relative paths covered by the delete, in walk order. Empty unless IncludeEntries is set, and capped at 200 entries.")]
        public List<string> Entries { get; set; } = [];

        [Description("Whether Entries was capped before the whole tree was listed.")]
        public bool EntriesTruncated { get; set; }

        [Description("Creation timestamp (UTC) of the deleted file. Omitted when metadata is disabled or for directories.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC) of the deleted file. Omitted when metadata is disabled or for directories.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? LastModifiedUTC { get; set; }

        [Description("Whether the deleted file was read-only. Omitted when metadata is disabled or for directories.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? IsReadOnly { get; set; }

        [Description("Token returned by a dry run, bound to this exact delete. Present it on the commit to prove the previewed operation is the one applied.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PreviewToken { get; set; }

        [Description("Notes about the operation, such as recycle bin fallbacks.")]
        public List<string> Warnings { get; set; } = [];

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
