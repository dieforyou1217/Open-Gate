using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.MoveFile

{

    internal sealed class Result

    {

        [Description("Full path of the source file.")]
        public string SourcePath { get; set; } = string.Empty;

        [Description("Full path of the destination file.")]
        public string DestinationPath { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Move-File";

        [Description("Preview for a dry run, Committed for an applied move.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the file was actually moved.")]
        public bool Committed { get; set; }

        [Description("Whether this call was a dry run (no changes made).")]
        public bool DryRun { get; set; }

        [Description("Size of the moved file in bytes.")]
        public long BytesMoved { get; set; }

        [Description("SHA-256 of the source file content. The destination has identical content after a commit.")]
        public string SourceSHA256 { get; set; } = string.Empty;

        [Description("Whether the source and destination are on different volumes, so the move copies and verifies the content before removing the source.")]
        public bool CrossVolume { get; set; }

        [Description("Whether missing parent directories were created, or would be created by a commit of this preview.")]
        public bool CreatedParents { get; set; }

        [Description("Token returned by a dry run, bound to this exact move. Present it on the commit to prove the previewed operation is the one applied.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PreviewToken { get; set; }

        [Description("Last-modified timestamp (UTC) of the moved file. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? LastModifiedUTC { get; set; }

        [Description("Whether the moved file is read-only. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? IsReadOnly { get; set; }

        [Description("Notes about the operation, such as a cross-volume copy.")]
        public List<string> Warnings { get; set; } = [];

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
