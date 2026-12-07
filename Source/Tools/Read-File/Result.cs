using System.ComponentModel;

namespace OpenGate.Tools.ReadFile
{
    internal sealed class Result
    {
        [Description("Identifier of the workspace the file was read from.")]
        public string WorkspaceID { get; set; } = string.Empty;

        [Description("Configured display name of that workspace.")]
        public string DisplayName { get; set; } = string.Empty;

        [Description("File path relative to the workspace root.")]
        public string RelativePath { get; set; } = string.Empty;

        [Description("Mode that produced this result.")]
        public string Mode { get; set; } = string.Empty;

        [Description("File size in bytes.")]
        public long FileSizeBytes { get; set; }

        [Description("Encoding detected or applied for decoding.")]
        public string Encoding { get; set; } = string.Empty;

        [Description("Format applied to the returned content.")]
        public string ContentFormat { get; set; } = string.Empty;

        [Description("Newline representation applied to the returned content.")]
        public string NewlineMode { get; set; } = string.Empty;

        [Description("First line returned (1-based), when the mode is line-based.")]
        public int? StartLine { get; set; }

        [Description("Last line returned (1-based), when the mode is line-based.")]
        public int? EndLine { get; set; }

        [Description("Number of lines in the returned content, when the mode is line-based.")]
        public int? LinesReturned { get; set; }

        [Description("First byte returned (0-based), when the mode is byte-based.")]
        public long? StartByte { get; set; }

        [Description("Number of bytes in the returned content, when the mode is byte-based.")]
        public long? BytesReturned { get; set; }

        [Description("Total lines in the file, when counted.")]
        public long? TotalLineCount { get; set; }

        [Description("Whether the returned content was cut short by a limit.")]
        public bool Truncated { get; set; }

        [Description(
            "Line to pass as StartLine to continue a truncated line-based read, when applicable. Always null in Search mode."
        )]
        public int? NextStartLine { get; set; }

        [Description(
            "Byte offset to pass as StartByte to continue a truncated Bytes read, when applicable."
        )]
        public long? NextStartByte { get; set; }

        [Description("Number of matches found, in Search mode.")]
        public int? MatchCount { get; set; }

        [Description("SHA-256 hash of the full file, when requested.")]
        public string? SHA256 { get; set; }

        [Description("Creation timestamp (UTC), when metadata is included.")]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC), when metadata is included.")]
        public string? LastModifiedUTC { get; set; }

        [Description("Last-access timestamp (UTC), when metadata is included.")]
        public string? LastAccessUTC { get; set; }

        [Description("Whether the file is read-only, when metadata is included.")]
        public bool? IsReadOnly { get; set; }

        [Description("Returned file content, or a short status message in Metadata mode.")]
        public string Content { get; set; } = string.Empty;
    }
}
