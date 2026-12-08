using System.ComponentModel;

namespace OpenGate.Tools.ReadFile
{
    internal sealed class Result
    {
        [Description("Full path of the file read.")]
        public string Path { get; set; } = string.Empty;

        [Description("Mode that produced this result.")]
        public string Mode { get; set; } = string.Empty;

        [Description("File size in bytes.")]
        public long FileSizeBytes { get; set; }

        [Description("Encoding detected or applied for decoding; Binary in Bytes mode.")]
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

        [Description(
            "Whether the returned content was cut short by a limit. NextStartLine or NextStartByte gives the offset to continue from, when applicable; in Search mode use NextMatchOffset and/or NextScanByte as described there."
        )]
        public bool Truncated { get; set; }

        [Description(
            "Line to pass as StartLine to continue a truncated line-based read, when applicable. Always null in Search mode. Inclusive: when output was cut mid-line, this is that partial line's number, so resuming re-reads the complete line (already-seen prefix repeats, nothing is skipped). Always null in Tail mode: the tail window is anchored at end-of-file, and Truncated plus StartLine show whether earlier lines exist before the returned window."
        )]
        public int? NextStartLine { get; set; }

        [Description(
            "Byte offset to pass as StartByte to continue a truncated Bytes read, when applicable."
        )]
        public long? NextStartByte { get; set; }

        [Description(
            "Matches actually delivered in this response (after MatchOffset skipping and any output-limit trimming), within the scan limits, in Search mode. Context lines never contribute. When trimming would deliver zero matches, the request fails with a too-small MaxOutputCharacters error instead of returning a fragment or an unchanged cursor. For the total across pages, follow NextMatchOffset and NextScanByte until Truncated is false."
        )]
        public int? MatchCount { get; set; }

        [Description(
            "MatchOffset to pass on the next Search request to continue past this page's matches within the current scan segment, when more matches remain in that segment. Null when the segment's matches are exhausted. If NextScanByte is also present, advance MatchOffset only and keep ScanStartByte unchanged; never advance both cursors from the same response, or matches will be skipped. When zero matches were delivered the request fails rather than returning this cursor unchanged. Paging assumes the file is unchanged between requests; supply SearchSnapshot to have a change refused instead of mixing file versions."
        )]
        public long? NextMatchOffset { get; set; }

        [Description(
            "Byte offset to pass as ScanStartByte on the next Search request to continue from the next unscanned line. Null when the scan completed within MaxScanBytes. Returned without NextMatchOffset once the current segment's matches are exhausted: then advance ScanStartByte to this value and reset MatchOffset to 0. If NextMatchOffset is also present, continue MatchOffset paging first and do not advance ScanStartByte yet. Offsets are line-boundary estimates from decoded line lengths."
        )]
        public long? NextScanByte { get; set; }

        [Description(
            "Identity of the file snapshot this Search page was produced from (size and content hash, plus path and search fingerprints). Pass it back unchanged as SearchSnapshot on every continuation page: malformed snapshots, snapshots from another file or search, and file changes are each refused with their specific reason instead of silently mixing results from two file versions."
        )]
        public string? SearchSnapshot { get; set; }

        // Indexes (into the formatted line list) of emitted match lines.
        // Internal only: used to recount delivered matches after
        // output-limit truncation without serializing into the schema.
        internal List<int>? MatchLineIndexes { get; set; }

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
