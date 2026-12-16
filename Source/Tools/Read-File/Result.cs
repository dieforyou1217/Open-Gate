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
            "Line to pass as StartLine to continue a truncated Text/Lines read, when applicable. Always omitted (null) in Search and Tail modes (Tail is anchored at end-of-file; Truncated plus StartLine show whether earlier lines exist before the returned window). Text/Lines output is line-atomic: pages end at complete lines and this is the first unread line; a budget too small for one complete line fails with a too-small error instead of returning a fragment to repeat."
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
            "MatchOffset to pass on the next Search request to continue past this page's matches within the current scan segment, when more matches remain in that segment. Omitted (null) when the segment's matches are exhausted. If NextScanByte is also present, advance MatchOffset only and keep ScanStartByte unchanged; never advance both cursors from the same response, or matches will be skipped. When zero matches were delivered the request fails rather than returning this cursor unchanged. Paging assumes the file is unchanged between requests; supply SearchSnapshot to have a change refused instead of mixing file versions."
        )]
        public long? NextMatchOffset { get; set; }

        [Description(
            "Byte offset to pass as ScanStartByte on the next Search request to continue from the next unscanned line. Omitted (null) when the scan completed within MaxScanBytes. Returned without NextMatchOffset once the current segment's matches are exhausted: then advance ScanStartByte to this value and reset MatchOffset to 0. If NextMatchOffset is also present, continue MatchOffset paging first and do not advance ScanStartByte yet. Offsets fall exactly on line boundaries and are the only values accepted as ScanStartByte continuations."
        )]
        public long? NextScanByte { get; set; }

        [Description(
            "Identity of the file snapshot this Search page was produced from (size, sampled content hash, path and search fingerprints, modification time, and filesystem identity from the opened handle). Primary identity is a 64-bit volume serial plus a 128-bit file identifier; on filesystems without FileIdInfo support the fallback identity is the 64-bit volume field (32-bit basic-info serial zero-extended) plus a 64-bit file index, restricted to explicitly unsupported-filesystem errors — unexpected identity failures refuse the search instead of issuing a snapshot. Pass it back unchanged as SearchSnapshot on every continuation page: malformed snapshots, snapshots from another file or search, file changes, and legacy/downgraded snapshots without full identity verification are each refused with their specific reason instead of silently mixing results."
        )]
        public string? SearchSnapshot { get; set; }
        [Description("Opaque receipt bound to the exact file state this read inspected (canonical path, filesystem identity, size, modification time, and content fingerprint). Present it to Edit-File as ReadSnapshotToken to prove the edit targets the state you read; mismatches are refused. Omitted when a verified identity cannot be established for the file.")]
        public string? ReadSnapshotToken { get; set; }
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

        [Description("Per-file results in Multiple mode, in the order the paths were given.")]
        public List<FileReadEntry> Files { get; set; } = [];

        [Description("Files read successfully in Multiple mode.")]
        public int FilesRead { get; set; }

        [Description("Files that could not be read in Multiple mode.")]
        public int FilesFailed { get; set; }

        [Description("Characters returned across all files in Multiple mode.")]
        public int TotalCharacters { get; set; }
        internal List<int>? MatchLineIndexes { get; set; }
    }

    internal sealed class FileReadEntry

    {
        [Description("Full path of the file.")]
        public string Path { get; set; } = string.Empty;

        [Description("Ok, Truncated, or Failed.")]
        public string Status { get; set; } = string.Empty;

        [Description("Content returned for this file.")]
        public string Content { get; set; } = string.Empty;

        [Description("Characters returned for this file.")]
        public int Characters { get; set; }

        [Description("First line returned (1-based), when the file is line-based.")]
        public int? StartLine { get; set; }

        [Description("Last line returned (1-based), when the file is line-based.")]
        public int? EndLine { get; set; }

        [Description("Whether this file's content was cut short by the shared budget.")]
        public bool Truncated { get; set; }

        [Description("Error message when the file could not be read.")]
        public string? Error { get; set; }

        [Description("Error category when the file could not be read.")]
        public string? Category { get; set; }
    }

}
