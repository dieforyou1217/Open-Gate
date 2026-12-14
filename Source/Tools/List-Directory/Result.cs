using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ListDirectory

{
    internal sealed class EntryInfo

    {
        [Description("Full path of the entry.")]
        public string Path { get; set; } = string.Empty;

        [Description("Path of the entry relative to the listed root, using forward slashes.")]
        public string RelativePath { get; set; } = string.Empty;

        [Description("File or directory name.")]
        public string Name { get; set; } = string.Empty;

        [Description("Entry kind: File or Directory.")]
        public string Kind { get; set; } = string.Empty;

        [Description("Size in bytes for files. Omitted for directories and when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? Size { get; set; }

        [Description("Last-modified timestamp (UTC). Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? LastModifiedUTC { get; set; }

        [Description("Attribute summary such as ReadOnly, Hidden, System, Archive. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Attributes { get; set; }

        [Description("Whether the entry is a reparse point (symlink or junction).")]
        public bool IsReparsePoint { get; set; }
    }

    internal sealed class Result

    {
        [Description("Full path of the listed root.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "List-Directory";

        [Description("Matching entries in the requested order, one page at a time.")]
        public List<EntryInfo> Entries { get; set; } = [];

        [Description("Number of entries in this response.")]
        public int EntriesReturned { get; set; }

        [Description("Total matching entries collected within the scan budget.")]
        public int TotalMatched { get; set; }

        [Description("Whether more entries exist beyond this page or the scan budget was reached.")]
        public bool Truncated { get; set; }

        [Description("Pass as StartAfter to continue with the next page. Omitted when there is nothing more to read.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? NextStartAfter { get; set; }

        [Description("Pass as StartAfterScan to resume scanning after a scan-budget cut. Omitted otherwise.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? NextStartAfterScan { get; set; }

        [Description("Directories that could not be enumerated (access denied or removed), reported instead of failing the whole listing.")]
        public List<string> SkippedDirectories { get; set; } = [];

        [Description("Short textual summary of the listing.")]
        public string Content { get; set; } = string.Empty;
    }

}
