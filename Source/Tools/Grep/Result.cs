using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.Grep

{
    internal sealed class MatchInfo

    {
        [Description("Full path of the file.")]
        public string Path { get; set; } = string.Empty;

        [Description("1-based line number. Zero when the entry summarizes a whole file.")]
        public int LineNumber { get; set; }

        [Description("Matched or context line text. For Count mode this is the summary text.")]
        public string Line { get; set; } = string.Empty;

        [Description("Whether the line matched the query; context lines are false.")]
        public bool IsMatch { get; set; }

        [Description("Per-file match count for Count and FilesWithMatches modes. Omitted otherwise.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? Count { get; set; }
    }

    internal sealed class Result

    {
        [Description("Full path of the searched root.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Grep";

        [Description("Effective search mode: Literal, WholeWord, Regex, or RegexMultiline.")]
        public string SearchMode { get; set; } = string.Empty;

        [Description("The query that was searched.")]
        public string Query { get; set; } = string.Empty;

        [Description("Match, context, or per-file summary entries in file and line order.")]
        public List<MatchInfo> Matches { get; set; } = [];

        [Description("Number of matching lines delivered in this response.")]
        public int MatchesFound { get; set; }

        [Description("Number of files opened and searched.")]
        public int FilesSearched { get; set; }

        [Description("Number of files that contained at least one match.")]
        public int FilesWithMatches { get; set; }

        [Description("Whether more results exist beyond this page or a budget stopped the search.")]
        public bool Truncated { get; set; }

        [Description("Pass as MatchOffset to continue with the next page of matches. Omitted when the match stream is exhausted.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? NextMatchOffset { get; set; }

        [Description("Pass as StartFile (with NextScanByte as StartByte) to resume after a scan-budget cut. Omitted otherwise.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? NextScanFile { get; set; }

        [Description("Line-boundary byte offset within NextScanFile to resume scanning. Omitted otherwise.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? NextScanByte { get; set; }

        [Description("Files skipped while searching with the reason (binary content, unsupported encoding, access denied, or over the size cap).")]
        public List<string> SkippedFiles { get; set; } = [];

        [Description("Short textual summary of the search.")]
        public string Content { get; set; } = string.Empty;
    }

}
