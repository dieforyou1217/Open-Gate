namespace OpenGate.Tools.Grep

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public string Query { get; set; } = string.Empty;
        public string SearchMode { get; set; } = "Literal";
        public bool CaseSensitive { get; set; }
        public List<string> IncludePattern { get; set; } = [];
        public List<string> ExcludePattern { get; set; } = [];
        public int? MaxDepth { get; set; }
        public bool IncludeHidden { get; set; }
        public int ContextBeforeLines { get; set; }
        public int ContextAfterLines { get; set; }
        public int? MaxMatches { get; set; }
        public int MatchOffset { get; set; }
        public int? MaxFiles { get; set; }
        public long? MaxScanBytes { get; set; }
        public string OutputMode { get; set; } = "Content";
        public string DecodingErrors { get; set; } = "Replace";
        public string BinaryPolicy { get; set; } = "Skip";
        public int? MaxOutputCharacters { get; set; }
        public string? StartFile { get; set; }
        public long StartByte { get; set; }
    }

}
