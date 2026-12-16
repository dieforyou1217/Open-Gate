namespace OpenGate.Tools.ReadFile

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public List<string> Paths { get; set; } = [];
        public string Mode { get; set; } = "Text";
        public int? StartLine { get; set; }
        public int? EndLine { get; set; }
        public int? LineCount { get; set; }
        public long? StartByte { get; set; }
        public int? ByteCount { get; set; }
        public long? MaxScanBytes { get; set; }
        public string? SearchQuery { get; set; }
        public string SearchMode { get; set; } = "Literal";
        public bool CaseSensitive { get; set; }
        public int? MaxMatches { get; set; }
        public long MatchOffset { get; set; }
        public long ScanStartByte { get; set; }
        public string? SearchSnapshot { get; set; }
        public int ContextBeforeLines { get; set; } = 2;
        public int ContextAfterLines { get; set; } = 2;
        public string Encoding { get; set; } = "Auto";
        public string DecodingErrors { get; set; } = "Replace";
        public string? ContentFormat { get; set; }
        public string NewlineMode { get; set; } = "Preserve";
        public bool IncludeMetadata { get; set; } = true;
        public bool IncludeSHA256 { get; set; }
        public int? MaxOutputCharacters { get; set; }
    }

}
