namespace OpenGate.Tools.ListDirectory

{
    internal sealed class Request

    {
        public string Path { get; set; } = ".";
        public List<string> Pattern { get; set; } = [];
        public List<string> ExcludePattern { get; set; } = [];
        public bool Recursive { get; set; }
        public int? MaxDepth { get; set; }
        public bool IncludeFiles { get; set; } = true;
        public bool IncludeDirectories { get; set; } = true;
        public bool IncludeLinks { get; set; } = true;
        public bool IncludeHidden { get; set; }
        public bool IncludeMetadata { get; set; } = true;
        public string SortBy { get; set; } = "Name";
        public bool Descending { get; set; }
        public int? MaxEntries { get; set; }
        public string? StartAfter { get; set; }
        public string? StartAfterScan { get; set; }
        public int? MaxScanEntries { get; set; }
    }

}
