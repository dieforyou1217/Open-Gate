namespace OpenGate.Tools.EditSymbol

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public string Operation { get; set; } = "Locate";
        public string? SymbolName { get; set; }
        public string? ContainingType { get; set; }
        public string? SymbolKind { get; set; }
        public string? NewText { get; set; }
        public string? NewName { get; set; }
        public string? ExpectedOriginalSHA256 { get; set; }
        public string? ReadSnapshotToken { get; set; }
        public string? PreviewToken { get; set; }
        public bool DryRun { get; set; } = true;
        public bool IncludeMetadata { get; set; } = true;
        public bool IncludePreview { get; set; } = true;
    }

}
