namespace OpenGate.Tools.EditNotebook

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public string Operation { get; set; } = "ReplaceCell";
        public string? CellId { get; set; }
        public string? NewCellId { get; set; }
        public string? NewCellType { get; set; }
        public string? Source { get; set; }
        public string? InsertAfterCellId { get; set; }
        public string? InsertBeforeCellId { get; set; }
        public string? ExpectedOriginalSHA256 { get; set; }
        public string? ReadSnapshotToken { get; set; }
        public string? PreviewToken { get; set; }
        public bool DryRun { get; set; } = true;
        public bool IncludeMetadata { get; set; } = true;
        public bool IncludePreview { get; set; } = true;
    }

}
