namespace OpenGate.Tools.DeleteFile

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public bool DryRun { get; set; } = true;
        public bool Recursive { get; set; }
        public bool UseRecycleBin { get; set; } = true;
        public bool IncludeEntries { get; set; }
        public string? ExpectedSHA256 { get; set; }
        public string? PreviewToken { get; set; }
        public bool IncludeMetadata { get; set; } = true;

    }

}
