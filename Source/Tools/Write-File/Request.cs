namespace OpenGate.Tools.WriteFile

{

    internal sealed class Request

    {

        public string Path { get; set; } = string.Empty;

        public string Content { get; set; } = string.Empty;

        public bool DryRun { get; set; } = true;

        public bool Overwrite { get; set; }

        public bool CreateParentDirectories { get; set; }

        public string? ExpectedOriginalSHA256 { get; set; }

        public string? PreviewToken { get; set; }

        public string Encoding { get; set; } = "Auto";

        public string NewlineMode { get; set; } = "Preserve";

        public bool IncludeMetadata { get; set; } = true;

        public bool IncludePreview { get; set; } = true;

        public int? MaxOutputCharacters { get; set; }

    }

}
