namespace OpenGate.Tools.RunCommand

{
    internal sealed class Request

    {
        public string CommandLine { get; set; } = string.Empty;
        public string Shell { get; set; } = "Auto";
        public string? Executable { get; set; }
        public List<string> Arguments { get; set; } = [];
        public string? WorkingDirectory { get; set; }
        public string? StandardInput { get; set; }
        public Dictionary<string, string?> Environment { get; set; } = [];
        public int? TimeoutSeconds { get; set; }
        public int? MaxOutputCharacters { get; set; }
        public bool DryRun { get; set; } = true;
        public bool IncludeMetadata { get; set; } = true;
        public string? PreviewToken { get; set; }

    }

}
