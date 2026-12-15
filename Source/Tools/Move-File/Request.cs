namespace OpenGate.Tools.MoveFile

{

    internal sealed class Request

    {

        public string SourcePath { get; set; } = string.Empty;

        public string DestinationPath { get; set; } = string.Empty;

        public bool DryRun { get; set; } = true;

        public bool CreateParentDirectories { get; set; }

        public string? ExpectedSourceSHA256 { get; set; }

        public string? PreviewToken { get; set; }

        public bool IncludeMetadata { get; set; } = true;

    }

}
