namespace OpenGate.Tools.CreateDirectory

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public bool DryRun { get; set; } = true;
        public bool CreateParents { get; set; } = true;
        public bool IncludeMetadata { get; set; } = true;

    }

}
