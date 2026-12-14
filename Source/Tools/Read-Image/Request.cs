namespace OpenGate.Tools.ReadImage

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public bool IncludeMetadata { get; set; } = true;
    }

}
