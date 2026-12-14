namespace OpenGate.Tools.ReadStructured

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public string Format { get; set; } = "Auto";
        public string? PathExpression { get; set; }
        public bool IncludeMetadata { get; set; } = true;
    }

}
