namespace OpenGate.Tools.ReadNotebook

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public bool IncludeOutputs { get; set; } = true;
    }

}
