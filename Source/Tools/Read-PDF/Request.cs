namespace OpenGate.Tools.ReadPdf

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public int? StartPage { get; set; }
        public int? EndPage { get; set; }
        public bool IncludeEmbeddedImages { get; set; } = true;
        public int MaxEmbeddedImages { get; set; } = 8;
    }

}
