namespace OpenGate.Tools.Screenshot

{
    internal sealed class Request

    {
        public string Target { get; set; } = "Primary";
        public int? MonitorIndex { get; set; }
        public int? RegionX { get; set; }
        public int? RegionY { get; set; }
        public int? RegionWidth { get; set; }
        public int? RegionHeight { get; set; }
        public string? WindowTitle { get; set; }
        public bool IncludeCursor { get; set; }
        public int? MaxLongEdge { get; set; }
        public string Format { get; set; } = "Png";
        public int? Quality { get; set; }

    }

}
