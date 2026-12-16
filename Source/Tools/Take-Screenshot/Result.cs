using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.Screenshot

{
    internal sealed class Result

    {
        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Take-Screenshot";

        [Description("What was captured: Primary, All, Monitor, Region, or Window.")]
        public string Target { get; set; } = string.Empty;

        [Description("Zero-based monitor index when Target is Monitor.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? MonitorIndex { get; set; }

        [Description("Window title when Target is Window.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? WindowTitle { get; set; }

        [Description("How the pixels were obtained: BitBlt (on-screen) or PrintWindow (window surface).")]
        public string CaptureRoute { get; set; } = string.Empty;

        [Description("Left edge of the captured area in screen coordinates.")]
        public int BoundsX { get; set; }

        [Description("Top edge of the captured area in screen coordinates.")]
        public int BoundsY { get; set; }

        [Description("Width of the captured area before scaling.")]
        public int BoundsWidth { get; set; }

        [Description("Height of the captured area before scaling.")]
        public int BoundsHeight { get; set; }

        [Description("Width of the returned image after scaling.")]
        public int Width { get; set; }

        [Description("Height of the returned image after scaling.")]
        public int Height { get; set; }

        [Description("MIME type of the returned image.")]
        public string MimeType { get; set; } = string.Empty;

        [Description("Encoded size of the returned image in bytes.")]
        public int FileSizeBytes { get; set; }

        [Description("Whether the capture came back as a blank or uniform frame (for example a minimized window).")]
        public bool BlankDetected { get; set; }

        [Description("Whether the mouse cursor was drawn into the image.")]
        public bool CursorIncluded { get; set; }

        [Description("UTC time of the capture.")]
        public string CapturedUTC { get; set; } = string.Empty;

        [Description("Every display with its zero-based index, bounds and primary flag, so screen coordinates can be interpreted.")]
        public List<MonitorInfo> Monitors { get; set; } = [];

        [Description("Short textual summary of the capture.")]
        public string Content { get; set; } = string.Empty;

        [JsonIgnore]
        public byte[] ImageBytes { get; set; } = [];

    }

    internal sealed class MonitorInfo

    {
        [Description("Zero-based monitor index.")]
        public int Index { get; set; }

        [Description("Left edge in screen coordinates.")]
        public int X { get; set; }

        [Description("Top edge in screen coordinates.")]
        public int Y { get; set; }

        [Description("Width in pixels.")]
        public int Width { get; set; }

        [Description("Height in pixels.")]
        public int Height { get; set; }

        [Description("Whether this is the primary display.")]
        public bool Primary { get; set; }

    }

}
