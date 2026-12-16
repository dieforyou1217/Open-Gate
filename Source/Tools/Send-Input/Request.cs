namespace OpenGate.Tools.SendInput

{
    internal sealed class Request

    {
        public string Mode { get; set; } = "Keyboard";
        public string? Action { get; set; }
        public string? WindowTitle { get; set; }
        public string? WindowClass { get; set; }
        public bool IncludeChildren { get; set; }
        public long? WindowHandle { get; set; }
        public string? Text { get; set; }
        public string? Keys { get; set; }
        public int? MouseX { get; set; }
        public int? MouseY { get; set; }
        public int? EndX { get; set; }
        public int? EndY { get; set; }
        public string Button { get; set; } = "Left";
        public bool DoubleClick { get; set; }
        public int? ScrollDelta { get; set; }
        public bool Horizontal { get; set; }
        public int DelayMilliseconds { get; set; }
        public bool DryRun { get; set; } = true;
        public bool IncludeMetadata { get; set; } = true;
        public string? PreviewToken { get; set; }

    }

}
