namespace OpenGate.Server.Configuration
{
    internal sealed class LimitSettings
    {
        public int DefaultLineCount { get; set; } = 400;

        public int MaxLineCount { get; set; } = 400;

        public int DefaultByteCount { get; set; } = 8192;

        public int MaxByteCount { get; set; } = 65536;

        public int DefaultMaxScanBytes { get; set; } = 16 * 1024 * 1024;

        public int MaxScanBytes { get; set; } = 128 * 1024 * 1024;

        public int DefaultMaxOutputCharacters { get; set; } = 50000;

        public int MaxOutputCharacters { get; set; } = 200000;

        public int DefaultMaxMatches { get; set; } = 200;

        public int MaxMatches { get; set; } = 1000;

        public int SearchContextMaxLines { get; set; } = 20;
    }
}
