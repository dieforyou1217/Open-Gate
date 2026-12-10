namespace OpenGate.Server.Configuration
{
    internal sealed class LimitSettings
    {
        public int DefaultLineCount { get; set; } = 400;

        public int DefaultByteCount { get; set; } = 8192;

        public int DefaultMaxScanBytes { get; set; } = 16 * 1024 * 1024;

        public int DefaultMaxOutputCharacters { get; set; } = 50000;

        public int DefaultMaxMatches { get; set; } = 200;
    }

    internal sealed class ToolSettings
    {
        public bool ReadFile { get; set; } = true;

        // Writers are opt-in: Edit-File ships disabled and must be
        // explicitly enabled in Configure Tools.
        public bool EditFile { get; set; }
    }

    internal sealed class ReadFilePermissionSettings
    {
        public bool AllowSearch { get; set; } = true;

        public bool AllowSHA256 { get; set; } = true;

        public bool AllowTailMode { get; set; } = true;

        public bool AllowTextMode { get; set; } = true;

        public bool AllowByteReads { get; set; } = true;

        public bool AllowLinesMode { get; set; } = true;

        public bool AllowMetadata { get; set; } = true;

        public bool AllowNetworkPaths { get; set; } = true;

        public bool AllowRegex { get; set; } = true;

        public bool BlockSensitiveFiles { get; set; }

        public bool AllowHiddenOrSystemFiles { get; set; } = true;

        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class EditFilePermissionSettings
    {
        public bool AllowReplaceFile { get; set; } = true;

        public bool AllowReplaceText { get; set; } = true;

        public bool AllowInsertText { get; set; } = true;

        public bool AllowAppendPrepend { get; set; } = true;

        public bool AllowDeleteText { get; set; } = true;

        public bool AllowLineEdits { get; set; } = true;

        public bool AllowRangeEdits { get; set; } = true;

        public bool AllowRegexEdits { get; set; } = true;

        public bool AllowPatchEdits { get; set; } = true;

        public bool AllowMultiOperation { get; set; } = true;

        public bool AllowByteEdits { get; set; } = true;

        public bool AllowNetworkPaths { get; set; } = true;

        public bool BlockSensitiveFiles { get; set; }

        public bool AllowHiddenOrSystemFiles { get; set; } = true;

        public bool FollowLinks { get; set; } = true;
    }
}
