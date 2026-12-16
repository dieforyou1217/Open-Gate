namespace OpenGate.Server.Configuration

{

    internal interface IPathPermissionSettings

    {

        bool AllowNetworkPaths { get; }

        bool BlockSensitiveFiles { get; }

        bool AllowHiddenOrSystemFiles { get; }

        bool FollowLinks { get; }

    }

    internal sealed class LimitSettings

    {
        public int DefaultLineCount { get; set; } = 400;
        public int DefaultByteCount { get; set; } = 8192;
        public int DefaultMaxScanBytes { get; set; } = 16 * 1024 * 1024;
        public int DefaultMaxOutputCharacters { get; set; } = 50000;
        public int DefaultMaxMatches { get; set; } = 200;
        public int DefaultListEntries { get; set; } = 500;
        public int DefaultListScanEntries { get; set; } = 50000;
        public int DefaultGrepMatches { get; set; } = 200;
        public int DefaultGrepFiles { get; set; } = 200;
        public int DefaultGrepMaxScanBytes { get; set; } = 16 * 1024 * 1024;
        public int DefaultWriteContentBytes { get; set; } = 4 * 1024 * 1024;
        public int DefaultCommandTimeoutSeconds { get; set; } = 60;
        public int DefaultCommandMaxOutputCharacters { get; set; } = 50_000;
        public int DefaultManagedMaxSessions { get; set; } = 8;
        public int DefaultManagedReadCharacters { get; set; } = 50_000;
        public int DefaultScreenshotMaxLongEdge { get; set; } = 1568;
        public int DefaultInputTextLength { get; set; } = 4000;
    }

    internal sealed class ToolSettings

    {
        public bool ReadPdf { get; set; } = true;
        public bool ReadFile { get; set; } = true;
        public bool EditFile { get; set; }
        public bool UndoEdit { get; set; }
        public bool ReadImage { get; set; } = true;
        public bool EditSymbol { get; set; }
        public bool ReadNotebook { get; set; } = true;
        public bool EditNotebook { get; set; }
        public bool ReadStructured { get; set; } = true;
        public bool ListDirectory { get; set; } = true;
        public bool Grep { get; set; } = true;
        public bool WriteFile { get; set; }
        public bool MoveFile { get; set; }
        public bool RunCommand { get; set; }
        public bool DeleteFile { get; set; }
        public bool ManageProcess { get; set; }
        public bool TakeScreenshot { get; set; }
        public bool SendInput { get; set; }
        public bool CreateDirectory { get; set; }
    }

    internal sealed class ReadFilePermissionSettings : IPathPermissionSettings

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
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class EditFilePermissionSettings : IPathPermissionSettings

    {
        public bool AllowLineEdits { get; set; } = true;
        public bool AllowByteEdits { get; set; } = true;
        public bool AllowInsertText { get; set; } = true;
        public bool AllowDeleteText { get; set; } = true;
        public bool AllowRangeEdits { get; set; } = true;
        public bool AllowRegexEdits { get; set; } = true;
        public bool AllowPatchEdits { get; set; } = true;
        public bool AllowReplaceFile { get; set; } = true;
        public bool AllowReplaceText { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool AllowAppendPrepend { get; set; } = true;
        public bool AllowMultiOperation { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ReadPdfPermissionSettings : IPathPermissionSettings

    {
        public bool AllowPageRanges { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool AllowTextExtraction { get; set; } = true;
        public bool AllowEmbeddedImages { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class UndoEditPermissionSettings : IPathPermissionSettings

    {
        public bool AllowMetadata { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ReadImagePermissionSettings : IPathPermissionSettings

    {
        public bool AllowMetadata { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class EditSymbolPermissionSettings : IPathPermissionSettings

    {
        public bool AllowLocate { get; set; } = true;
        public bool AllowRename { get; set; } = true;
        public bool AllowReplace { get; set; } = true;
        public bool AllowMetadata { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ReadNotebookPermissionSettings : IPathPermissionSettings

    {
        public bool AllowOutputs { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class EditNotebookPermissionSettings : IPathPermissionSettings

    {
        public bool AllowMetadata { get; set; } = true;
        public bool AllowInsertCell { get; set; } = true;
        public bool AllowDeleteCell { get; set; } = true;
        public bool AllowReplaceCell { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowCellTypeChange { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ReadStructuredPermissionSettings : IPathPermissionSettings

    {
        public bool AllowMetadata { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowPathExpressions { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool AllowFullDocument { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ListDirectoryPermissionSettings : IPathPermissionSettings

    {
        public bool AllowRecursive { get; set; } = true;
        public bool AllowMetadata { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class GrepPermissionSettings : IPathPermissionSettings

    {
        public bool AllowRegex { get; set; } = true;
        public bool AllowMultiline { get; set; } = true;
        public bool AllowContext { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class WriteFilePermissionSettings : IPathPermissionSettings

    {
        public bool AllowOverwrite { get; set; } = true;
        public bool AllowParentCreation { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class MoveFilePermissionSettings : IPathPermissionSettings

    {
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class RunCommandPermissionSettings : IPathPermissionSettings

    {
        public bool AllowExecution { get; set; } = true;
        public bool AllowShell { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class DeleteFilePermissionSettings : IPathPermissionSettings

    {
        public bool AllowRecycleBin { get; set; } = true;
        public bool AllowPermanentDelete { get; set; } = true;
        public bool AllowDirectoryDelete { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ManageProcessPermissionSettings : IPathPermissionSettings

    {
        public bool AllowStart { get; set; } = true;
        public bool AllowStandardInput { get; set; } = true;
        public bool AllowShell { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

    internal sealed class ScreenshotPermissionSettings

    {
        public bool AllowWindowCapture { get; set; } = true;
        public bool AllowCursor { get; set; } = true;
        public bool AllowAllMonitors { get; set; } = true;
    }

    internal sealed class SendInputPermissionSettings

    {
        public bool AllowTyping { get; set; } = true;
        public bool AllowKeyPresses { get; set; } = true;
        public bool AllowMouse { get; set; } = true;
    }

    internal sealed class CreateDirectoryPermissionSettings : IPathPermissionSettings

    {
        public bool AllowParentCreation { get; set; } = true;
        public bool AllowNetworkPaths { get; set; } = true;
        public bool BlockSensitiveFiles { get; set; } = true;
        public bool AllowHiddenOrSystemFiles { get; set; } = true;
        public bool FollowLinks { get; set; } = true;
    }

}
