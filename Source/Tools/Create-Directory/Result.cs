using System.ComponentModel;

namespace OpenGate.Tools.CreateDirectory

{
    internal sealed class Result

    {
        [Description("Full path of the directory.")]
        public string Path { get; set; } = string.Empty;

        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Create-Directory";

        [Description("Preview for a dry run, Created for a new directory, or AlreadyExists for an existing one.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the commit ran (an existing directory counts as a completed no-op).")]
        public bool Committed { get; set; }

        [Description("Whether this call was a dry run (no changes made).")]
        public bool DryRun { get; set; }

        [Description("Whether the directory existed before this call.")]
        public bool ExistedBefore { get; set; }

        [Description("Whether this call created the directory.")]
        public bool Created { get; set; }

        [Description("Whether parent directories were missing and are (or would be) created too.")]
        public bool CreatedParents { get; set; }

        [Description("Creation timestamp (UTC) of the directory, when metadata is included and the directory exists.")]
        public string? CreatedUTC { get; set; }

        [Description("Last-modified timestamp (UTC) of the directory, when metadata is included and the directory exists.")]
        public string? LastModifiedUTC { get; set; }

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
