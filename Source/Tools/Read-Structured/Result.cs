using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ReadStructured

{
    internal sealed class Result

    {
        [Description("Full path of the structured file read.")]
        public string Path { get; set; } = string.Empty;

        [Description("Detected structured format: JSON, XML, or YAML.")]
        public string Format { get; set; } = string.Empty;

        [Description("The path expression that was selected (root when empty).")]
        public string SelectedPath { get; set; } = string.Empty;

        [Description(
            "The selected node rendered as indented JSON (for YAML selections) or format-native text (JSON/XML selections)."
        )]
        public string ValueText { get; set; } = string.Empty;

        [Description(
            "Child paths of the selected node (capped at 200 entries; Truncated reports whether the full child list exceeds the cap)."
        )]
        public List<string> MemberPaths { get; set; } = [];

        [Description("Whether MemberPaths was truncated at the cap.")]
        public bool Truncated { get; set; }

        [Description("File size in bytes. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? FileSizeBytes { get; set; }
    }

}
