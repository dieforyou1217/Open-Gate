using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ReadNotebook

{
    internal sealed class Result

    {
        [Description("Full path of the notebook file read.")]
        public string Path { get; set; } = string.Empty;

        [Description("Format reported for the file.")]
        public string Format { get; set; } = "Jupyter Notebook";

        [Description("Notebook format version (nbformat).")]
        public int Nbformat { get; set; }

        [Description("Notebook format minor version (nbformat_minor).")]
        public int NbformatMinor { get; set; }

        [Description("Kernel name from notebook metadata, when present.")]
        public string? KernelName { get; set; }

        [Description("Language name from notebook metadata, when present.")]
        public string? Language { get; set; }

        [Description("Number of cells in the notebook.")]
        public int CellCount { get; set; }

        [Description("Cells in notebook order, with types, sources, execution counts, and outputs.")]
        public List<CellInfo> Cells { get; set; } = [];

        [Description("Short textual summary of the notebook.")]
        public string Content { get; set; } = string.Empty;
    }

    internal sealed class CellInfo

    {
        [Description("Zero-based position of the cell in notebook order.")]
        public int Index { get; set; }

        [Description("Stable cell identifier as stored in the notebook, empty when the cell carries none.")]
        [JsonPropertyName("Id")]
        public string ID { get; set; } = string.Empty;

        [Description("Cell type: code, markdown, or raw.")]
        public string CellType { get; set; } = string.Empty;

        [Description("Cell source text with line joins applied.")]
        public string Source { get; set; } = string.Empty;

        [Description("Execution count for code cells; null for other types or unexecuted cells.")]
        public int? ExecutionCount { get; set; }

        [Description("Cell outputs in order; empty when outputs are excluded or absent.")]
        public List<OutputInfo> Outputs { get; set; } = [];
    }

    internal sealed class OutputInfo

    {
        [Description("Output type: stream, error, display_data, execute_result, or update_display_data.")]
        public string OutputType { get; set; } = string.Empty;

        [Description("Stream name (stdout/stderr) for stream outputs.")]
        public string? Name { get; set; }

        [Description("Text content for stream outputs, or the text/plain rendering for rich outputs.")]
        public string? Text { get; set; }

        [Description("MIME types present in rich output data.")]
        public List<string> MimeTypes { get; set; } = [];

        [Description("Error name (ename) for error outputs.")]
        public string? ErrorName { get; set; }

        [Description("Error value (evalue) for error outputs.")]
        public string? ErrorValue { get; set; }

        [Description("Joined traceback text for error outputs.")]
        public string? TracebackText { get; set; }
    }

}
