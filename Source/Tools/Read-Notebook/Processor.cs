using System.Text;

using System.Text.Json;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ReadNotebook

{
    internal static class Processor

    {
        private const long AbsoluteMaxNotebookBytes = 16L * 1024 * 1024;
        internal sealed class NotebookException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            ReadNotebookPermissionSettings Permissions =
                Settings.ReadNotebook
                ?? throw new InvalidOperationException("Local configuration is invalid.");

            if (Request.IncludeOutputs && !Permissions.AllowOutputs)

            {

                throw new NotebookException(
                    "AccessDenied",
                    "Outputs are disabled by local permissions."
                );

            }

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))
            {

                throw new InvalidOperationException(
                    "Requested path is a directory, not a file."
                );

            }

            if (!File.Exists(ResolvedPath))
            {

                throw new FileNotFoundException("Requested file was not found.");

            }

            if (Permissions.BlockSensitiveFiles)
            {

                PolicyGuard.EnsureFileAllowed(ResolvedPath);

            }

            using FileStream StreamObject = PathGuard.OpenReadStream(
                ResolvedPath,
                Permissions.FollowLinks
            );
            string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                StreamObject,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (!Permissions.FollowLinks)
            {

                PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);

            }

            if (Permissions.BlockSensitiveFiles)
            {

                PolicyGuard.EnsureFileAllowed(FinalPath);

            }

            if (
                !PolicyGuard.TryGetHandleMetadata(
                    "initial",
                    StreamObject,
                    out long HandleSize,
                    out _,
                    out _,
                    out _,
                    out _,
                    out int MetadataNativeError,
                    out string? MetadataFailureDetail
                )
            )

            {
                throw new NotebookException(
                    "FileSizeUnavailable",
                    MetadataFailureDetail
                        ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                );

            }

            if (HandleSize > AbsoluteMaxNotebookBytes)
            {

                throw new NotebookException(
                    "InvalidParameters",
                    $"Notebook size {HandleSize} bytes exceeds the maximum readable notebook size of {AbsoluteMaxNotebookBytes} bytes."
                );

            }

            byte[] Bytes = ReadAllBytes(StreamObject, HandleSize);
            string Text;

            try
            {

                Text = new UTF8Encoding(false, true).GetString(Bytes);

            }
            catch (DecoderFallbackException)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook content is not valid UTF-8."
                );
            }

            return ParseNotebook(Text, FinalPath, Request.IncludeOutputs);
        }

        internal static Result ParseNotebook(string Text, string Path, bool IncludeOutputs)

        {
            JsonDocument Document;

            try
            {

                Document = JsonDocument.Parse(Text.TrimStart('\uFEFF'));

            }
            catch (JsonException Ex)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    "Notebook JSON is malformed: " + Ex.Message
                );

            }

            using (Document)
            {
                JsonElement Root = Document.RootElement;

                EnsureNoDuplicateNotebookProperties(Root);

                if (Root.ValueKind != JsonValueKind.Object)
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        "Notebook root is not a JSON object."
                    );

                }

                if (
                    !Root.TryGetProperty("nbformat", out JsonElement NbformatElement)
                    || NbformatElement.ValueKind != JsonValueKind.Number
                    || !NbformatElement.TryGetInt32(out int Nbformat)
                )
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        "Notebook is missing a numeric nbformat field."
                    );

                }

                if (
                    !Root.TryGetProperty("cells", out JsonElement CellsElement)
                    || CellsElement.ValueKind != JsonValueKind.Array
                )
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        "Notebook is missing a cells array."
                    );

                }

                int NbformatMinor = 0;

                if (
                    Root.TryGetProperty("nbformat_minor", out JsonElement MinorElement)
                    && MinorElement.ValueKind == JsonValueKind.Number
                    && MinorElement.TryGetInt32(out int MinorValue)
                )
                {
                    NbformatMinor = MinorValue;
                }

                string? KernelName = null;
                string? Language = null;

                if (
                    Root.TryGetProperty("metadata", out JsonElement MetadataElement)
                    && MetadataElement.ValueKind == JsonValueKind.Object
                )
                {

                    if (
                        MetadataElement.TryGetProperty("kernelspec", out JsonElement KernelElement)
                        && KernelElement.ValueKind == JsonValueKind.Object
                        && KernelElement.TryGetProperty("name", out JsonElement KernelNameElement)
                        && KernelNameElement.ValueKind == JsonValueKind.String
                    )
                    {
                        KernelName = KernelNameElement.GetString();
                    }

                    if (
                        MetadataElement.TryGetProperty("language_info", out JsonElement LanguageElement)
                        && LanguageElement.ValueKind == JsonValueKind.Object
                        && LanguageElement.TryGetProperty("name", out JsonElement LanguageNameElement)
                        && LanguageNameElement.ValueKind == JsonValueKind.String
                    )
                    {
                        Language = LanguageNameElement.GetString();
                    }

                }

                List<CellInfo> Cells = [];
                int CodeCount = 0;
                int MarkdownCount = 0;
                int RawCount = 0;
                int CellIndex = 0;

                foreach (JsonElement Cell in CellsElement.EnumerateArray())
                {

                    if (Cell.ValueKind != JsonValueKind.Object)
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook cell {CellIndex} is not a JSON object."
                        );

                    }

                    if (
                        !Cell.TryGetProperty("cell_type", out JsonElement TypeElement)
                        || TypeElement.ValueKind != JsonValueKind.String
                    )
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook cell {CellIndex} is missing a string cell_type."
                        );

                    }

                    string CellType = TypeElement.GetString() ?? "raw";

                    if (CellType is not ("code" or "markdown" or "raw"))
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook cell {CellIndex} has unsupported cell_type '{CellType}'."
                        );

                    }

                    if (CellType == "code")
                    {
                        CodeCount++;
                    }
                    else if (CellType == "markdown")
                    {
                        MarkdownCount++;
                    }
                    else
                    {
                        RawCount++;
                    }

                    string CellID =
                        Cell.TryGetProperty("id", out JsonElement IdElement)
                        && IdElement.ValueKind == JsonValueKind.String
                            ? IdElement.GetString() ?? string.Empty
                            : string.Empty;
                    string Source = ReadNotebookText(Cell, "source", CellIndex);
                    int? ExecutionCount = null;

                    if (
                        CellType == "code"
                        && Cell.TryGetProperty("execution_count", out JsonElement CountElement)
                        && CountElement.ValueKind == JsonValueKind.Number
                        && CountElement.TryGetInt32(out int CountValue)
                    )
                    {
                        ExecutionCount = CountValue;
                    }

                    List<OutputInfo> Outputs = [];

                    if (IncludeOutputs && CellType == "code")
                    {

                        if (
                            Cell.TryGetProperty("outputs", out JsonElement OutputsElement)
                            && OutputsElement.ValueKind == JsonValueKind.Array
                        )
                        {

                            foreach (JsonElement Output in OutputsElement.EnumerateArray())
                            {

                                Outputs.Add(ReadOutput(Output, CellIndex));

                            }

                        }

                    }

                    Cells.Add(
                        new CellInfo
                        {
                            Index = CellIndex,
                            ID = CellID,
                            CellType = CellType,
                            Source = Source,
                            ExecutionCount = ExecutionCount,
                            Outputs = Outputs,
                        }
                    );
                    CellIndex++;
                }

                return new Result
                {
                    Path = Path,
                    Nbformat = Nbformat,
                    NbformatMinor = NbformatMinor,
                    KernelName = KernelName,
                    Language = Language,
                    CellCount = Cells.Count,
                    Cells = Cells,
                    Content =
                        $"Notebook: {Cells.Count} cells ({CodeCount} code, {MarkdownCount} markdown, {RawCount} raw).",
                };
            }

        }

        private static void EnsureNoDuplicateNotebookProperties(JsonElement Element)

        {
            if (Element.ValueKind == JsonValueKind.Object)
            {

                HashSet<string> Names = new(StringComparer.Ordinal);

                foreach (JsonProperty Property in Element.EnumerateObject())
                {

                    if (!Names.Add(Property.Name))
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook JSON object contains duplicate property '{Property.Name}'."
                        );

                    }

                    EnsureNoDuplicateNotebookProperties(Property.Value);

                }

            }
            else if (Element.ValueKind == JsonValueKind.Array)
            {

                foreach (JsonElement Child in Element.EnumerateArray())
                {

                    EnsureNoDuplicateNotebookProperties(Child);

                }

            }

        }

        private static OutputInfo ReadOutput(JsonElement Output, int CellIndex)

        {
            if (Output.ValueKind != JsonValueKind.Object)
            {

                throw new NotebookException(
                    "InvalidNotebook",
                    $"Notebook cell {CellIndex} contains a non-object output entry."
                );

            }

            string OutputType =
                Output.TryGetProperty("output_type", out JsonElement TypeElement)
                && TypeElement.ValueKind == JsonValueKind.String
                    ? TypeElement.GetString() ?? string.Empty
                    : string.Empty;
            OutputInfo Info = new() { OutputType = OutputType };

            if (OutputType == "stream")
            {
                Info.Name =
                    Output.TryGetProperty("name", out JsonElement NameElement)
                    && NameElement.ValueKind == JsonValueKind.String
                        ? NameElement.GetString()
                        : null;
                Info.Text = ReadTextValue(Output, "text", CellIndex);
            }
            else if (OutputType == "error")
            {
                Info.ErrorName =
                    Output.TryGetProperty("ename", out JsonElement EnameElement)
                    && EnameElement.ValueKind == JsonValueKind.String
                        ? EnameElement.GetString()
                        : null;
                Info.ErrorValue =
                    Output.TryGetProperty("evalue", out JsonElement EvalueElement)
                    && EvalueElement.ValueKind == JsonValueKind.String
                        ? EvalueElement.GetString()
                        : null;

                if (
                    Output.TryGetProperty("traceback", out JsonElement TracebackElement)
                    && TracebackElement.ValueKind == JsonValueKind.Array
                )
                {

                    List<string> Lines = [];

                    foreach (JsonElement Line in TracebackElement.EnumerateArray())
                    {

                        if (Line.ValueKind == JsonValueKind.String)
                        {
                            Lines.Add(Line.GetString() ?? string.Empty);
                        }

                    }

                    Info.TracebackText = string.Join("\n", Lines);
                }

            }
            else if (Output.TryGetProperty("data", out JsonElement DataElement))
            {

                if (DataElement.ValueKind == JsonValueKind.Object)
                {

                    foreach (JsonProperty Property in DataElement.EnumerateObject())
                    {
                        Info.MimeTypes.Add(Property.Name);
                    }

                    if (
                        DataElement.TryGetProperty(
                            "text/plain",
                            out JsonElement PlainElement
                        )
                        && (
                            PlainElement.ValueKind == JsonValueKind.String
                            || PlainElement.ValueKind == JsonValueKind.Array
                        )
                    )
                    {
                        Info.Text = ReadTextElement(PlainElement, CellIndex);
                    }

                }

            }

            return Info;
        }

        private static string ReadNotebookText(JsonElement Cell, string PropertyName, int CellIndex)

        {
            if (!Cell.TryGetProperty(PropertyName, out JsonElement Element))
            {
                return string.Empty;
            }

            return ReadTextElement(Element, CellIndex);
        }

        private static string ReadTextValue(JsonElement Parent, string PropertyName, int CellIndex)

        {
            if (!Parent.TryGetProperty(PropertyName, out JsonElement Element))
            {
                return string.Empty;
            }

            return ReadTextElement(Element, CellIndex);
        }

        private static string ReadTextElement(JsonElement Element, int CellIndex)

        {
            if (Element.ValueKind == JsonValueKind.String)
            {
                return Element.GetString() ?? string.Empty;
            }

            if (Element.ValueKind == JsonValueKind.Array)
            {
                StringBuilder Builder = new();

                foreach (JsonElement Part in Element.EnumerateArray())
                {

                    if (Part.ValueKind != JsonValueKind.String)
                    {

                        throw new NotebookException(
                            "InvalidNotebook",
                            $"Notebook cell {CellIndex} text array contains a non-string entry."
                        );

                    }

                    _ = Builder.Append(Part.GetString() ?? string.Empty);
                }

                return Builder.ToString();
            }

            throw new NotebookException(
                "InvalidNotebook",
                $"Notebook cell {CellIndex} text value is neither a string nor a string array."
            );
        }

        private static byte[] ReadAllBytes(FileStream StreamObject, long Size)

        {
            _ = StreamObject.Seek(0, SeekOrigin.Begin);
            byte[] Bytes = new byte[(int)Size];
            int Total = 0;

            while (Total < Bytes.Length)
            {
                int ReadNow = StreamObject.Read(Bytes, Total, Bytes.Length - Total);

                if (ReadNow == 0)
                {

                    throw new NotebookException(
                        "InvalidNotebook",
                        "The file ended before the declared notebook size; it may be truncated."
                    );

                }

                Total += ReadNow;
            }

            return Bytes;
        }

    }

}
