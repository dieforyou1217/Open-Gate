using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ReadPdf

{
    internal sealed class Result

    {
        [Description("Full path of the PDF file read.")]
        public string Path { get; set; } = string.Empty;

        [Description("Total number of pages in the document.")]
        public int PageCount { get; set; }

        [Description("File size in bytes.")]
        public long FileSizeBytes { get; set; }

        [Description(
            "Pages in the requested range. Kind is Text (extractable text present), Scanned (images but no text layer), Mixed (both), Empty (neither), or Error (page extraction failed; Error carries the reason)."
        )]
        public List<PageInfo> Pages { get; set; } = [];

        [Description("Short textual summary of the document range returned.")]
        public string Content { get; set; } = string.Empty;

        [JsonIgnore]
        internal List<byte[]> EmbeddedImageBytes { get; set; } = [];
    }

    internal sealed class PageInfo

    {
        [Description("1-based page number in the document.")]
        public int PageNumber { get; set; }

        [Description("Page classification: Text, Scanned, Mixed, Empty, or Error.")]
        public string Kind { get; set; } = string.Empty;

        [Description("Extracted page text (empty for scanned/error pages).")]
        public string Text { get; set; } = string.Empty;

        [Description("Page width in points.")]
        public double PageWidth { get; set; }

        [Description("Page height in points.")]
        public double PageHeight { get; set; }

        [Description("Embedded images on this page, in document order.")]
        public List<EmbeddedImageInfo> Images { get; set; } = [];

        [Description("Extraction failure reason when Kind is Error.")]
        public string? Error { get; set; }
    }

    internal sealed class EmbeddedImageInfo

    {
        [Description("Zero-based index of the image within its page.")]
        public int Index { get; set; }

        [Description("Image width in samples (pixels).")]
        public int Width { get; set; }

        [Description("Image height in samples (pixels).")]
        public int Height { get; set; }

        [Description("Bits per color component as stored in the PDF.")]
        public int BitsPerComponent { get; set; }

        [Description(
            "Whether the image is returned as visual content alongside this result (PNG-encoded from decoded samples). False when the color space cannot be losslessly re-encoded here; metadata is still reported."
        )]
        public bool EncodedAsPng { get; set; }
    }

}
