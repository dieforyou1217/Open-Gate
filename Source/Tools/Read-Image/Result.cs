using System.ComponentModel;
using System.Text.Json.Serialization;

namespace OpenGate.Tools.ReadImage

{
    internal sealed class Result

    {
        [Description("Full path of the image file read.")]
        public string Path { get; set; } = string.Empty;

        [Description("Detected image format: PNG, JPEG, GIF, WebP, or BMP.")]
        public string Format { get; set; } = string.Empty;

        [Description("MIME type of the returned image content.")]
        public string MimeType { get; set; } = string.Empty;

        [Description("Image width in pixels as stored in the file.")]
        public int Width { get; set; }

        [Description("Image height in pixels as stored in the file.")]
        public int Height { get; set; }

        [Description(
            "EXIF orientation value (1-8) as stored; 1 when the format carries no orientation. Stored dimensions are reported unrotated."
        )]
        public int Orientation { get; set; } = 1;

        [Description("File size in bytes.")]
        public long FileSizeBytes { get; set; }

        [Description("Short textual summary of the image.")]
        public string Content { get; set; } = string.Empty;

        [JsonIgnore]
        internal byte[] ImageBytes { get; set; } = [];
    }

}
