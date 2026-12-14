using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ReadImage

{
    internal sealed class Result

    {
        [Description("Full path of the image file read.")]
        public string Path { get; set; } = string.Empty;

        [Description(
            "Detected image format: PNG, JPEG, GIF, WebP, or BMP. Omitted when metadata is disabled."
        )]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Format { get; set; }

        [Description("MIME type of the returned image content; always present with the image.")]
        public string MimeType { get; set; } = string.Empty;

        [Description("Image width in pixels as stored in the file. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? Width { get; set; }

        [Description("Image height in pixels as stored in the file. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? Height { get; set; }

        [Description(
            "EXIF orientation value (1-8) as stored; 1 when the format carries no orientation. Omitted when metadata is disabled."
        )]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? Orientation { get; set; }

        [Description("File size in bytes. Omitted when metadata is disabled.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? FileSizeBytes { get; set; }

        [Description("Short textual summary of the image.")]
        public string Content { get; set; } = string.Empty;

        [JsonIgnore]
        internal byte[] ImageBytes { get; set; } = [];
    }

}
