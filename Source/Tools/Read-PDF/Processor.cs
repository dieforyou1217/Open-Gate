using System.IO.Compression;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

using UglyToad.PdfPig;
using UglyToad.PdfPig.Content;

namespace OpenGate.Tools.ReadPdf

{
    internal static class Processor

    {
        private const long AbsoluteMaxPdfBytes = 64L * 1024 * 1024;
        private const long AbsoluteMaxEmbeddedImageSamples = 16_777_216;
        internal sealed class PdfException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            ReadPdfPermissionSettings Permissions =
                Settings.ReadPdf
                ?? throw new InvalidOperationException("Local configuration is invalid.");

            if (!Permissions.AllowTextExtraction)

            {

                throw new PdfException(
                    "AccessDenied",
                    "Text extraction is disabled by local permissions."
                );

            }

            if (Request.IncludeEmbeddedImages && !Permissions.AllowEmbeddedImages)

            {

                throw new PdfException(
                    "AccessDenied",
                    "Embedded images are disabled by local permissions."
                );

            }

            if (
                (Request.StartPage.HasValue || Request.EndPage.HasValue)
                && !Permissions.AllowPageRanges
            )

            {

                throw new PdfException(
                    "AccessDenied",
                    "Page ranges are disabled by local permissions."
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
                throw new PdfException(
                    "FileSizeUnavailable",
                    MetadataFailureDetail
                        ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                );

            }

            if (HandleSize > AbsoluteMaxPdfBytes)
            {

                throw new PdfException(
                    "InvalidParameters",
                    $"PDF size {HandleSize} bytes exceeds the maximum readable PDF size of {AbsoluteMaxPdfBytes} bytes."
                );

            }

            byte[] Bytes = ReadAllBytes(StreamObject, HandleSize);

            return ReadPdfBytes(Bytes, FinalPath, HandleSize, Request);
        }

        private static Result ReadPdfBytes(
            byte[] Bytes,
            string FinalPath,
            long FileSize,
            Request Request
        )

        {
            PdfDocument Document;

            try
            {

                Document = PdfDocument.Open(Bytes, new ParsingOptions());

            }
            catch (Exception Ex)
            {

                throw new PdfException(
                    "InvalidPdf",
                    "PDF could not be opened: " + Ex.Message
                );

            }

            using (Document)
            {
                if (Document.IsEncrypted)
                {

                    throw new PdfException(
                        "InvalidPdf",
                        "Encrypted PDFs are not supported."
                    );

                }

                int TotalPages = Document.NumberOfPages;

                if (TotalPages <= 0)
                {

                    throw new PdfException(
                        "InvalidPdf",
                        "PDF contains no pages."
                    );

                }

                int StartPage = Request.StartPage ?? 1;
                int EndPage = Request.EndPage ?? TotalPages;

                if (Request.MaxEmbeddedImages is < 0 or > 32)

                {

                    throw new PdfException(
                        "InvalidParameters",
                        "MaxEmbeddedImages must be between 0 and 32."
                    );

                }

                int MaxImages = Request.MaxEmbeddedImages;

                if (
                    Request.StartPage.HasValue
                    && Request.EndPage.HasValue
                    && StartPage > EndPage
                )

                {

                    throw new PdfException(
                        "InvalidParameters",
                        $"StartPage ({StartPage}) must not exceed EndPage ({EndPage})."
                    );

                }

                if (StartPage < 1 || EndPage > TotalPages || StartPage > EndPage)
                {

                    string RangeDetail = Request.StartPage.HasValue && !Request.EndPage.HasValue
                        ? $"StartPage {StartPage} is outside the document (1-{TotalPages})."
                        : Request.EndPage.HasValue && !Request.StartPage.HasValue
                            ? $"EndPage {EndPage} is outside the document (1-{TotalPages})."
                            : $"Page range {StartPage}-{EndPage} is outside the document (1-{TotalPages}).";

                    throw new PdfException("InvalidParameters", RangeDetail);

                }

                List<PageInfo> Pages = [];
                List<byte[]> EmbeddedBytes = [];
                bool ImagesTruncated = false;

                for (int PageNumber = StartPage; PageNumber <= EndPage; PageNumber++)
                {

                    PageInfo Info = new() { PageNumber = PageNumber };

                    try
                    {

                        Page Page = Document.GetPage(PageNumber);
                        string PageText = Page.Text ?? string.Empty;
                        List<IPdfImage> Images = Page.GetImages().ToList();
                        bool HasText = !string.IsNullOrWhiteSpace(PageText);

                        Info.Text = PageText;
                        Info.PageWidth = Page.Width;
                        Info.PageHeight = Page.Height;
                        Info.Kind =
                            HasText && Images.Count > 0
                                ? "Mixed"
                                : HasText
                                    ? "Text"
                                    : Images.Count > 0
                                        ? "Scanned"
                                        : "Empty";

                        if (Request.IncludeEmbeddedImages)
                        {

                            for (int ImageIndex = 0; ImageIndex < Images.Count; ImageIndex++)
                            {
                                IPdfImage Image = Images[ImageIndex];
                                EmbeddedImageInfo ImageInfo = new()
                                {
                                    Index = ImageIndex,
                                    Width = Image.WidthInSamples,
                                    Height = Image.HeightInSamples,
                                    BitsPerComponent = Image.BitsPerComponent,
                                };

                                if (EmbeddedBytes.Count < MaxImages)
                                {

                                    byte[]? Encoded = TryEncodePng(Image);

                                    if (Encoded != null)
                                    {
                                        EmbeddedBytes.Add(Encoded);
                                        ImageInfo.EncodedAsPng = true;
                                    }

                                }
                                else
                                {
                                    ImagesTruncated = true;
                                }

                                Info.Images.Add(ImageInfo);
                            }

                        }

                    }
                    catch (Exception Ex)
                    {
                        Info.Kind = "Error";
                        Info.Text = string.Empty;
                        Info.Error = Ex.Message;
                    }

                    Pages.Add(Info);
                }

                string Content =
                    $"PDF: {TotalPages} pages; returning pages {StartPage}-{EndPage}."
                    + (ImagesTruncated ? " Embedded image return was capped by MaxEmbeddedImages." : "");

                return new Result
                {
                    Path = FinalPath,
                    PageCount = TotalPages,
                    FileSizeBytes = FileSize,
                    Pages = Pages,
                    Content = Content,
                    EmbeddedImageBytes = EmbeddedBytes,
                };
            }

        }

        private static byte[]? TryEncodePng(IPdfImage Image)

        {
            try
            {

                int Components = Image.ColorSpaceDetails.NumberOfColorComponents;
                string TypeName = Image.ColorSpaceDetails.Type.ToString();

                if (
                    !TypeName.Contains("DeviceGray", StringComparison.OrdinalIgnoreCase)
                    && !TypeName.Contains("DeviceRGB", StringComparison.OrdinalIgnoreCase)
                    && !TypeName.Contains("DeviceCMYK", StringComparison.OrdinalIgnoreCase)
                )
                {
                    return null;
                }

                int Width = Image.WidthInSamples;
                int Height = Image.HeightInSamples;
                int Bits = Image.BitsPerComponent;

                if (Width <= 0 || Height <= 0 || Bits is not (1 or 2 or 4 or 8 or 16))
                {
                    return null;
                }

                byte ColorType;

                if (Components == 1)
                {
                    ColorType = 0;
                }
                else if (Components is 3 or 4)
                {
                    ColorType = 2;
                }
                else
                {
                    return null;
                }

                IReadOnlyList<byte> Raw = Image.RawBytes;
                long DeclaredSamples = (long)Width * Height * Components;

                if (
                    DeclaredSamples > AbsoluteMaxEmbeddedImageSamples
                    || DeclaredSamples > (long)Raw.Count * 8 + 1024
                )
                {
                    return null;
                }

                using MemoryStream Scanlines = new();

                for (int Row = 0; Row < Height; Row++)
                {

                    Scanlines.WriteByte(0);

                    for (int Column = 0; Column < Width; Column++)
                    {

                        if (Bits == 16)
                        {

                            if (Components == 4)
                            {

                                int First16 = SampleAt16(Raw, Width, Components, Column, Row, 0);
                                int Second16 = SampleAt16(Raw, Width, Components, Column, Row, 1);
                                int Third16 = SampleAt16(Raw, Width, Components, Column, Row, 2);
                                int Fourth16 = SampleAt16(Raw, Width, Components, Column, Row, 3);

                                WriteSample16(Scanlines, 65535 - Math.Min(65535, First16 + Fourth16));
                                WriteSample16(Scanlines, 65535 - Math.Min(65535, Second16 + Fourth16));
                                WriteSample16(Scanlines, 65535 - Math.Min(65535, Third16 + Fourth16));

                            }
                            else
                            {

                                for (int ComponentIndex = 0; ComponentIndex < Components; ComponentIndex++)
                                {

                                    WriteSample16(
                                        Scanlines,
                                        SampleAt16(Raw, Width, Components, Column, Row, ComponentIndex)
                                    );

                                }

                            }

                            continue;

                        }

                        int First = SampleAt(Raw, Width, Components, Bits, Column, Row, 0);

                        if (Components == 4)
                        {
                            int Second = SampleAt(Raw, Width, Components, Bits, Column, Row, 1);
                            int Third = SampleAt(Raw, Width, Components, Bits, Column, Row, 2);
                            int Fourth = SampleAt(Raw, Width, Components, Bits, Column, Row, 3);

                            Scanlines.WriteByte((byte)(255 - Math.Min(255, First + Fourth)));
                            Scanlines.WriteByte((byte)(255 - Math.Min(255, Second + Fourth)));
                            Scanlines.WriteByte((byte)(255 - Math.Min(255, Third + Fourth)));
                        }
                        else
                        {

                            Scanlines.WriteByte((byte)First);

                            for (int ComponentIndex = 1; ComponentIndex < Components; ComponentIndex++)
                            {
                                Scanlines.WriteByte(
                                    (byte)SampleAt(Raw, Width, Components, Bits, Column, Row, ComponentIndex)
                                );
                            }

                        }

                    }

                }

                byte[] Compressed;

                using (MemoryStream CompressedStream = new())
                {
                    using (ZLibStream Zlib = new(CompressedStream, CompressionLevel.Optimal, leaveOpen: true))
                    {

                        byte[] ScanlineBytes = Scanlines.ToArray();

                        Zlib.Write(ScanlineBytes, 0, ScanlineBytes.Length);

                    }

                    Compressed = CompressedStream.ToArray();
                }

                using MemoryStream Png = new();
                WriteUInt32BE(Png, 0x89504E47);
                using MemoryStream Ihdr = new();

                WriteUInt32BE(Ihdr, (uint)Width);
                WriteUInt32BE(Ihdr, (uint)Height);
                Ihdr.WriteByte(Bits == 16 ? (byte)16 : (byte)8);
                Ihdr.WriteByte(ColorType);
                Ihdr.WriteByte(0);
                Ihdr.WriteByte(0);
                Ihdr.WriteByte(0);
                WriteChunk(Png, "IHDR", Ihdr.ToArray());
                WriteChunk(Png, "IDAT", Compressed);
                WriteChunk(Png, "IEND", []);

                return Png.ToArray();

            }
            catch (Exception)
            {
                return null;
            }

        }

        private static void WriteSample16(MemoryStream Scanlines, int Value)
        {

            Scanlines.WriteByte((byte)(Value >> 8));
            Scanlines.WriteByte((byte)Value);

        }

        private static int SampleAt16(
            IReadOnlyList<byte> Raw,
            int Width,
            int Components,
            int Column,
            int Row,
            int Component
        )

        {
            long Index = (((long)Row * Width + Column) * Components + Component) * 2;

            if (Index + 1 >= Raw.Count)
            {

                return Index < Raw.Count ? Raw[(int)Index] << 8 : 0;

            }

            return (Raw[(int)Index] << 8) | Raw[(int)Index + 1];

        }

        private static int SampleAt(
            IReadOnlyList<byte> Raw,
            int Width,
            int Components,
            int Bits,
            int Column,
            int Row,
            int Component
        )

        {
            if (Bits == 8)
            {
                long Index = ((long)Row * Width + Column) * Components + Component;

                return Index < Raw.Count ? Raw[(int)Index] : 0;
            }

            if (Bits == 16)
            {
                long Index = (((long)Row * Width + Column) * Components + Component) * 2;

                return Index < Raw.Count ? Raw[(int)Index] : 0;
            }

            int SamplesPerRow = Width * Components;
            int RowStride = (SamplesPerRow * Bits + 7) / 8;
            int SamplePosition = Column * Components + Component;
            int BitPosition = Row * RowStride * 8 + SamplePosition * Bits;
            int ByteIndex = BitPosition / 8;

            if (ByteIndex >= Raw.Count)
            {
                return 0;
            }

            int BitsLeftInByte = 8 - (BitPosition % 8) - Bits;

            if (BitsLeftInByte < 0)
            {
                return 0;
            }

            int Mask = (1 << Bits) - 1;
            int Sample = (Raw[ByteIndex] >> BitsLeftInByte) & Mask;
            int MaxSample = Mask;

            return MaxSample == 0 ? 0 : Sample * 255 / MaxSample;
        }

        private static void WriteChunk(MemoryStream Png, string Type, byte[] Data)

        {
            WriteUInt32BE(Png, (uint)Data.Length);
            byte[] TypeBytes = Encoding.ASCII.GetBytes(Type);

            Png.Write(TypeBytes, 0, TypeBytes.Length);
            Png.Write(Data, 0, Data.Length);
            uint Crc = 0xFFFFFFFFu;

            foreach (byte ByteValue in TypeBytes)
            {
                Crc = Crc32Update(Crc, ByteValue);
            }

            foreach (byte ByteValue in Data)
            {
                Crc = Crc32Update(Crc, ByteValue);
            }

            WriteUInt32BE(Png, Crc ^ 0xFFFFFFFFu);
        }

        private static uint Crc32Update(uint Crc, byte Value)

        {
            Crc ^= Value;

            for (int Bit = 0; Bit < 8; Bit++)
            {
                Crc = (Crc & 1) != 0 ? (Crc >> 1) ^ 0xEDB88320u : Crc >> 1;
            }

            return Crc;
        }

        private static void WriteUInt32BE(MemoryStream Stream, uint Value)

        {
            Stream.WriteByte((byte)(Value >> 24));
            Stream.WriteByte((byte)(Value >> 16));
            Stream.WriteByte((byte)(Value >> 8));
            Stream.WriteByte((byte)Value);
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

                    throw new PdfException(
                        "InvalidPdf",
                        "The file ended before the declared PDF size; it may be truncated."
                    );

                }

                Total += ReadNow;
            }

            return Bytes;
        }

    }

}
