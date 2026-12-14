using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ReadImage

{
    internal static class Processor

    {
        private const long AbsoluteMaxImageBytes = 32L * 1024 * 1024;
        internal sealed class ImageException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            ReadImagePermissionSettings Permissions =
                Settings.ReadImage
                ?? throw new InvalidOperationException("Local configuration is invalid.");

            if (Request.IncludeMetadata && !Permissions.AllowMetadata)

            {

                throw new ImageException(
                    "AccessDenied",
                    "Metadata is disabled by local permissions."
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
                throw new ImageException(
                    "FileSizeUnavailable",
                    MetadataFailureDetail
                        ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                );

            }

            if (HandleSize > AbsoluteMaxImageBytes)
            {

                throw new ImageException(
                    "InvalidParameters",
                    $"Image size {HandleSize} bytes exceeds the maximum readable image size of {AbsoluteMaxImageBytes} bytes."
                );

            }

            byte[] Bytes = ReadAllBytes(StreamObject, HandleSize);
            (string Format, string MimeType, int Width, int Height, int Orientation) Info =
                ParseImageHeader(Bytes);

            Result Result = new()
            {
                Path = FinalPath,
                Format = Info.Format,
                MimeType = Info.MimeType,
                Width = Info.Width,
                Height = Info.Height,
                Orientation = Info.Orientation,
                FileSizeBytes = HandleSize,
                Content = $"Image: {Info.Format} {Info.Width}x{Info.Height}.",
                ImageBytes = Bytes,
            };

            if (!Request.IncludeMetadata)

            {

                Result.Format = null;
                Result.Width = null;
                Result.Height = null;
                Result.Orientation = null;
                Result.FileSizeBytes = null;
                Result.Content = "Image returned.";

            }

            return Result;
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
                    throw new ImageException(
                        "MalformedImage",
                        "The file ended before the declared image size; it may be truncated."
                    );
                }

                Total += ReadNow;
            }

            return Bytes;
        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParseImageHeader(
            byte[] Bytes
        )

        {
            if (Bytes.Length >= 4 && Bytes[0] == 0x89 && Bytes[1] == 0x50 && Bytes[2] == 0x4E && Bytes[3] == 0x47)
            {
                return ParsePng(Bytes);
            }

            if (Bytes.Length >= 3 && Bytes[0] == 0x47 && Bytes[1] == 0x49 && Bytes[2] == 0x46)
            {
                return ParseGif(Bytes);
            }

            if (Bytes.Length >= 4 && Bytes[0] == 0xFF && Bytes[1] == 0xD8)
            {
                return ParseJpeg(Bytes);
            }

            if (
                Bytes.Length >= 12
                && Bytes[0] == 0x52
                && Bytes[1] == 0x49
                && Bytes[2] == 0x46
                && Bytes[3] == 0x46
                && Bytes[8] == 0x57
                && Bytes[9] == 0x45
                && Bytes[10] == 0x42
                && Bytes[11] == 0x50
            )
            {
                return ParseWebP(Bytes);
            }

            if (Bytes.Length >= 26 && Bytes[0] == 0x42 && Bytes[1] == 0x4D)
            {
                return ParseBmp(Bytes);
            }

            throw new ImageException(
                "UnsupportedFormat",
                "The file is not a supported image (PNG, JPEG, GIF, WebP, BMP)."
            );
        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParsePng(
            byte[] Bytes
        )

        {
            if (
                Bytes.Length < 33
                || ReadUInt32BE(Bytes, 8) != 13
                || Bytes[4] != 0x0D
                || Bytes[5] != 0x0A
                || Bytes[6] != 0x1A
                || Bytes[7] != 0x0A
                || Bytes[12] != 0x49
                || Bytes[13] != 0x48
                || Bytes[14] != 0x44
                || Bytes[15] != 0x52
            )
            {

                throw Malformed("PNG signature or IHDR chunk is invalid.");

            }

            uint Width = ReadUInt32BE(Bytes, 16);
            uint Height = ReadUInt32BE(Bytes, 20);

            if (Width == 0 || Height == 0 || Width > int.MaxValue || Height > int.MaxValue)
            {

                throw Malformed("PNG dimensions are invalid.");

            }

            return ("PNG", "image/png", (int)Width, (int)Height, 1);
        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParseGif(
            byte[] Bytes
        )

        {
            if (
                Bytes.Length < 13
                || Bytes[3] != 0x38
                || (Bytes[4] != 0x37 && Bytes[4] != 0x39)
                || Bytes[5] != 0x61
            )
            {

                throw Malformed("GIF header is invalid.");

            }

            int Width = ReadUInt16LE(Bytes, 6);
            int Height = ReadUInt16LE(Bytes, 8);

            if (Width == 0 || Height == 0)
            {

                throw Malformed("GIF dimensions are invalid.");

            }

            return ("GIF", "image/gif", Width, Height, 1);
        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParseJpeg(
            byte[] Bytes
        )

        {
            int Orientation = 1;
            int? FoundWidth = null;
            int? FoundHeight = null;
            int Position = 2;

            while (Position + 1 < Bytes.Length)
            {
                while (Position < Bytes.Length && Bytes[Position] == 0xFF)
                {
                    Position++;
                }

                if (Position >= Bytes.Length)
                {
                    break;
                }

                byte Marker = Bytes[Position - 1] == 0xFF ? Bytes[Position] : Bytes[Position];
                Position++;

                if (Marker == 0xD9)
                {
                    break;
                }

                if (
                    Marker == 0x01
                    || (Marker >= 0xD0 && Marker <= 0xD8)
                )
                {
                    continue;
                }

                if (Position + 1 >= Bytes.Length)
                {

                    throw Malformed("JPEG segment is truncated.");

                }

                int SegmentLength = ReadUInt16BE(Bytes, Position);
                int SegmentEnd = Position + SegmentLength;

                if (SegmentLength < 2 || SegmentEnd > Bytes.Length)
                {

                    throw Malformed("JPEG segment length is invalid.");

                }

                if (Marker is >= 0xC0 and <= 0xCF and not 0xC4 and not 0xC8 and not 0xCC)
                {
                    if (SegmentLength < 8)

                    {

                        throw Malformed("JPEG frame header is truncated.");

                    }

                    int Height = ReadUInt16BE(Bytes, Position + 3);
                    int Width = ReadUInt16BE(Bytes, Position + 5);

                    if (Width == 0 || Height == 0)
                    {

                        throw Malformed("JPEG dimensions are invalid.");

                    }

                    FoundWidth = Width;
                    FoundHeight = Height;
                }

                if (Marker == 0xE1 && SegmentLength >= 8)
                {
                    int DataStart = Position + 2;

                    if (
                        Bytes[DataStart] == 0x45
                        && Bytes[DataStart + 1] == 0x78
                        && Bytes[DataStart + 2] == 0x69
                        && Bytes[DataStart + 3] == 0x66
                        && Bytes[DataStart + 4] == 0x00
                        && Bytes[DataStart + 5] == 0x00
                    )
                    {
                        Orientation = ParseExifOrientation(Bytes, DataStart + 6, SegmentEnd);
                    }

                }

                if (Marker == 0xDA)
                {

                    if (FoundWidth is { } FrameWidth && FoundHeight is { } FrameHeight)
                    {

                        return ("JPEG", "image/jpeg", FrameWidth, FrameHeight, Orientation);

                    }

                    break;

                }

                Position = SegmentEnd;
            }

            throw Malformed(
                FoundWidth.HasValue
                    ? "JPEG start-of-scan segment was not found."
                    : "JPEG start-of-frame segment was not found."
            );
        }

        private static int ParseExifOrientation(byte[] Bytes, int TiffStart, int SegmentEnd)

        {
            try
            {
                if (TiffStart + 8 > SegmentEnd)
                {
                    return 1;
                }

                bool LittleEndian;

                if (Bytes[TiffStart] == 0x49 && Bytes[TiffStart + 1] == 0x49)
                {
                    LittleEndian = true;
                }
                else if (Bytes[TiffStart] == 0x4D && Bytes[TiffStart + 1] == 0x4D)
                {
                    LittleEndian = false;
                }
                else
                {
                    return 1;
                }

                Func<int, int> ReadU16 = Offset =>
                    LittleEndian
                        ? Bytes[Offset] | (Bytes[Offset + 1] << 8)
                        : (Bytes[Offset] << 8) | Bytes[Offset + 1];
                Func<int, uint> ReadU32 = Offset =>
                    LittleEndian
                        ? (uint)(
                            Bytes[Offset]
                            | (Bytes[Offset + 1] << 8)
                            | (Bytes[Offset + 2] << 16)
                            | (Bytes[Offset + 3] << 24)
                        )
                        : (
                            (uint)(Bytes[Offset] << 24)
                            | (uint)(Bytes[Offset + 1] << 16)
                            | (uint)(Bytes[Offset + 2] << 8)
                            | Bytes[Offset + 3]
                        );

                if (ReadU16(TiffStart + 2) != 42)
                {
                    return 1;
                }

                long IfdOffset = TiffStart + ReadU32(TiffStart + 4);

                if (IfdOffset < 0 || IfdOffset + 2 > SegmentEnd)
                {
                    return 1;
                }

                int EntryCount = ReadU16((int)IfdOffset);

                for (int EntryIndex = 0; EntryIndex < EntryCount; EntryIndex++)
                {
                    long EntryOffset = IfdOffset + 2 + EntryIndex * 12L;

                    if (EntryOffset + 12 > SegmentEnd)
                    {
                        return 1;
                    }

                    int Tag = ReadU16((int)EntryOffset);

                    if (Tag == 0x0112)
                    {
                        int Type = ReadU16((int)EntryOffset + 2);
                        uint Count = ReadU32((int)EntryOffset + 4);

                        if (Type == 3 && Count >= 1)
                        {
                            int Value = ReadU16((int)EntryOffset + 8);

                            return Value is >= 1 and <= 8 ? Value : 1;
                        }

                        return 1;
                    }

                }

                return 1;
            }
            catch (Exception)
            {
                return 1;
            }

        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParseWebP(
            byte[] Bytes
        )

        {
            if (Bytes.Length < 30)
            {

                throw Malformed("WebP header is truncated.");

            }

            string FourCC = System.Text.Encoding.ASCII.GetString(Bytes, 12, 4);
            uint ChunkSize = ReadUInt32LE(Bytes, 16);

            if (20L + ChunkSize > Bytes.Length)
            {

                throw Malformed("WebP chunk is truncated.");

            }

            if (FourCC == "VP8X")
            {

                if (ChunkSize < 10 || 20L + ChunkSize + 8 > Bytes.Length)
                {

                    throw Malformed("WebP image chunk is missing.");

                }
                int Width = ReadUInt24LE(Bytes, 24) + 1;
                int Height = ReadUInt24LE(Bytes, 27) + 1;

                return ("WebP", "image/webp", Width, Height, 1);
            }

            if (FourCC == "VP8 ")
            {

                if (ChunkSize < 10)
                {

                    throw Malformed("WebP lossy frame header is truncated.");

                }

                if (Bytes[23] != 0x9D || Bytes[24] != 0x01 || Bytes[25] != 0x2A)
                {

                    throw Malformed("WebP lossy frame header is invalid.");

                }

                int Width = ReadUInt16LE(Bytes, 26) & 0x3FFF;
                int Height = ReadUInt16LE(Bytes, 28) & 0x3FFF;

                if (Width == 0 || Height == 0)
                {

                    throw Malformed("WebP dimensions are invalid.");

                }

                return ("WebP", "image/webp", Width, Height, 1);
            }

            if (FourCC == "VP8L")
            {

                if (ChunkSize < 5)
                {

                    throw Malformed("WebP lossless frame header is truncated.");

                }

                if (Bytes[20] != 0x2F)
                {

                    throw Malformed("WebP lossless frame header is invalid.");

                }

                uint Packed = ReadUInt32LE(Bytes, 21);
                int Width = (int)(Packed & 0x3FFF) + 1;
                int Height = (int)((Packed >> 14) & 0x3FFF) + 1;

                return ("WebP", "image/webp", Width, Height, 1);
            }

            throw new ImageException(
                "UnsupportedFormat",
                "The WebP chunk layout is not supported."
            );
        }

        private static (string Format, string MimeType, int Width, int Height, int Orientation) ParseBmp(
            byte[] Bytes
        )

        {
            if (Bytes.Length < 26)
            {

                throw Malformed("BMP header is truncated.");

            }

            uint DibHeaderSize = ReadUInt32LE(Bytes, 14);
            int Width;
            long Height;

            if (DibHeaderSize == 12)
            {

                Width = ReadUInt16LE(Bytes, 18);
                Height = ReadUInt16LE(Bytes, 20);

            }
            else if (DibHeaderSize >= 40)
            {

                if (Bytes.Length < 54)
                {

                    throw Malformed("BMP header is truncated.");

                }

                Width = ReadInt32LE(Bytes, 18);
                Height = Math.Abs((long)ReadInt32LE(Bytes, 22));

            }
            else
            {

                throw Malformed("BMP DIB header size is invalid.");

            }

            if (Width <= 0 || Height == 0 || Height > int.MaxValue)
            {

                throw Malformed("BMP dimensions are invalid.");

            }

            return ("BMP", "image/bmp", Width, (int)Height, 1);
        }

        private static ImageException Malformed(string Message)

        {
            return new ImageException("MalformedImage", Message);
        }

        private static int ReadUInt16BE(byte[] Bytes, int Offset)

        {
            return (Bytes[Offset] << 8) | Bytes[Offset + 1];
        }

        private static int ReadUInt16LE(byte[] Bytes, int Offset)

        {
            return Bytes[Offset] | (Bytes[Offset + 1] << 8);
        }

        private static uint ReadUInt32BE(byte[] Bytes, int Offset)

        {
            return ((uint)Bytes[Offset] << 24)
                | ((uint)Bytes[Offset + 1] << 16)
                | ((uint)Bytes[Offset + 2] << 8)
                | Bytes[Offset + 3];
        }

        private static uint ReadUInt32LE(byte[] Bytes, int Offset)

        {
            return (uint)(
                Bytes[Offset]
                | (Bytes[Offset + 1] << 8)
                | (Bytes[Offset + 2] << 16)
                | (Bytes[Offset + 3] << 24)
            );
        }

        private static int ReadInt32LE(byte[] Bytes, int Offset)

        {
            return unchecked((int)ReadUInt32LE(Bytes, Offset));
        }

        private static int ReadUInt24LE(byte[] Bytes, int Offset)

        {
            return Bytes[Offset] | (Bytes[Offset + 1] << 8) | (Bytes[Offset + 2] << 16);
        }

    }

}
