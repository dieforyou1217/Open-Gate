using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

using OpenGate.Server.Configuration;

namespace OpenGate.Tools.Screenshot

{
    [SupportedOSPlatform("windows")]
    internal static partial class Processor

    {
        private const long AbsoluteMaxPixels = 40_000_000;
        private const int AbsoluteMaxImageBytes = 32 * 1024 * 1024;
        private const int AbsoluteMaxMonitors = 16;
        private const int AbsoluteMaxLongEdge = 8192;

        private static readonly string[] SupportedTargets =
        [
            "Primary",
            "All",
            "Monitor",
            "Region",
            "Window",
        ];

        private static readonly string[] SupportedFormats = ["Png", "Jpeg"];

        internal sealed class ScreenshotException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class MonitorEntry

        {
            internal int Index;
            internal Rectangle Bounds;
            internal bool Primary;
        }

        private static int DpiAwarenessState;

        internal static void EnablePerMonitorDpiAwareness()

        {
            if (
                !OperatingSystem.IsWindows()
                || Interlocked.Exchange(ref DpiAwarenessState, 1) != 0
            )

            {
                return;
            }

            try

            {
                _ = SetProcessDpiAwarenessContext(new nint(-4));
            }
            catch (Exception) { }
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            EnablePerMonitorDpiAwareness();
            ScreenshotPermissionSettings Permissions =
                Settings.TakeScreenshot
                ?? throw new ScreenshotException(
                    "AccessDenied",
                    "Local configuration is invalid. Take-Screenshot refused the request."
                );
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();
            string Target = NormalizeEnumValue(
                Request.Target,
                "Primary",
                SupportedTargets,
                "Target must be one of: Primary, All, Monitor, Region, Window."
            );
            string Format = NormalizeEnumValue(
                Request.Format,
                "Png",
                SupportedFormats,
                "Format must be one of: Png, Jpeg."
            );
            int Quality = Request.Quality ?? 90;

            if (Quality is < 1 or > 100)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    "Quality must be between 1 and 100."
                );
            }

            int MaxLongEdge = Request.MaxLongEdge ?? Limits.DefaultScreenshotMaxLongEdge;

            if (MaxLongEdge != 0 && MaxLongEdge is < 1 or > AbsoluteMaxLongEdge)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"MaxLongEdge must be 0 (native) or between 1 and {AbsoluteMaxLongEdge}."
                );
            }

            if (Target == "Window" && !Permissions.AllowWindowCapture)

            {
                throw new ScreenshotException(
                    "AccessDenied",
                    "Window capture is disabled by local permissions."
                );
            }

            if (Target == "All" && !Permissions.AllowAllMonitors)

            {
                throw new ScreenshotException(
                    "AccessDenied",
                    "Capturing all monitors is disabled by local permissions."
                );
            }

            if (Request.IncludeCursor && !Permissions.AllowCursor)

            {
                throw new ScreenshotException(
                    "AccessDenied",
                    "Including the mouse cursor is disabled by local permissions."
                );
            }

            List<MonitorEntry> Monitors = EnumerateMonitors();

            if (Monitors.Count == 0)

            {
                throw new ScreenshotException(
                    "NativeOperationFailed",
                    "No displays were reported by the system."
                );
            }

            if (Monitors.Count > AbsoluteMaxMonitors)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"The system reports more than {AbsoluteMaxMonitors} displays."
                );
            }

            Rectangle Bounds;
            string CaptureRoute = "BitBlt";
            string? WindowTitle = null;
            Bitmap Image;

            if (Target == "Window")

            {
                if (string.IsNullOrWhiteSpace(Request.WindowTitle))

                {
                    throw new ScreenshotException(
                        "InvalidParameters",
                        "WindowTitle is required when Target is Window."
                    );
                }

                (Image, CaptureRoute, Bounds, WindowTitle) = CaptureWindow(
                    Request.WindowTitle.Trim()
                );
            }
            else

            {
                Bounds = Target switch

                {
                    "All" => VirtualScreenBounds(),
                    "Monitor" => MonitorBounds(Monitors, Request.MonitorIndex ?? 0),
                    "Region" => RegionBounds(Request),
                    _ => PrimaryBounds(Monitors),
                };
                CheckPixels(Bounds);
                Image = CaptureRectangle(Bounds);
            }

            bool CursorIncluded = false;

            if (Request.IncludeCursor)

            {
                using Graphics CursorCanvas = Graphics.FromImage(Image);
                CursorIncluded = TryDrawCursor(CursorCanvas, Bounds);
            }

            bool BlankDetected = IsBlank(Image);

            if (MaxLongEdge > 0)

            {
                Image = Downscale(Image, MaxLongEdge);
            }

            (byte[] EncodedBytes, string MimeType) = Encode(Image, Format, Quality);
            int OutputWidth = Image.Width;
            int OutputHeight = Image.Height;

            Image.Dispose();

            if (EncodedBytes.Length > AbsoluteMaxImageBytes)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"The encoded image is {EncodedBytes.Length} bytes, above the maximum of {AbsoluteMaxImageBytes}; lower MaxLongEdge or use Format = Jpeg."
                );
            }

            Result Result = new()
            {
                Target = Target,
                MonitorIndex = Target == "Monitor" ? Request.MonitorIndex ?? 0 : null,
                WindowTitle = WindowTitle,
                CaptureRoute = CaptureRoute,
                BoundsX = Bounds.X,
                BoundsY = Bounds.Y,
                BoundsWidth = Bounds.Width,
                BoundsHeight = Bounds.Height,
                Width = OutputWidth,
                Height = OutputHeight,
                MimeType = MimeType,
                FileSizeBytes = EncodedBytes.Length,
                BlankDetected = BlankDetected,
                CursorIncluded = CursorIncluded,
                CapturedUTC = DateTime.UtcNow.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                Monitors = [.. Monitors.Select(Entry => new MonitorInfo
                {
                    Index = Entry.Index,
                    X = Entry.Bounds.X,
                    Y = Entry.Bounds.Y,
                    Width = Entry.Bounds.Width,
                    Height = Entry.Bounds.Height,
                    Primary = Entry.Primary,
                })],
                ImageBytes = EncodedBytes,
            };
            Result.Content =
                "Captured "
                + (WindowTitle != null ? "window '" + WindowTitle + "'" : Target)
                + " "
                + OutputWidth
                + "x"
                + OutputHeight
                + " ("
                + Format
                + ", "
                + EncodedBytes.Length
                + " bytes"
                + (BlankDetected ? ", blank frame" : string.Empty)
                + ").";

            return Result;
        }

        private static List<MonitorEntry> EnumerateMonitors()

        {
            List<MonitorEntry> Monitors = [];
            MonitorEnumDelegate Callback = (nint Monitor, nint DC, nint RectPointer, nint Data) =>
            {
                RECT Rect = Marshal.PtrToStructure<RECT>(RectPointer);
                MONITORINFO Info = new() { CbSize = (uint)Marshal.SizeOf<MONITORINFO>() };
                bool Ok = GetMonitorInfoW(Monitor, ref Info);

                Monitors.Add(
                    new MonitorEntry
                    {
                        Bounds = Rectangle.FromLTRB(Rect.Left, Rect.Top, Rect.Right, Rect.Bottom),
                        Primary = Ok && (Info.Flags & 1) != 0,
                    }
                );

                return true;
            };
            _ = EnumDisplayMonitors(nint.Zero, nint.Zero, Callback, nint.Zero);
            GC.KeepAlive(Callback);

            for (int Index = 0; Index < Monitors.Count; Index++)

            {
                Monitors[Index].Index = Index;
            }

            return Monitors;
        }

        private static Rectangle PrimaryBounds(List<MonitorEntry> Monitors)

        {
            MonitorEntry? Primary = Monitors.FirstOrDefault(Entry => Entry.Primary);

            return (Primary ?? Monitors[0]).Bounds;
        }

        private static Rectangle MonitorBounds(List<MonitorEntry> Monitors, int Index)

        {
            if (Index < 0 || Index >= Monitors.Count)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"MonitorIndex {Index} is outside the {Monitors.Count} display(s) on this system (zero-based)."
                );
            }

            return Monitors[Index].Bounds;
        }

        private static Rectangle VirtualScreenBounds()

        {
            return Rectangle.FromLTRB(
                GetSystemMetrics(76),
                GetSystemMetrics(77),
                GetSystemMetrics(76) + GetSystemMetrics(78),
                GetSystemMetrics(77) + GetSystemMetrics(79)
            );
        }

        private static Rectangle RegionBounds(Request Request)

        {
            if (
                Request.RegionX == null
                || Request.RegionY == null
                || Request.RegionWidth == null
                || Request.RegionHeight == null
            )

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    "Target Region requires RegionX, RegionY, RegionWidth and RegionHeight."
                );
            }

            if (Request.RegionWidth is < 1 || Request.RegionHeight is < 1)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    "RegionWidth and RegionHeight must be at least 1."
                );
            }

            return new Rectangle(
                Request.RegionX.Value,
                Request.RegionY.Value,
                Request.RegionWidth.Value,
                Request.RegionHeight.Value
            );
        }

        private static void CheckPixels(Rectangle Bounds)

        {
            if (
                Bounds.Width <= 0
                || Bounds.Height <= 0
                || (long)Bounds.Width * Bounds.Height > AbsoluteMaxPixels
            )

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"The capture area ({Bounds.Width}x{Bounds.Height}) is above the maximum of {AbsoluteMaxPixels} pixels; capture one monitor or a region."
                );
            }
        }

        private static Bitmap CaptureRectangle(Rectangle Bounds)

        {
            Bitmap Image = new(Bounds.Width, Bounds.Height, PixelFormat.Format32bppArgb);

            using Graphics Canvas = Graphics.FromImage(Image);

            Canvas.CopyFromScreen(
                Bounds.X,
                Bounds.Y,
                0,
                0,
                Bounds.Size,
                CopyPixelOperation.SourceCopy
            );

            return Image;
        }

        private static (Bitmap Image, string Route, Rectangle Bounds, string Title) CaptureWindow(
            string TitleFilter
        )

        {
            nint Window = FindWindowByTitle(TitleFilter);

            if (Window == 0)

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"No visible window title contains '{TitleFilter}'."
                );
            }

            string Title = WindowTitleOf(Window);

            if (IsIconic(Window))

            {
                throw new ScreenshotException(
                    "InvalidParameters",
                    $"The window '{Title}' is minimized; restore it before capturing."
                );
            }

            Rectangle Bounds = WindowBounds(Window);
            CheckPixels(Bounds);
            Bitmap Image = new(Bounds.Width, Bounds.Height, PixelFormat.Format32bppArgb);
            bool PrintOk;

            using (Graphics Canvas = Graphics.FromImage(Image))

            {
                nint DC = Canvas.GetHdc();

                try

                {
                    PrintOk = PrintWindow(Window, DC, 2);
                }
                finally

                {
                    Canvas.ReleaseHdc(DC);
                }
            }

            if (!PrintOk || IsBlank(Image))

            {
                Image.Dispose();
                Image = CaptureRectangle(Bounds);

                return (Image, "BitBlt", Bounds, Title);
            }

            return (Image, "PrintWindow", Bounds, Title);
        }

        private static nint FindWindowByTitle(string TitleFilter)

        {
            List<(nint Window, string Title)> Matches = [];
            EnumWindowsDelegate Callback = (nint Window, nint Data) =>
            {
                if (!IsWindowVisible(Window))

                {
                    return true;
                }

                string Title = WindowTitleOf(Window);

                if (
                    Title.Length > 0
                    && Title.Contains(TitleFilter, StringComparison.OrdinalIgnoreCase)
                )

                {
                    Matches.Add((Window, Title));
                }

                return true;
            };
            _ = EnumWindows(Callback, nint.Zero);
            GC.KeepAlive(Callback);

            if (Matches.Count == 0)

            {
                return 0;
            }

            return Matches
                .OrderByDescending(Match =>
                    string.Equals(Match.Title, TitleFilter, StringComparison.OrdinalIgnoreCase)
                )
                .ThenBy(Match => Match.Title.Length)
                .First()
                .Window;
        }

        private static string WindowTitleOf(nint Window)

        {
            char[] Buffer = new char[512];
            int Length = GetWindowTextW(Window, Buffer, Buffer.Length);

            return Length <= 0 ? string.Empty : new string(Buffer, 0, Length);
        }

        private static Rectangle WindowBounds(nint Window)

        {
            if (
                DwmGetWindowAttribute(Window, 9, out RECT Extended, (uint)Marshal.SizeOf<RECT>())
                == 0
                && Extended.Right > Extended.Left
                && Extended.Bottom > Extended.Top
            )

            {
                return Rectangle.FromLTRB(
                    Extended.Left,
                    Extended.Top,
                    Extended.Right,
                    Extended.Bottom
                );
            }

            return GetWindowRect(Window, out RECT Plain)
                ? Rectangle.FromLTRB(Plain.Left, Plain.Top, Plain.Right, Plain.Bottom)
                : throw new ScreenshotException(
                    "NativeOperationFailed",
                    "The window bounds could not be determined."
                );
        }

        private static bool TryDrawCursor(Graphics Canvas, Rectangle Bounds)

        {
            CURSORINFO Info = new() { CbSize = (uint)Marshal.SizeOf<CURSORINFO>() };

            if (
                !GetCursorInfo(ref Info)
                || (Info.Flags & 1) == 0
                || Info.Cursor == 0
            )

            {
                return false;
            }

            int HotspotX = 0;
            int HotspotY = 0;

            if (GetIconInfo(Info.Cursor, out ICONINFO IconInfo))

            {
                HotspotX = IconInfo.XHotspot;
                HotspotY = IconInfo.YHotspot;

                if (IconInfo.MaskBitmap != 0)

                {
                    _ = DeleteObject(IconInfo.MaskBitmap);
                }

                if (IconInfo.ColorBitmap != 0)

                {
                    _ = DeleteObject(IconInfo.ColorBitmap);
                }
            }

            int DrawX = Info.ScreenPosition.X - Bounds.X - HotspotX;
            int DrawY = Info.ScreenPosition.Y - Bounds.Y - HotspotY;
            nint DC = Canvas.GetHdc();

            try

            {
                return DrawIconEx(DC, DrawX, DrawY, Info.Cursor, 0, 0, 0, nint.Zero, 3);
            }
            finally

            {
                Canvas.ReleaseHdc(DC);
            }
        }

        private static bool IsBlank(Bitmap Image)

        {
            const int SampleSize = 64;

            using Bitmap Small = new(SampleSize, SampleSize, PixelFormat.Format32bppArgb);

            using (Graphics Canvas = Graphics.FromImage(Small))

            {
                Canvas.InterpolationMode = InterpolationMode.HighQualityBilinear;
                Canvas.DrawImage(Image, 0, 0, SampleSize, SampleSize);
            }

            Dictionary<int, int> Counts = [];

            for (int Row = 0; Row < SampleSize; Row++)

            {
                for (int Column = 0; Column < SampleSize; Column++)

                {
                    Color Pixel = Small.GetPixel(Column, Row);
                    int Key = ((Pixel.R >> 3) << 10) | ((Pixel.G >> 3) << 5) | (Pixel.B >> 3);

                    Counts[Key] = Counts.GetValueOrDefault(Key) + 1;
                }
            }

            int Dominant = Counts.Count == 0 ? 0 : Counts.Values.Max();

            return Dominant >= SampleSize * SampleSize * 99 / 100;

        }

        private static Bitmap Downscale(Bitmap Image, int MaxLongEdge)

        {
            int LongEdge = Math.Max(Image.Width, Image.Height);

            if (LongEdge <= MaxLongEdge)

            {
                return Image;
            }

            double Factor = (double)MaxLongEdge / LongEdge;
            int TargetWidth = Math.Max(1, (int)Math.Round(Image.Width * Factor));
            int TargetHeight = Math.Max(1, (int)Math.Round(Image.Height * Factor));
            Bitmap Scaled = new(TargetWidth, TargetHeight, PixelFormat.Format32bppArgb);

            using (Graphics Canvas = Graphics.FromImage(Scaled))

            {
                Canvas.InterpolationMode = InterpolationMode.HighQualityBicubic;
                Canvas.PixelOffsetMode = PixelOffsetMode.HighQuality;
                Canvas.DrawImage(Image, 0, 0, TargetWidth, TargetHeight);
            }

            Image.Dispose();

            return Scaled;
        }

        private static (byte[] Bytes, string MimeType) Encode(
            Bitmap Image,
            string Format,
            int Quality
        )

        {
            using MemoryStream Output = new();

            if (Format == "Jpeg")

            {
                EncoderParameters Parameters = new(1);
                Parameters.Param[0] = new EncoderParameter(
                    System.Drawing.Imaging.Encoder.Quality,
                    (long)Quality
                );
                ImageCodecInfo Codec = ImageCodecInfo
                    .GetImageEncoders()
                    .First(Entry => Entry.FormatID == ImageFormat.Jpeg.Guid);

                Image.Save(Output, Codec, Parameters);

                return (Output.ToArray(), "image/jpeg");
            }

            Image.Save(Output, ImageFormat.Png);

            return (Output.ToArray(), "image/png");
        }

        private static string NormalizeEnumValue(
            string? Value,
            string DefaultValue,
            string[] AllowedValues,
            string ErrorMessage
        )

        {
            string Normalized = string.IsNullOrWhiteSpace(Value) ? DefaultValue : Value.Trim();

            foreach (string AllowedValue in AllowedValues)

            {
                if (string.Equals(Normalized, AllowedValue, StringComparison.OrdinalIgnoreCase))

                {
                    return AllowedValue;
                }
            }

            throw new ScreenshotException("InvalidParameters", ErrorMessage);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT

        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MONITORINFO

        {
            public uint CbSize;
            public RECT Monitor;
            public RECT WorkArea;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT

        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CURSORINFO

        {
            public uint CbSize;
            public uint Flags;
            public nint Cursor;
            public POINT ScreenPosition;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ICONINFO

        {
            [MarshalAs(UnmanagedType.Bool)]
            public bool IsIcon;
            public int XHotspot;
            public int YHotspot;
            public nint MaskBitmap;
            public nint ColorBitmap;
        }

        private delegate bool MonitorEnumDelegate(nint Monitor, nint DC, nint Rect, nint Data);

        private delegate bool EnumWindowsDelegate(nint Window, nint Data);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool EnumDisplayMonitors(
            nint DC,
            nint Clip,
            MonitorEnumDelegate Callback,
            nint Data
        );

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetMonitorInfoW(nint Monitor, ref MONITORINFO Info);

        [LibraryImport("user32.dll", SetLastError = true)]
        private static partial int GetSystemMetrics(int Index);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool EnumWindows(EnumWindowsDelegate Callback, nint Data);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool IsWindowVisible(nint Window);

        [LibraryImport("user32.dll", EntryPoint = "GetWindowTextW", SetLastError = true)]
        private static partial int GetWindowTextW(nint Window, [Out] char[] Text, int MaxCount);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetWindowRect(nint Window, out RECT Rect);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool IsIconic(nint Window);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool PrintWindow(nint Window, nint DC, uint Flags);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetCursorInfo(ref CURSORINFO Info);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetIconInfo(nint Icon, out ICONINFO Info);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool DrawIconEx(
            nint DC,
            int X,
            int Y,
            nint Icon,
            int Width,
            int Height,
            uint Step,
            nint Brush,
            uint Flags
        );

        [LibraryImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool DeleteObject(nint Object);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetProcessDpiAwarenessContext(nint Value);

        [LibraryImport("dwmapi.dll")]
        private static partial int DwmGetWindowAttribute(
            nint Window,
            uint Attribute,
            out RECT Value,
            uint Size
        );

    }

}
