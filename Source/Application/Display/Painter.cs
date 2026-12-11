using System.Globalization;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using OpenGate.Activity;
using OpenGate.Authentication;

[assembly: DisableRuntimeMarshalling]

namespace OpenGate.Display
{
    internal static partial class Painter
    {
        // Screen row of the Owner Secret footer line from the most
        // recent render, so Runner can hit-test Ctrl+clicks on it.

        internal static int OwnerSecretRow { get; private set; } = -1;

        internal static void SetCursorVisible(bool IsVisible)
        {
            try
            {
                Console.CursorVisible = IsVisible;
            }
            catch (Exception) { }
        }

        internal static void ClearScreen()
        {
            try
            {
                Console.ResetColor();
            }
            catch (Exception) { }
            try
            {
                Console.Clear();
            }
            catch (Exception) { }
            try
            {
                Console.SetCursorPosition(0, 0);
            }
            catch (Exception) { }
            try
            {
                Console.Write("\u001b[3J\u001b[2J\u001b[H");
            }
            catch (Exception) { }
        }

        internal static int SafeWindowWidth()
        {
            try
            {
                return Console.WindowWidth > 0 ? Console.WindowWidth : 100;
            }
            catch (Exception)
            {
                return 100;
            }
        }

        internal static int SafeWindowHeight()
        {
            try
            {
                return Console.WindowHeight > 0 ? Console.WindowHeight : 100;
            }
            catch (Exception)
            {
                return 100;
            }
        }

        internal static bool IsCompactLayout()
        {
            // The full menu (banner + options + spaced footer, including
            // the Owner Secret and Diagnostics lines) needs ~36 rows.
            // Below that, keep the banner but compress only the blank
            // spacer lines so nothing is clipped off the top.

            return SafeWindowHeight() < 36;
        }

        private static readonly int BannerWidth = Banner.MainBanner.Replace("\r\n", "\n")
            .Split('\n')
            .Max(Line => Line.TrimEnd().Length);

        internal static void WriteDivider()
        {
            int DividerWidth = Math.Min(BannerWidth, SafeWindowWidth());
            if (DividerWidth <= 0)
            {
                DividerWidth = BannerWidth;
            }
            Console.WriteLine(new string('_', DividerWidth));
        }

        internal static void WriteBanner()
        {
            string[] Array = Banner.MainBanner.Replace("\r\n", "\n").Split('\n');
            ConsoleColor[] Array2 =
            [
                ConsoleColor.Yellow,
                ConsoleColor.Yellow,
                ConsoleColor.DarkYellow,
                ConsoleColor.Gray,
                ConsoleColor.White,
                ConsoleColor.DarkGray,
                ConsoleColor.White,
                ConsoleColor.DarkGray,
            ];
            for (int I = 0; I < Array.Length; I++)
            {
                ConsoleColor ForegroundColor = (I < Array2.Length) ? Array2[I] : ConsoleColor.White;
                ConsoleColor ForegroundColor2 = Console.ForegroundColor;
                Console.ForegroundColor = ForegroundColor;
                Console.WriteLine(Array[I].TrimEnd());
                Console.ForegroundColor = ForegroundColor2;
            }
        }

        private static uint? OriginalInputMode;
        private const uint EnableMouseInput = 0x0010;

        internal static void EnterFullscreen()
        {
            try
            {
                // Alternate screen + alternate-scroll off + mouse reporting on.
                // With reporting off, terminals translate wheel motion into
                // Up/Down arrow keys in the alternate screen; reporting on
                // suppresses that fallback (wheel arrives as mouse reports,
                // which the menu loop ignores).

                Console.Write(
                    "\u001b[?1049h\u001b[?1007l\u001b[?1000h\u001b[?1002h\u001b[?1006h"
                );
            }
            catch (Exception) { }
            CaptureMouse();
            SetConsoleIcon();
            ResetScroll();
        }

        internal static void CaptureMouse()
        {
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    nint StdHandle = GetStdHandle(-10);
                    if (
                        StdHandle != IntPtr.Zero
                        && StdHandle != new IntPtr(-1)
                        && GetConsoleMode(StdHandle, out uint ConsoleMode)
                    )
                    {
                        OriginalInputMode ??= ConsoleMode;
                        _ = SetConsoleMode(StdHandle, ConsoleMode | EnableMouseInput);
                    }
                }
            }
            catch (Exception) { }
        }

        internal static void ReleaseMouse()
        {
            try
            {
                Console.Write(
                    "\u001b[?1000l\u001b[?1002l\u001b[?1003l\u001b[?1006l\u001b[?1015l\u001b[?1004l"
                );
            }
            catch (Exception) { }
            try
            {
                if (OperatingSystem.IsWindows() && OriginalInputMode.HasValue)
                {
                    nint StdHandle = GetStdHandle(-10);
                    if (StdHandle != IntPtr.Zero && StdHandle != new IntPtr(-1))
                    {
                        _ = SetConsoleMode(StdHandle, OriginalInputMode.Value);
                    }
                    OriginalInputMode = null;
                }
            }
            catch (Exception) { }
        }

        private static nint BigIcon;
        private static nint SmallIcon;
        private static bool AppUserModelIDSet;
        private static bool AppUserModelIDAttempted;

        internal static void SetConsoleIcon()
        {
            try
            {
                if (!OperatingSystem.IsWindows())
                {
                    return;
                }
                nint Window = GetConsoleWindow();
                if (Window == 0)
                {
                    return;
                }
                if (BigIcon == 0)
                {
                    nint Instance = GetModuleHandle(0);
                    foreach (int GroupID in new[] { 1, 32512 })
                    {
                        nint Big = LoadImageW(Instance, (nint)GroupID, 1, 32, 32, 0);
                        if (Big == 0)
                        {
                            continue;
                        }
                        BigIcon = Big;
                        SmallIcon = LoadImageW(Instance, (nint)GroupID, 1, 16, 16, 0);
                        break;
                    }
                }
                if (BigIcon != 0)
                {
                    _ = SendMessageW(Window, 0x0080, 0, SmallIcon == 0 ? BigIcon : SmallIcon);
                    _ = SendMessageW(Window, 0x0080, 1, BigIcon);
                }
                if (!AppUserModelIDSet && SetAppUserModelID(Window))
                {
                    AppUserModelIDSet = true;
                }
            }
            catch (Exception) { }
        }

        private static bool AppUserModelIDFailureLogged;

        private static bool SetAppUserModelID(nint Window)
        {
            if (!OperatingSystem.IsWindows() || AppUserModelIDAttempted)
            {
                return false;
            }
            // One attempt per process: the property-store outcome for a
            // given console window does not change between fullscreen
            // entries, so retrying only re-acquires (and leaks) another
            // store reference.

            AppUserModelIDAttempted = true;
            try
            {
                Guid InterfaceID = new("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99");
                int Result = SHGetPropertyStoreForWindow(
                    Window,
                    ref InterfaceID,
                    out IPropertyStoreProxy? Store
                );
                if (Result != 0 || Store == null)
                {
                    return false;
                }
                PropertyKey Key = new()
                {
                    FormatID = new Guid("9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3"),
                    PropertyID = 4,
                };
                nint StringPointer = Marshal.StringToCoTaskMemUni("dieforyou1217.OpenGate");
                try
                {
                    PropVariant Value = new() { VariantType = 31, Pointer = StringPointer };
                    int SetResult = Store.SetValue(ref Key, ref Value);
                    int CommitResult = SetResult == 0 ? Store.Commit() : -1;
                    if (SetResult != 0 || CommitResult != 0)
                    {
                        if (!AppUserModelIDFailureLogged)
                        {
                            AppUserModelIDFailureLogged = true;
                            Activity.App.Warning(
                                "Setting taskbar identity failed. Set=0x"
                                    + SetResult.ToString("X8", CultureInfo.InvariantCulture)
                                    + " Commit=0x"
                                    + CommitResult.ToString("X8", CultureInfo.InvariantCulture)
                                    + "."
                            );
                        }
                        return false;
                    }
                    return true;
                }
                finally
                {
                    Marshal.FreeCoTaskMem(StringPointer);
                    // Best-effort release of the property-store
                    // reference. Source-generated COM proxies cannot be
                    // released via Marshal.ReleaseComObject
                    // (SYSLIB1099), so this is guarded; the
                    // attempted-once bound in SetAppUserModelID keeps
                    // any residual reference to at most one per process
                    // instead of one per fullscreen entry.

#pragma warning disable SYSLIB1099
                    try
                    {
                        _ = Marshal.ReleaseComObject(Store);
                    }
                    catch (Exception) { }
#pragma warning restore SYSLIB1099
                }
            }
            catch (COMException ComException)
            {
                if (!AppUserModelIDFailureLogged)
                {
                    AppUserModelIDFailureLogged = true;
                    Activity.App.Warning(
                        "Setting taskbar identity failed. Error=0x"
                            + ComException.HResult.ToString("X8", CultureInfo.InvariantCulture)
                            + "."
                    );
                }
                return false;
            }
            catch (Exception)
            {
                return false;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct PropertyKey
        {
            public Guid FormatID;
            public uint PropertyID;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct PropVariant
        {
            public ushort VariantType;
            public ushort Reserved1;
            public ushort Reserved2;
            public ushort Reserved3;
            public nint Pointer;
        }

        [GeneratedComInterface]
        [Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99")]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        internal partial interface IPropertyStoreProxy
        {
            [PreserveSig]
            int GetCount(out uint Count);

            [PreserveSig]
            int GetAt(uint Index, out PropertyKey Key);

            [PreserveSig]
            int GetValue(ref PropertyKey Key, out PropVariant Value);

            [PreserveSig]
            int SetValue(ref PropertyKey Key, ref PropVariant Value);

            [PreserveSig]
            int Commit();
        }

        [LibraryImport("shell32.dll", SetLastError = true)]
        private static partial int SHGetPropertyStoreForWindow(
            nint Window,
            ref Guid InterfaceID,
            out IPropertyStoreProxy? PropertyStore
        );

        [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW", SetLastError = true)]
        private static partial nint GetModuleHandle(nint ModuleName);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GetConsoleWindow();

        [LibraryImport("user32.dll", EntryPoint = "LoadImageW", SetLastError = true)]
        private static partial nint LoadImageW(
            nint Instance,
            nint ResourceName,
            uint Type,
            int Width,
            int Height,
            uint Flags
        );

        [LibraryImport("user32.dll", EntryPoint = "SendMessageW", SetLastError = true)]
        private static partial nint SendMessageW(nint Window, uint Message, nint WParam, nint LParam);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GetStdHandle(int StandardHandle);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetConsoleMode(nint ConsoleHandle, out uint ConsoleMode);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetConsoleMode(nint ConsoleHandle, uint ConsoleMode);

        internal static void ExitFullscreen()
        {
            ReleaseMouse();
            try
            {
                Console.Write("\u001b[?1049l");
            }
            catch (Exception) { }
        }

        internal static int SafeWindowTop()
        {
            try
            {
                return OperatingSystem.IsWindows() ? Console.WindowTop : 0;
            }
            catch (Exception)
            {
                return 0;
            }
        }

        internal static void ResetScroll()
        {
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    Console.WindowTop = 0;
                    Console.SetWindowPosition(0, 0);
                }
            }
            catch (Exception) { }
            try
            {
                Console.SetCursorPosition(0, 0);
            }
            catch (Exception) { }
        }


        internal static void ApplyAttributes(int Row, int Column, int Count, ConsoleColor Foreground)
        {
            nint StdHandle = GetStdHandle(-11);
            if (StdHandle == 0 || StdHandle == new IntPtr(-1) || Count <= 0)
            {
                return;
            }
            ushort[] Attributes = new ushort[Count];
            Array.Fill(Attributes, (ushort)Foreground);
            _ = WriteConsoleOutputAttribute(
                StdHandle,
                Attributes,
                (uint)Count,
                new COORD { X = (short)Column, Y = (short)Row },
                out _
            );
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct COORD
        {
            public short X;
            public short Y;
        }

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool WriteConsoleOutputAttribute(
            nint ConsoleOutput,
            ushort[] Buffer,
            uint Length,
            COORD ReadCoordinate,
            out uint AttributesWritten
        );

        internal static void WriteStatus(string StatusText, ConsoleColor StatusColor)
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = StatusColor;
            Console.WriteLine(StatusText);
            Console.ForegroundColor = ForegroundColor;
            Console.WriteLine();
        }

        internal static void WriteHint()
        {
            // In short windows the hint line is the first chrome to give
            // up its row so the banner art and requested spacings fit.

            if (SafeWindowHeight() < 32)
            {
                return;
            }
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("Use ");
            Console.ForegroundColor = ConsoleColor.White;
            Console.Write("Up");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(" / ");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.Write("Down");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(" arrows and ");
            Console.ForegroundColor = ConsoleColor.DarkYellow;
            Console.Write("Enter");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.WriteLine(" to select.");
            if (SafeWindowHeight() >= 34)
            {
                Console.WriteLine();
            }
            Console.ForegroundColor = ForegroundColor;
        }

        internal static void WriteVersionLine(Status ServerStatus, Status TunnelStatus)
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("Version: ");
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write(GetVersionText());
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(" | ");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("Type: ");
            Console.ForegroundColor = GetBuildTypeColor();
            Console.Write(GetBuildType());
            Console.ForegroundColor = ForegroundColor;
            Console.WriteLine();
            Console.WriteLine();
            WriteStatusLine("Server Status", ServerStatus);
            WriteStatusLine("Tunnel Status", TunnelStatus);
            WriteOwnerSecretLine();
            string? DiagnosticsText = Diagnostics.StatusLine();
            if (!string.IsNullOrWhiteSpace(DiagnosticsText))
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write("Diagnostics: ");
                Console.ForegroundColor = DiagnosticsText.StartsWith("Last failure", StringComparison.Ordinal)
                    ? ConsoleColor.Yellow
                    : ConsoleColor.DarkGray;
                Console.WriteLine(
                    TruncateFooterLine(
                        DiagnosticsText,
                        Math.Max(10, SafeWindowWidth() - "Diagnostics: ".Length)
                    )
                );
                Console.ForegroundColor = ForegroundColor;
            }
        }

        private static void WriteOwnerSecretLine()
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.WriteLine();
            OwnerSecretRow = Console.CursorTop;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("Owner Secret: ");
            string? Secret = Service.OwnerSecretDisplay();
            if (Secret != null)
            {
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.WriteLine(Secret);
            }
            else
            {
                Console.WriteLine(
                    Service.HasPersistedOwnerSecret
                        ? "(previous session)"
                        : "(not set yet)"
                );
            }
            Console.ForegroundColor = ForegroundColor;
        }

        // Keep footer lines within the console width without splitting
        // the trailing correlation reference of a diagnostics entry.

        private static string TruncateFooterLine(string Text, int MaxLength)
        {
            if (Text.Length <= MaxLength)
            {
                return Text;
            }
            const string RefMarker = " (ref ";
            int RefIndex = Text.LastIndexOf(RefMarker, StringComparison.Ordinal);
            if (RefIndex > 0)
            {
                string Suffix = Text[RefIndex..];
                int HeadLength = Math.Max(0, MaxLength - Suffix.Length - 1);
                string Head = Text[..HeadLength];
                int LastSpace = Head.LastIndexOf(' ');
                if (LastSpace > 0)
                {
                    Head = Head[..LastSpace];
                }
                return Head.TrimEnd() + "…" + Suffix;
            }
            string PlainHead = Text[..Math.Max(0, MaxLength - 1)];
            int PlainLastSpace = PlainHead.LastIndexOf(' ');
            if (PlainLastSpace > 0)
            {
                PlainHead = PlainHead[..PlainLastSpace];
            }
            return PlainHead.TrimEnd() + "…";
        }

        private static void WriteStatusLine(string StatusLabel, Status Part)
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(StatusLabel);
            Console.Write(": ");
            WriteStatusPart(Part);
            Console.ForegroundColor = ForegroundColor;
            Console.WriteLine();
        }

        private static void WriteStatusPart(Status Part)
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = Part.Color;
            Console.Write(Part.Label);
            if (!string.IsNullOrWhiteSpace(Part.Detail))
            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(" (");
                if (!string.IsNullOrWhiteSpace(Part.DetailLabel))
                {
                    Console.Write(Part.DetailLabel);
                    Console.Write(' ');
                }
                Console.ForegroundColor = ConsoleColor.Cyan;
                Console.Write(Part.Detail);
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Console.Write(')');
            }
            Console.ForegroundColor = ForegroundColor;
        }

        internal static void WriteCredits()
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            if (SafeWindowHeight() >= 30)
            {
                Console.WriteLine();
            }
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write("GitHub Repository: ");
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write("https://github.com/dieforyou1217/Open-Gate");
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Console.Write(" | Guns.lol: ");
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("https://guns.lol/dieforyou1217");
            Console.ForegroundColor = ForegroundColor;
        }

        internal static string GetVersionText()
        {
            string? Text = Assembly
                .GetExecutingAssembly()
                .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
                ?.InformationalVersion;
            if (string.IsNullOrWhiteSpace(Text))
            {
                return "Unknown";
            }
            int Num = Text.IndexOf('+');
            return Num < 0 ? Text : Text[..Num];
        }

        private static string GetBuildType()
        {
#if DEBUG
            return "Debug";
#else
            return "Release";
#endif
        }

        private static ConsoleColor GetBuildTypeColor()
        {
            return ConsoleColor.Green;
        }
    }
}
