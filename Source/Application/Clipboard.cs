using System.Runtime.InteropServices;

namespace OpenGate
{
    internal static partial class Clipboard
    {
        private const uint UnicodeTextFormat = 13;
        private const uint GlobalMoveable = 0x0002;

        internal static bool TryCopy(string? Text)
        {
            // The clipboard can be momentarily locked by another process;
            // retry briefly instead of failing the copy outright.
            for (int Attempt = 1; Attempt <= 5; Attempt++)
            {
                if (TryCopyOnce(Text))
                {
                    return true;
                }
                if (Attempt < 5)
                {
                    Thread.Sleep(100);
                }
            }
            return false;
        }

        private static bool TryCopyOnce(string? Text)
        {
            if (string.IsNullOrEmpty(Text) || !OpenClipboard(0))
            {
                return false;
            }
            try
            {
                if (!EmptyClipboard())
                {
                    return false;
                }
                nuint ByteCount = (nuint)((Text.Length + 1) * 2);
                nint Memory = GlobalAlloc(GlobalMoveable, ByteCount);
                if (Memory == 0)
                {
                    return false;
                }
                nint Locked = GlobalLock(Memory);
                if (Locked == 0)
                {
                    _ = GlobalFree(Memory);
                    return false;
                }
                try
                {
                    Marshal.Copy(Text.ToCharArray(), 0, Locked, Text.Length);
                    Marshal.WriteInt16(Locked + Text.Length * 2, 0);
                }
                finally
                {
                    _ = GlobalUnlock(Memory);
                }
                nint Result = SetClipboardData(UnicodeTextFormat, Memory);
                if (Result == 0)
                {
                    _ = GlobalFree(Memory);
                    return false;
                }
                return true;
            }
            finally
            {
                _ = CloseClipboard();
            }
        }

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool OpenClipboard(nint WindowHandle);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseClipboard();

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool EmptyClipboard();

        [LibraryImport("user32.dll", SetLastError = true)]
        private static partial nint SetClipboardData(uint Format, nint Memory);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GlobalAlloc(uint Flags, nuint ByteCount);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GlobalLock(nint Memory);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GlobalUnlock(nint Memory);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GlobalFree(nint Memory);
    }
}
