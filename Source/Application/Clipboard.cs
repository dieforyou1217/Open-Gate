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
            // retry briefly instead of failing the copy outright. Never
            // throws: callers (menu secret copy, server/tunnel start
            // flows) treat failure as a logged false, not a crash.

            try
            {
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
            catch (Exception)
            {
                return false;
            }
        }

        private static bool TryCopyOnce(string? Text)
        {
            if (string.IsNullOrEmpty(Text))
            {
                return false;
            }
            nint Memory = 0;
            bool OwnershipTransferred = false;
            bool MemoryFreed = false;
            try
            {
                // Allocate and fill BEFORE touching the clipboard, so an
                // allocation/lock/copy failure leaves the user's
                // existing clipboard contents intact.

                nuint ByteCount = (nuint)((Text.Length + 1) * 2);
                Memory = GlobalAlloc(GlobalMoveable, ByteCount);
                if (Memory == 0)
                {
                    MemoryFreed = true;
                    return false;
                }
                nint Locked = GlobalLock(Memory);
                if (Locked == 0)
                {
                    _ = GlobalFree(Memory);
                    MemoryFreed = true;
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
                if (!OpenClipboard(0))
                {
                    _ = GlobalFree(Memory);
                    MemoryFreed = true;
                    return false;
                }
                try
                {
                    if (!EmptyClipboard())
                    {
                        _ = GlobalFree(Memory);
                        MemoryFreed = true;
                        return false;
                    }
                    nint Result = SetClipboardData(UnicodeTextFormat, Memory);
                    if (Result == 0)
                    {
                        _ = GlobalFree(Memory);
                        MemoryFreed = true;
                        return false;
                    }
                    // The clipboard now owns the memory.

                    OwnershipTransferred = true;
                    return true;
                }
                finally
                {
                    _ = CloseClipboard();
                }
            }
            catch (Exception)
            {
                if (!OwnershipTransferred && !MemoryFreed && Memory != 0)
                {
                    try
                    {
                        _ = GlobalFree(Memory);
                    }
                    catch (Exception) { }
                }
                return false;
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
