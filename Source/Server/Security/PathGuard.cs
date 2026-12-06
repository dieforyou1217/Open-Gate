using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenGate.Server.Security
{
    internal static partial class PathGuard
    {
        internal static string ResolveAndValidatePath(string InputPath, string WorkspaceRootPath)
        {
            if (string.IsNullOrWhiteSpace(InputPath))
            {
                throw new InvalidOperationException("Path is required.");
            }
            if (InputPath.Contains('\0'))
            {
                throw new InvalidOperationException("Path contains invalid characters.");
            }
            if (IsDevicePath(InputPath))
            {
                throw new InvalidOperationException("Device paths are not allowed.");
            }
            if (HasAlternateDataStreamSyntax(InputPath))
            {
                throw new InvalidOperationException("Alternate data streams are not allowed.");
            }
            string Text =
                Path.IsPathRooted(InputPath)
                    ? Path.GetFullPath(InputPath)
                    : Path.GetFullPath(Path.Combine(WorkspaceRootPath, InputPath))
            ;
            string FullPath = Path.GetFullPath(WorkspaceRootPath);
            EnsureInsideWorkspace(Text, FullPath);
            EnsureNoReparsePointInPath(Text, FullPath);
            string? PathRoot = Path.GetPathRoot(Text);
            return !string.IsNullOrWhiteSpace(PathRoot)
                && string.Equals(
                    Text.TrimEnd(
                        [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]
                    ),
                    PathRoot.TrimEnd(
                        [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]
                    ),
                    StringComparison.OrdinalIgnoreCase
                )
                ? throw new InvalidOperationException("Reading a drive or root path is not allowed.")
                : Text;
        }

        internal static FileStream OpenVerifiedReadStream(
            string CandidatePath,
            string WorkspaceRootPath
        )
        {
            if (Directory.Exists(CandidatePath))
            {
                throw new InvalidOperationException("Requested path is a directory, not a file.");
            }
            FileInfo FileInfo = new(CandidatePath);
            if (!FileInfo.Exists)
            {
                throw new FileNotFoundException("Requested file was not found.");
            }
            if ((FileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("Reparse points are not allowed.");
            }
            FileStream FileStream = new(
                CandidatePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                4096,
                FileOptions.SequentialScan
            );
            try
            {
                string Text = NormalizeFinalPath(GetFinalPathFromHandle(FileStream.SafeFileHandle));
                EnsureInsideWorkspace(Text, Path.GetFullPath(WorkspaceRootPath));
                FileInfo FileInfo2 = new(Text);
                return !FileInfo2.Exists || (FileInfo2.Attributes & FileAttributes.Directory) != 0
                    ? throw new InvalidOperationException("Resolved path is not a regular file.")
                    : (FileInfo2.Attributes & FileAttributes.ReparsePoint) != 0
                    ? throw new InvalidOperationException("Reparse points are not allowed.")
                    : FileStream;
            }
            catch
            {
                FileStream.Dispose();
                throw;
            }
        }

        internal static string NormalizeFinalPath(string FinalPath)
        {
            return FinalPath.StartsWith("\\\\?\\\\UNC\\", StringComparison.OrdinalIgnoreCase)
                ? "\\\\" + FinalPath[8..]
                : FinalPath.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase) ? FinalPath[4..] : FinalPath;
        }

        private static void EnsureInsideWorkspace(string CandidatePath, string WorkspaceRootPath)
        {
            string Text = Path.GetFullPath(CandidatePath)
                .TrimEnd([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]);
            string Text2 = Path.GetFullPath(WorkspaceRootPath)
                .TrimEnd([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]);
            string Value = Text2 + Path.DirectorySeparatorChar;
            if (
                !Text.StartsWith(Value, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(Text, Text2, StringComparison.OrdinalIgnoreCase)
            )
            {
                throw new InvalidOperationException("Path is outside the approved workspace.");
            }
        }

        private static void EnsureNoReparsePointInPath(string CandidatePath, string WorkspaceRootPath)
        {
            string FullPath = Path.GetFullPath(CandidatePath);
            string FullPath2 = Path.GetFullPath(WorkspaceRootPath);
            DirectoryInfo? DirectoryInfo = new(
                Path.GetDirectoryName(FullPath) ?? FullPath2
            );
            while (DirectoryInfo != null)
            {
                string Text = DirectoryInfo.FullName.TrimEnd(
                    [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]
                );
                string Text2 = FullPath2.TrimEnd(
                    [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]
                );
                if (Text.Length >= Text2.Length)
                {
                    if (
                        DirectoryInfo.Exists
                        && (DirectoryInfo.Attributes & FileAttributes.ReparsePoint) != 0
                    )
                    {
                        throw new InvalidOperationException(
                            "Reparse points are not allowed in the workspace path."
                        );
                    }
                    if (!string.Equals(Text, Text2, StringComparison.OrdinalIgnoreCase))
                    {
                        DirectoryInfo = DirectoryInfo.Parent;
                        continue;
                    }
                    break;
                }
                break;
            }
        }

        private static bool IsDevicePath(string InputPath)
        {
            return InputPath.StartsWith("\\\\.\\", StringComparison.Ordinal)
                || InputPath.StartsWith("\\\\?\\", StringComparison.Ordinal)
                || InputPath.StartsWith("//?/", StringComparison.Ordinal)
                || InputPath.StartsWith("//./", StringComparison.Ordinal);
        }

        private static bool HasAlternateDataStreamSyntax(string InputPath)
        {
            string Text = InputPath;
            if (Path.IsPathRooted(Text))
            {
                string Text2 = Path.GetPathRoot(Text) ?? string.Empty;
                if (Text.StartsWith(Text2, StringComparison.OrdinalIgnoreCase))
                {
                    Text = Text[Text2.Length..];
                }
            }
            return Text.Contains(':');
        }

        private static string GetFinalPathFromHandle(SafeFileHandle FileHandle)
        {
            int Num = 512;
            char[] Array;
            uint FinalPathNameByHandleW;
            while (true)
            {
                Array = new char[Num];
                FinalPathNameByHandleW = GetFinalPathNameByHandleW(
                    FileHandle,
                    Array,
                    (uint)Array.Length,
                    0u
                );
                if (FinalPathNameByHandleW == 0)
                {
                    throw new InvalidOperationException("Unable to verify the opened file path.");
                }
                if (FinalPathNameByHandleW < Array.Length)
                {
                    break;
                }
                Num *= 2;
            }
            return new string(Array, 0, (int)FinalPathNameByHandleW);
        }

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial uint GetFinalPathNameByHandleW(
            SafeFileHandle FileHandle,
            char[] Buffer,
            uint BufferLength,
            uint Flags
        );
    }
}
