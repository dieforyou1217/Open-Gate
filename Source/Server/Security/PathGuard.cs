namespace OpenGate.Server.Security
{
    internal static class PathGuard
    {
        internal static string ResolveAndValidatePath(string InputPath)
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
            return Path.IsPathRooted(InputPath)
                ? Path.GetFullPath(InputPath)
                : Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, InputPath));
        }

        internal static FileStream OpenReadStream(string CandidatePath)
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
            return new FileStream(
                CandidatePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                4096,
                FileOptions.SequentialScan
            );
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
    }
}
