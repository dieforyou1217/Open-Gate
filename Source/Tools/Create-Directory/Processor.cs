using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.CreateDirectory

{
    internal static class Processor

    {
        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            CreateDirectoryPermissionSettings Permissions =
                Settings.CreateDirectory
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );
            ResolvedPath = Path.TrimEndingDirectorySeparator(ResolvedPath);

            if (File.Exists(ResolvedPath))

            {
                throw new InvalidOperationException(
                    $"A file already exists at: {ResolvedPath}"
                );
            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileNameAllowed(ResolvedPath);
            }

            bool Existed = Directory.Exists(ResolvedPath);
            string ParentPath = Path.GetDirectoryName(ResolvedPath) ?? string.Empty;
            bool ParentMissing = ParentPath.Length > 0 && !Directory.Exists(ParentPath);

            if (!Existed && ParentMissing && !Request.CreateParents)

            {
                throw new InvalidOperationException(
                    $"Parent directory does not exist: {ParentPath}. Set CreateParents to true to create it."
                );
            }

            if (!Existed && ParentMissing && !Permissions.AllowParentCreation)

            {
                throw new InvalidOperationException(
                    "Creating parent directories is disabled by local permissions."
                );
            }

            Result Result = new()
            {
                Path = ResolvedPath,
                ExistedBefore = Existed,
                DryRun = Request.DryRun,
                Committed = !Request.DryRun,
                CreatedParents = !Existed && ParentMissing,
            };

            if (Request.DryRun)

            {
                Result.Status = Existed ? "AlreadyExists" : "Preview";
                Result.Created = false;
                Result.Content = Existed
                    ? "Preview: directory already exists: " + ResolvedPath + "."
                    : "Preview: would create " + ResolvedPath + ".";
            }
            else if (Existed)

            {
                Result.Status = "AlreadyExists";
                Result.Content = "Directory already exists: " + ResolvedPath + ".";
            }
            else

            {
                _ = Directory.CreateDirectory(ResolvedPath);

                if (!Directory.Exists(ResolvedPath))

                {
                    throw new InvalidOperationException(
                        "The directory could not be created: " + ResolvedPath + "."
                    );
                }

                Result.Status = "Created";
                Result.Created = true;
                Result.Content = "Created directory " + ResolvedPath + ".";
            }

            if (Request.IncludeMetadata && Directory.Exists(ResolvedPath))

            {
                Result.CreatedUTC = Directory
                    .GetCreationTimeUtc(ResolvedPath)
                    .ToString("O", System.Globalization.CultureInfo.InvariantCulture);
                Result.LastModifiedUTC = Directory
                    .GetLastWriteTimeUtc(ResolvedPath)
                    .ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            }

            return Result;
        }

    }

}
