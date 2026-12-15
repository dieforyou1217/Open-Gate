using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.RunCommand

{
    internal static partial class Processor

    {
        private const int AbsoluteMaxCommandLineLength = 32767;
        private const int AbsoluteMaxArguments = 1000;
        private const int AbsoluteMaxTimeoutSeconds = 600;
        private const int AbsoluteMaxOutputCharacters = 8_000_000;

        private static readonly string[] SupportedShells =
        [
            "Auto",
            "Cmd",
            "PowerShell",
            "Pwsh",
            "Direct",
        ];

        internal sealed class CommandException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class Plan

        {
            internal required string Shell { get; init; }
            internal required string ExecutablePath { get; init; }
            internal required List<string> Arguments { get; init; }
            internal required string WorkingDirectory { get; init; }
            internal required string StandardInput { get; init; }
            internal required Dictionary<string, string?> Environment { get; init; }
            internal required int TimeoutSeconds { get; init; }
            internal required int MaxOutputCharacters { get; init; }
            internal required string PlanHash { get; init; }
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            RunCommandPermissionSettings Permissions =
                Settings.RunCommand
                ?? throw new CommandException(
                    "AccessDenied",
                    "Local configuration is invalid. Run-Command refused the request."
                );
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();

            if (!Permissions.AllowExecution)

            {
                throw new CommandException(
                    "AccessDenied",
                    "Command execution is disabled by local permissions."
                );
            }

            Plan CommandPlan = BuildPlan(Request, Permissions, Limits);
            Result Result = new()
            {
                Status = Request.DryRun ? "Preview" : "Completed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                Shell = CommandPlan.Shell,
                ExecutablePath = CommandPlan.ExecutablePath,
                Arguments = [.. CommandPlan.Arguments],
                WorkingDirectory = CommandPlan.WorkingDirectory,
            };

            if (Request.DryRun)

            {
                try

                {
                    Result.PreviewToken = TokenGuard.MintPreview(
                        CommandPlan.WorkingDirectory,
                        CommandPlan.ExecutablePath.ToLowerInvariant(),
                        CommandPlan.PlanHash,
                        CommandPlan.PlanHash,
                        "RunCommand",
                        CommandPlan.PlanHash
                    );
                }
                catch (Exception)

                {
                    Result.PreviewToken = null;
                }

                Result.Content =
                    "Preview: would run "
                    + CommandPlan.Shell
                    + " command in "
                    + CommandPlan.WorkingDirectory
                    + ".";

                return Result;
            }

            if (!string.IsNullOrEmpty(Request.PreviewToken))

            {
                (string Category, string Message)? PreviewError = TokenGuard.VerifyPreview(
                    Request.PreviewToken,
                    CommandPlan.WorkingDirectory,
                    CommandPlan.ExecutablePath.ToLowerInvariant(),
                    CommandPlan.PlanHash,
                    CommandPlan.PlanHash,
                    "RunCommand",
                    CommandPlan.PlanHash,
                    Consume: true
                );

                if (PreviewError != null)

                {
                    throw new CommandException(PreviewError.Value.Category, PreviewError.Value.Message);
                }
            }

            (
                int ExitCode,
                bool TimedOut,
                string StandardOutput,
                string StandardError,
                long OutputCharacters,
                bool Truncated,
                long DurationMilliseconds
            ) = RunProcess(CommandPlan);

            Result.ExitCode = ExitCode;
            Result.TimedOut = TimedOut;
            Result.StandardOutput = StandardOutput;
            Result.StandardError = StandardError;
            Result.OutputCharacters = OutputCharacters;
            Result.Truncated = Truncated;
            Result.DurationMilliseconds = DurationMilliseconds;

            if (TimedOut)

            {
                Result.ExitCode = null;
                Result.Content =
                    "Command stopped after the "
                    + CommandPlan.TimeoutSeconds
                    + " second timeout; the process tree was terminated.";
            }
            else

            {
                Result.Content =
                    "Command exited with code " + ExitCode + " after " + DurationMilliseconds + " ms.";
            }

            return Result;
        }

        private static Plan BuildPlan(Request Request, RunCommandPermissionSettings Permissions, LimitSettings Limits)

        {
            string Shell = NormalizeEnumValue(
                Request.Shell,
                "Auto",
                SupportedShells,
                "Shell must be one of: Auto, Cmd, PowerShell, Pwsh, Direct."
            );

            if (Shell != "Direct" && !Permissions.AllowShell)

            {
                throw new CommandException(
                    "AccessDenied",
                    "Shell execution is disabled by local permissions; use Shell = Direct with Executable and Arguments."
                );
            }

            string CommandLine = Request.CommandLine ?? string.Empty;

            if (Shell != "Direct")

            {
                if (string.IsNullOrWhiteSpace(CommandLine))

                {
                    throw new CommandException(
                        "InvalidParameters",
                        "CommandLine is required unless Shell is Direct."
                    );
                }

                if (CommandLine.Length > AbsoluteMaxCommandLineLength)

                {
                    throw new CommandException(
                        "InvalidParameters",
                        $"CommandLine exceeds the maximum length of {AbsoluteMaxCommandLineLength} characters."
                    );
                }

                if (CommandLine.Contains('\0'))

                {
                    throw new CommandException(
                        "InvalidParameters",
                        "CommandLine must not contain null characters."
                    );
                }
            }
            else if (string.IsNullOrWhiteSpace(Request.Executable))

            {
                throw new CommandException(
                    "InvalidParameters",
                    "Direct shell requires Executable."
                );
            }

            if (Request.Arguments != null && Request.Arguments.Count > AbsoluteMaxArguments)

            {
                throw new CommandException(
                    "InvalidParameters",
                    $"Arguments contains more than the maximum of {AbsoluteMaxArguments} entries."
                );
            }

            if (Shell != "Direct" && Request.Arguments is { Count: > 0 })

            {
                throw new CommandException(
                    "InvalidParameters",
                    "Arguments is only supported with Shell = Direct; put everything else in CommandLine."
                );
            }

            if (Shell == "Direct" && !string.IsNullOrWhiteSpace(CommandLine))

            {
                throw new CommandException(
                    "InvalidParameters",
                    "CommandLine is not supported with Shell = Direct; use Executable and Arguments."
                );
            }

            int TimeoutSeconds = Request.TimeoutSeconds ?? Limits.DefaultCommandTimeoutSeconds;

            if (TimeoutSeconds is < 1 or > AbsoluteMaxTimeoutSeconds)

            {
                throw new CommandException(
                    "InvalidParameters",
                    $"TimeoutSeconds must be between 1 and {AbsoluteMaxTimeoutSeconds}."
                );
            }

            int MaxOutputCharacters =
                Request.MaxOutputCharacters ?? Limits.DefaultCommandMaxOutputCharacters;

            if (MaxOutputCharacters is < 1 or > AbsoluteMaxOutputCharacters)

            {
                throw new CommandException(
                    "InvalidParameters",
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );
            }

            string WorkingDirectory = string.IsNullOrWhiteSpace(Request.WorkingDirectory)
                ? Environment.CurrentDirectory
                : Request.WorkingDirectory;
            string ResolvedWorkingDirectory = PathGuard.ResolveAndValidatePath(
                WorkingDirectory,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (!Directory.Exists(ResolvedWorkingDirectory))

            {
                throw new CommandException(
                    "InvalidParameters",
                    $"Working directory does not exist: {ResolvedWorkingDirectory}"
                );
            }

            if (Permissions.BlockSensitiveFiles)

            {
                PolicyGuard.EnsureFileNameAllowed(ResolvedWorkingDirectory);
            }

            string ExecutablePath;
            List<string> Arguments;

            if (Shell == "Direct")

            {
                ExecutablePath = ResolveExecutable(Request.Executable!)
                    ?? throw new CommandException(
                        "InvalidParameters",
                        $"Executable was not found: {Request.Executable}"
                    );
                Arguments = Request.Arguments != null ? [.. Request.Arguments] : [];
            }
            else

            {
                (Shell, ExecutablePath) = ResolveShell(Shell);
                Arguments = Shell switch

                {
                    "Cmd" => ["/d", "/s", "/c", CommandLine],
                    _ =>
                    [
                        "-NoProfile",
                        "-NonInteractive",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        CommandLine,
                    ],
                };
            }

            string StandardInput = Request.StandardInput ?? string.Empty;
            Dictionary<string, string?> EnvironmentOverrides = Request.Environment ?? [];

            if (EnvironmentOverrides.Count > 256)

            {
                throw new CommandException(
                    "InvalidParameters",
                    "Environment contains more than the maximum of 256 entries."
                );
            }

            foreach (KeyValuePair<string, string?> Entry in EnvironmentOverrides)

            {
                if (
                    string.IsNullOrWhiteSpace(Entry.Key)
                    || Entry.Key.Contains('=')
                    || Entry.Key.Contains('\0')
                )

                {
                    throw new CommandException(
                        "InvalidParameters",
                        "Environment variable names must be non-empty and must not contain '=' or null characters."
                    );
                }

                if (Entry.Value != null && Entry.Value.Contains('\0'))

                {
                    throw new CommandException(
                        "InvalidParameters",
                        "Environment variable values must not contain null characters."
                    );
                }
            }

            string PlanHash = ComputePlanHash(
                Shell,
                ExecutablePath,
                Arguments,
                ResolvedWorkingDirectory,
                StandardInput,
                TimeoutSeconds,
                EnvironmentOverrides
            );

            return new Plan
            {
                Shell = Shell,
                ExecutablePath = ExecutablePath,
                Arguments = Arguments,
                WorkingDirectory = ResolvedWorkingDirectory,
                StandardInput = StandardInput,
                Environment = EnvironmentOverrides,
                TimeoutSeconds = TimeoutSeconds,
                MaxOutputCharacters = MaxOutputCharacters,
                PlanHash = PlanHash,
            };
        }

        private static (string Name, string ExecutablePath) ResolveShell(string Requested)

        {
            if (Requested == "Cmd")

            {
                return (
                    "Cmd",
                    FindOnPath("cmd.exe")
                        ?? Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.System),
                            "cmd.exe"
                        )
                );
            }

            if (Requested == "PowerShell")

            {
                return (
                    "PowerShell",
                    FindOnPath("powershell.exe")
                        ?? Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.System),
                            "WindowsPowerShell",
                            "v1.0",
                            "powershell.exe"
                        )
                );
            }

            if (Requested == "Pwsh")

            {
                return (
                    "Pwsh",
                    FindOnPath("pwsh.exe")
                        ?? throw new CommandException(
                            "InvalidParameters",
                            "PowerShell 7 (pwsh.exe) was not found on PATH."
                        )
                );
            }

            string? Pwsh = FindOnPath("pwsh.exe");

            if (Pwsh != null)

            {
                return ("Pwsh", Pwsh);
            }

            string? PowerShell = FindOnPath("powershell.exe");

            return PowerShell != null
                ? ("PowerShell", PowerShell)
                : (
                    "Cmd",
                    FindOnPath("cmd.exe")
                        ?? Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.System),
                            "cmd.exe"
                        )
                );
        }

        private static string? ResolveExecutable(string Name)

        {
            string Trimmed = Name.Trim();

            if (Trimmed.Length == 0)

            {
                return null;
            }

            if (
                Trimmed.Contains('\\')
                || Trimmed.Contains('/')
                || (Trimmed.Length > 1 && Trimmed[1] == ':')
            )

            {
                string FullPath;

                try

                {
                    FullPath = Path.GetFullPath(Trimmed);
                }
                catch (Exception Ex) when (Ex is ArgumentException or NotSupportedException or PathTooLongException)

                {
                    return null;
                }

                return File.Exists(FullPath) ? FullPath : null;
            }

            return FindOnPath(Trimmed)
                ?? (
                    Path.HasExtension(Trimmed) ? null : FindOnPath(Trimmed + ".exe")
                );
        }

        private static string? FindOnPath(string FileName)

        {
            string PathVariable = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;

            foreach (
                string DirectoryName in PathVariable.Split(
                    Path.PathSeparator,
                    StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
                )
            )

            {
                string Candidate;

                try

                {
                    Candidate = Path.Combine(DirectoryName, FileName);
                }
                catch (ArgumentException)

                {
                    continue;
                }

                if (File.Exists(Candidate))

                {
                    return Candidate;
                }
            }

            return null;
        }

        private static string ComputePlanHash(
            string Shell,
            string ExecutablePath,
            List<string> Arguments,
            string WorkingDirectory,
            string StandardInput,
            int TimeoutSeconds,
            Dictionary<string, string?> Environment
        )

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(Shell);
            AppendField(ExecutablePath.ToLowerInvariant());

            foreach (string Argument in Arguments)

            {
                AppendField(Argument);
            }

            AppendField(WorkingDirectory.ToLowerInvariant());
            AppendField(StandardInput);
            AppendField(TimeoutSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));

            foreach (
                KeyValuePair<string, string?> Entry in Environment.OrderBy(
                    Pair => Pair.Key,
                    StringComparer.Ordinal
                )
            )

            {
                AppendField(Entry.Key);
                AppendField(Entry.Value ?? "\u0000remove");
            }

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        private static (
            int ExitCode,
            bool TimedOut,
            string StandardOutput,
            string StandardError,
            long OutputCharacters,
            bool Truncated,
            long DurationMilliseconds
        ) RunProcess(Plan CommandPlan)

        {
            ProcessStartInfo StartInfo = new()

            {
                FileName = CommandPlan.ExecutablePath,
                WorkingDirectory = CommandPlan.WorkingDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = new UTF8Encoding(false, false),
                StandardErrorEncoding = new UTF8Encoding(false, false),
            };

            foreach (string Argument in CommandPlan.Arguments)

            {
                StartInfo.ArgumentList.Add(Argument);
            }

            foreach (KeyValuePair<string, string?> Entry in CommandPlan.Environment)

            {
                if (Entry.Value == null)

                {
                    _ = StartInfo.Environment.Remove(Entry.Key);
                }
                else

                {
                    StartInfo.Environment[Entry.Key] = Entry.Value;
                }
            }

            using Process Child = new() { StartInfo = StartInfo };
            Stopwatch Clock = Stopwatch.StartNew();

            try

            {
                _ = Child.Start();
            }
            catch (Exception Ex) when (Ex is InvalidOperationException or System.ComponentModel.Win32Exception)

            {
                throw new CommandException(
                    "ProcessStartFailed",
                    "The command could not be started: " + Ex.Message
                );
            }

            nint JobHandle = AssignToKillOnCloseJob(Child);
            BoundedAccumulator StandardOutputCapture = new(CommandPlan.MaxOutputCharacters);
            BoundedAccumulator StandardErrorCapture = new(CommandPlan.MaxOutputCharacters);
            Task StandardOutputTask = CaptureStreamAsync(Child.StandardOutput, StandardOutputCapture);
            Task StandardErrorTask = CaptureStreamAsync(Child.StandardError, StandardErrorCapture);

            try

            {
                if (CommandPlan.StandardInput.Length > 0)

                {
                    Child.StandardInput.Write(CommandPlan.StandardInput);
                    Child.StandardInput.Flush();
                }

                Child.StandardInput.Close();
            }
            catch (Exception) { }

            bool TimedOut = !Child.WaitForExit(CommandPlan.TimeoutSeconds * 1000);

            if (TimedOut)

            {
                try

                {
                    Child.Kill(entireProcessTree: true);
                }
                catch (Exception) { }

                _ = Child.WaitForExit(5000);
            }

            try

            {
                _ = Task.WaitAll([StandardOutputTask, StandardErrorTask], TimeSpan.FromSeconds(10));
            }
            catch (Exception) { }

            Clock.Stop();
            int ExitCode;

            try

            {
                ExitCode = Child.ExitCode;
            }
            catch (Exception)

            {
                ExitCode = -1;
            }

            CloseJobHandle(JobHandle);
            (string StandardOutput, bool StandardOutputTruncated, long StandardOutputTotal) =
                StandardOutputCapture.Snapshot();
            (string StandardError, bool StandardErrorTruncated, long StandardErrorTotal) =
                StandardErrorCapture.Snapshot();

            return (
                ExitCode,
                TimedOut,
                StandardOutput,
                StandardError,
                StandardOutputTotal + StandardErrorTotal,
                StandardOutputTruncated || StandardErrorTruncated,
                Clock.ElapsedMilliseconds
            );
        }

        private static async Task CaptureStreamAsync(StreamReader Reader, BoundedAccumulator Capture)

        {
            char[] Buffer = new char[8192];

            while (true)

            {
                int Read;

                try

                {
                    Read = await Reader.ReadAsync(Buffer, 0, Buffer.Length);
                }
                catch (Exception) { break; }

                if (Read <= 0)

                {
                    break;
                }

                Capture.Append(new string(Buffer, 0, Read));
            }
        }

        private sealed class BoundedAccumulator

        {
            private readonly int HeadLimit;
            private readonly int TailLimit;
            private readonly StringBuilder Head = new();
            private readonly char[] TailBuffer;
            private readonly Lock SyncRoot = new();
            private int TailStart;
            private int TailCount;
            private long Total;

            internal BoundedAccumulator(int Limit)

            {
                HeadLimit = Limit / 2;
                TailLimit = Limit - HeadLimit;
                TailBuffer = new char[TailLimit];
            }

            internal void Append(string Text)

            {
                lock (SyncRoot)

                {
                    Total += Text.Length;
                    int Index = 0;
                    int HeadRoom = HeadLimit - Head.Length;

                    if (HeadRoom > 0)

                    {
                        int ToHead = Math.Min(HeadRoom, Text.Length);

                        _ = Head.Append(Text, 0, ToHead);
                        Index = ToHead;
                    }

                    if (TailLimit == 0)

                    {
                        return;
                    }

                    for (; Index < Text.Length; Index++)

                    {
                        TailBuffer[(TailStart + TailCount) % TailLimit] = Text[Index];

                        if (TailCount < TailLimit)

                        {
                            TailCount++;
                        }
                        else

                        {
                            TailStart = (TailStart + 1) % TailLimit;
                        }
                    }
                }
            }

            internal (string Text, bool Truncated, long Total) Snapshot()

            {
                lock (SyncRoot)

                {
                    string TailText;

                    if (TailCount < TailLimit)

                    {
                        TailText = new string(TailBuffer, 0, TailCount);
                    }
                    else

                    {
                        TailText =
                            new string(TailBuffer, TailStart, TailLimit - TailStart)
                            + new string(TailBuffer, 0, TailStart);
                    }

                    string HeadText = Head.ToString();
                    long Elided = Total - HeadText.Length - TailCount;

                    if (Elided <= 0)

                    {
                        return (HeadText + TailText, false, Total);
                    }

                    return (
                        HeadText
                            + "\n… ("
                            + Elided
                            + " characters elided) …\n"
                            + TailText,
                        true,
                        Total
                    );
                }
            }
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

            throw new CommandException("InvalidParameters", ErrorMessage);
        }

        private const uint JobObjectLimitKillOnJobClose = 0x00002000;
        private const int JobObjectExtendedLimitInformationClass = 9;

        [StructLayout(LayoutKind.Sequential)]
        private struct JobObjectBasicLimitInformation

        {
            public long PerProcessUserTimeQuota;
            public long PerJobUserTimeQuota;
            public uint LimitFlags;
            public nuint MinimumWorkingSetSize;
            public nuint MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public nuint Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobObjectIOCounters

        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobObjectExtendedLimitInformation

        {
            public JobObjectBasicLimitInformation BasicLimitInformation;
            public JobObjectIOCounters IOInfo;
            public nuint ProcessMemoryLimit;
            public nuint JobMemoryLimit;
            public nuint PeakProcessMemoryUsed;
            public nuint PeakJobMemoryUsed;
        }

        private static nint AssignToKillOnCloseJob(Process Child)

        {
            try

            {
                nint JobHandle = CreateJobObjectW(nint.Zero, null);

                if (JobHandle == 0)

                {
                    return 0;
                }

                JobObjectExtendedLimitInformation Information = new();
                Information.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
                bool Limited = SetInformationJobObject(
                    JobHandle,
                    JobObjectExtendedLimitInformationClass,
                    ref Information,
                    (uint)Marshal.SizeOf<JobObjectExtendedLimitInformation>()
                );
                bool Assigned =
                    Limited && AssignProcessToJobObject(JobHandle, Child.Handle);

                if (!Assigned)

                {
                    _ = CloseHandle(JobHandle);

                    return 0;
                }

                return JobHandle;
            }
            catch (Exception)

            {
                return 0;
            }
        }

        private static void CloseJobHandle(nint JobHandle)

        {
            if (JobHandle != 0)

            {
                _ = CloseHandle(JobHandle);
            }
        }

        [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        private static partial nint CreateJobObjectW(nint SecurityAttributes, string? Name);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetInformationJobObject(
            nint JobHandle,
            int JobObjectInfoClass,
            ref JobObjectExtendedLimitInformation JobObjectInfo,
            uint JobObjectInfoLength
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool AssignProcessToJobObject(nint JobHandle, nint ProcessHandle);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CloseHandle(nint ObjectHandle);

    }

}
