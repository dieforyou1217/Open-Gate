using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.ManageProcess

{
    internal static partial class Processor

    {
        private const int AbsoluteMaxSessions = 16;
        private const int SessionOutputCapacity = 1_048_576;
        private const int AbsoluteMaxReadCharacters = 8_000_000;
        private const int AbsoluteMaxArguments = 1000;

        private static readonly string[] SupportedActions =
        [
            "Start",
            "List",
            "Read",
            "Write",
            "Stop",
            "Clean",
        ];

        private static readonly string[] SupportedShells =
        [
            "Auto",
            "Cmd",
            "PowerShell",
            "Pwsh",
            "Direct",
        ];

        internal sealed class ProcessException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class SessionOutput

        {
            private readonly StringBuilder Buffer = new();
            private readonly Lock SyncRoot = new();
            private long Total;
            private long ReadOffset;
            private bool Dropped;

            internal void Append(string Text)

            {
                lock (SyncRoot)

                {
                    _ = Buffer.Append(Text);
                    Total += Text.Length;
                    int Excess = Buffer.Length - SessionOutputCapacity;

                    if (Excess > 0)

                    {
                        _ = Buffer.Remove(0, Excess);
                        Dropped = true;
                    }
                }
            }

            internal (string Text, bool Truncated) Read(int Limit)

            {
                lock (SyncRoot)

                {
                    long AvailableStart = Total - Buffer.Length;
                    long Start = Math.Max(ReadOffset, AvailableStart);
                    int OffsetInBuffer = (int)(Start - AvailableStart);
                    string Available = Buffer.ToString(
                        OffsetInBuffer,
                        Buffer.Length - OffsetInBuffer
                    );
                    bool LimitHit = Available.Length > Limit;
                    string Text = LimitHit ? Available[..Limit] : Available;
                    ReadOffset = Start + Text.Length;

                    return (Text, Dropped || LimitHit);
                }
            }
        }

        private sealed class Session

        {
            internal required string ID { get; init; }
            internal required string Summary { get; init; }
            internal required string ExecutablePath { get; init; }
            internal required List<string> Arguments { get; init; }
            internal required string Shell { get; init; }
            internal required string WorkingDirectory { get; init; }
            internal required DateTime StartedUTC { get; init; }
            internal required Process Child { get; init; }
            internal required SessionOutput Output { get; init; }
            internal required SessionOutput Error { get; init; }
            internal nint JobHandle;
            internal int? ExitCode;
            internal bool Stopped;
        }

        private static readonly Dictionary<string, Session> Sessions = new(
            StringComparer.OrdinalIgnoreCase
        );
        private static readonly Lock SessionsLock = new();
        private static readonly Lock StartLock = new();

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            ManageProcessPermissionSettings Permissions =
                Settings.ManageProcess
                ?? throw new ProcessException(
                    "AccessDenied",
                    "Local configuration is invalid. Manage-Process refused the request."
                );
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();
            string Action = NormalizeEnumValue(
                Request.Action,
                "List",
                SupportedActions,
                "Action must be one of: Start, List, Read, Write, Stop."
            );

            return Action switch

            {
                "Start" => Start(Request, Settings, Permissions, Limits),
                "List" => List(Limits),
                "Read" => Read(Request, Limits),
                "Write" => Write(Request, Permissions),
                "Stop" => Stop(Request),
                "Clean" => Clean(),
                _ => throw new ProcessException("InvalidParameters", "Unsupported action."),
            };
        }

        private static Result Start(
            Request Request,
            ServerSettings Settings,
            ManageProcessPermissionSettings Permissions,
            LimitSettings Limits
        )

        {
            if (!Permissions.AllowStart)

            {
                throw new ProcessException(
                    "AccessDenied",
                    "Starting processes is disabled by local permissions."
                );
            }

            string Shell = NormalizeEnumValue(
                Request.Shell,
                "Auto",
                SupportedShells,
                "Shell must be one of: Auto, Cmd, PowerShell, Pwsh, Direct."
            );

            if (Shell != "Direct" && !Permissions.AllowShell)

            {
                throw new ProcessException(
                    "AccessDenied",
                    "Shell execution is disabled by local permissions; use Shell = Direct with Executable and Arguments."
                );
            }

            string CommandLine = Request.CommandLine ?? string.Empty;

            if (Shell != "Direct")

            {
                if (string.IsNullOrWhiteSpace(CommandLine))

                {
                    throw new ProcessException(
                        "InvalidParameters",
                        "CommandLine is required unless Shell is Direct."
                    );
                }

                if (CommandLine.Contains('\0'))

                {
                    throw new ProcessException(
                        "InvalidParameters",
                        "CommandLine must not contain null characters."
                    );
                }
            }
            else if (string.IsNullOrWhiteSpace(Request.Executable))

            {
                throw new ProcessException(
                    "InvalidParameters",
                    "Direct shell requires Executable."
                );
            }

            if (Request.Arguments != null && Request.Arguments.Count > AbsoluteMaxArguments)

            {
                throw new ProcessException(
                    "InvalidParameters",
                    $"Arguments contains more than the maximum of {AbsoluteMaxArguments} entries."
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
                throw new ProcessException(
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
                    ?? throw new ProcessException(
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

            string Summary = Shell + ": " + ExecutablePath;

            foreach (string Argument in Arguments)

            {
                Summary += " " + Argument;
            }

            if (Summary.Length > 200)

            {
                Summary = Summary[..200] + "…";
            }

            if (Request.DryRun)

            {
                return new Result
                {
                    Action = "Start",
                    Status = "Preview",
                    DryRun = true,
                    Shell = Shell,
                    ExecutablePath = ExecutablePath,
                    Arguments = [.. Arguments],
                    WorkingDirectory = ResolvedWorkingDirectory,
                    Content =
                        "Preview: would start a managed session for "
                        + Shell
                        + " in "
                        + ResolvedWorkingDirectory
                        + ".",
                };
            }

            ProcessStartInfo StartInfo = new()

            {
                FileName = ExecutablePath,
                WorkingDirectory = ResolvedWorkingDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = new UTF8Encoding(false, false),
                StandardErrorEncoding = new UTF8Encoding(false, false),
            };

            foreach (string Argument in Arguments)

            {
                StartInfo.ArgumentList.Add(Argument);
            }

            foreach (KeyValuePair<string, string?> Entry in Request.Environment ?? [])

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

            using (StartLock.EnterScope())

            {
                lock (SessionsLock)

                {
                    EnsureSessionCapacity(Limits.DefaultManagedMaxSessions);
                }

                SessionOutput Output = new();
                SessionOutput Error = new();
                Process Child = new() { StartInfo = StartInfo };

                try

                {
                    _ = Child.Start();
                }
                catch (Exception Ex)
                    when (Ex is InvalidOperationException or System.ComponentModel.Win32Exception)

                {
                    Child.Dispose();

                    throw new ProcessException(
                        "ProcessStartFailed",
                        "The process could not be started: " + Ex.Message
                    );
                }

                Session Entry = new()
                {
                    ID = Guid.NewGuid().ToString("N")[..8],
                    Summary = Summary,
                    ExecutablePath = ExecutablePath,
                    Arguments = Arguments,
                    Shell = Shell,
                    WorkingDirectory = ResolvedWorkingDirectory,
                    StartedUTC = DateTime.UtcNow,
                    Child = Child,
                    Output = Output,
                    Error = Error,
                };

                Entry.JobHandle = AssignToKillOnCloseJob(Child);

                lock (SessionsLock)

                {
                    Sessions[Entry.ID] = Entry;
                }

                _ = Task.Run(() => CaptureAsync(Child.StandardOutput, Output));
                _ = Task.Run(() => CaptureAsync(Child.StandardError, Error));

                if (!string.IsNullOrEmpty(Request.StandardInput))

                {
                    try

                    {
                        Child.StandardInput.Write(Request.StandardInput);
                        Child.StandardInput.Flush();
                    }
                    catch (Exception) { }
                }

                return new Result
                {
                    Action = "Start",
                    Status = "Running",
                    SessionID = Entry.ID,
                    ProcessID = Child.Id,
                    State = "Running",
                    Shell = Shell,
                    ExecutablePath = ExecutablePath,
                    Arguments = [.. Arguments],
                    WorkingDirectory = ResolvedWorkingDirectory,
                    StartedUTC = Entry.StartedUTC.ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    ),
                    DurationMilliseconds = 0,
                    Content = "Started managed session " + Entry.ID + " (PID " + Child.Id + ").",
                };
            }
        }

        private static Result List(LimitSettings Limits)

        {
            List<SessionInfo> Infos = [];

            lock (SessionsLock)

            {
                RefreshAll();

                foreach (Session Entry in Sessions.Values.OrderByDescending(Item => Item.StartedUTC))

                {
                    Infos.Add(BuildInfo(Entry));
                }
            }

            return new Result
            {
                Action = "List",
                Status = "Listed",
                Sessions = Infos,
                Content = Infos.Count == 0
                    ? "No managed sessions."
                    : "Listed " + Infos.Count + " managed session(s).",
            };
        }

        private static Result Read(Request Request, LimitSettings Limits)

        {
            int Limit = Request.MaxOutputCharacters ?? Limits.DefaultManagedReadCharacters;

            if (Limit is < 1 or > AbsoluteMaxReadCharacters)

            {
                throw new ProcessException(
                    "InvalidParameters",
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxReadCharacters}."
                );
            }

            lock (SessionsLock)

            {
                Session Entry = RequireSession(Request.SessionID);
                RefreshExit(Entry);
                (string OutputText, bool OutputTruncated) = Entry.Output.Read(Limit);
                (string ErrorText, bool ErrorTruncated) = Entry.Error.Read(Limit);

                return new Result
                {
                    Action = "Read",
                    Status = Entry.ExitCode.HasValue ? "Exited" : "Running",
                    SessionID = Entry.ID,
                    ProcessID = Entry.ExitCode.HasValue ? null : TryGetProcessID(Entry),
                    State = Entry.ExitCode.HasValue ? "Exited" : "Running",
                    ExitCode = Entry.ExitCode,
                    StandardOutput = OutputText,
                    StandardError = ErrorText,
                    OutputTruncated = OutputTruncated || ErrorTruncated,
                    DurationMilliseconds = (long)(DateTime.UtcNow - Entry.StartedUTC).TotalMilliseconds,
                    Content =
                        "Session "
                        + Entry.ID
                        + " ("
                        + (Entry.ExitCode.HasValue ? "Exited" : "Running")
                        + "): "
                        + (OutputText.Length + ErrorText.Length)
                        + " new characters.",
                };
            }
        }

        private static Result Write(Request Request, ManageProcessPermissionSettings Permissions)

        {
            if (!Permissions.AllowStandardInput)

            {
                throw new ProcessException(
                    "AccessDenied",
                    "Writing to a process's standard input is disabled by local permissions."
                );
            }

            if (Request.StandardInput == null)

            {
                throw new ProcessException(
                    "InvalidParameters",
                    "Write requires StandardInput."
                );
            }

            lock (SessionsLock)

            {
                Session Entry = RequireSession(Request.SessionID);
                RefreshExit(Entry);

                if (Entry.ExitCode.HasValue)

                {
                    throw new ProcessException(
                        "InvalidParameters",
                        $"Session {Entry.ID} has already exited; its standard input is closed."
                    );
                }

                try

                {
                    Entry.Child.StandardInput.Write(Request.StandardInput);
                    Entry.Child.StandardInput.Flush();
                }
                catch (Exception Ex) when (Ex is IOException or InvalidOperationException or ObjectDisposedException)

                {
                    throw new ProcessException(
                        "NativeOperationFailed",
                        "Standard input could not be written: " + Ex.Message
                    );
                }

                return new Result
                {
                    Action = "Write",
                    Status = "Written",
                    SessionID = Entry.ID,
                    State = "Running",
                    Content =
                        "Wrote "
                        + Request.StandardInput.Length
                        + " characters to session "
                        + Entry.ID
                        + " (input is not echoed back).",
                };
            }
        }

        private static Result Stop(Request Request)

        {
            lock (SessionsLock)

            {
                Session Entry = RequireSession(Request.SessionID);
                RefreshExit(Entry);

                if (Entry.ExitCode.HasValue)

                {
                    return new Result
                    {
                        Action = "Stop",
                        Status = "Exited",
                        SessionID = Entry.ID,
                        State = "Exited",
                        ExitCode = Entry.ExitCode,
                        Content = "Session " + Entry.ID + " had already exited; nothing was stopped.",
                    };
                }

                try

                {
                    Entry.Child.Kill(entireProcessTree: true);
                }
                catch (Exception) { }

                _ = Entry.Child.WaitForExit(5000);
                Entry.Stopped = true;
                RefreshExit(Entry);

                return new Result
                {
                    Action = "Stop",
                    Status = "Stopped",
                    SessionID = Entry.ID,
                    State = Entry.ExitCode.HasValue ? "Exited" : "Running",
                    ExitCode = Entry.ExitCode,
                    Content = "Stopped session " + Entry.ID + " and its process tree.",
                };
            }
        }

        private static Session RequireSession(string? SessionID)

        {
            if (string.IsNullOrWhiteSpace(SessionID) || !Sessions.TryGetValue(SessionID.Trim(), out Session? Entry))

            {
                throw new ProcessException(
                    "InvalidParameters",
                    "A known SessionID is required for this action; call List to see the sessions."
                );
            }

            return Entry;
        }

        private static Result Clean()

        {
            lock (SessionsLock)

            {
                RefreshAll();
                List<string> Removed = [.. Sessions.Values
                    .Where(Entry => Entry.ExitCode.HasValue)
                    .Select(Entry => Entry.ID)];

                foreach (string ID in Removed)

                {
                    _ = Sessions.Remove(ID);
                }

                return new Result
                {
                    Action = "Clean",
                    Status = "Cleaned",
                    Sessions = [.. Sessions.Values
                        .OrderByDescending(Entry => Entry.StartedUTC)
                        .Select(BuildInfo)],
                    Content = Removed.Count == 0
                        ? "No exited sessions to remove."
                        : "Removed " + Removed.Count + " exited session(s) and their buffered output.",
                };
            }
        }

        private static void EnsureSessionCapacity(int MaxSessions)

        {
            int Cap = Math.Clamp(MaxSessions, 1, AbsoluteMaxSessions);

            if (Sessions.Count < Cap)

            {
                return;
            }

            List<Session> Exited = [.. Sessions.Values
                .Where(Entry => { RefreshExit(Entry); return Entry.ExitCode.HasValue; })
                .OrderBy(Entry => Entry.StartedUTC)];

            foreach (Session Entry in Exited)

            {
                if (Sessions.Count < Cap)

                {
                    break;
                }

                _ = Sessions.Remove(Entry.ID);
            }

            if (Sessions.Count >= Cap)

            {
                throw new ProcessException(
                    "InvalidParameters",
                    $"The managed session limit ({Cap}) is reached; stop a running session before starting another."
                );
            }
        }

        private static void RefreshAll()

        {
            foreach (Session Entry in Sessions.Values)

            {
                RefreshExit(Entry);
            }
        }

        private static void RefreshExit(Session Entry)

        {
            if (Entry.ExitCode.HasValue)

            {
                return;
            }

            try

            {
                if (Entry.Child.HasExited)

                {
                    Entry.ExitCode = Entry.Child.ExitCode;
                }
            }
            catch (Exception) { }
        }

        private static int? TryGetProcessID(Session Entry)

        {
            try

            {
                return Entry.Child.Id;
            }
            catch (Exception)

            {
                return null;
            }
        }

        private static SessionInfo BuildInfo(Session Entry)

        {
            return new SessionInfo
            {
                SessionID = Entry.ID,
                State = Entry.ExitCode.HasValue ? "Exited" : "Running",
                ProcessID = Entry.ExitCode.HasValue ? null : TryGetProcessID(Entry),
                ExitCode = Entry.ExitCode,
                Command = Entry.Summary,
                StartedUTC = Entry.StartedUTC.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                ),
                DurationMilliseconds = (long)(DateTime.UtcNow - Entry.StartedUTC).TotalMilliseconds,
            };
        }

        private static async Task CaptureAsync(StreamReader Reader, SessionOutput Output)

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

                Output.Append(new string(Buffer, 0, Read));
            }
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
                        ?? throw new ProcessException(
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

            throw new ProcessException("InvalidParameters", ErrorMessage);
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
