using System.ComponentModel;
using System.Diagnostics;

using System.Runtime.InteropServices;

using System.Text;
using System.Text.Json;

using OpenGate.Activity;
using OpenGate.Server.Configuration;

namespace OpenGate.Tunnel

{
    internal sealed partial class Host : IAsyncDisposable

    {
        private volatile bool FunnelActive;
        private static Process? ActiveTunnelProcess;
        private static nint ActiveTunnelJobHandle;

        private int LocalPort = ServerSettings.DefaultPort;

        internal string? PublicURL { get; private set; }
        internal string? MCPURL => PublicURL != null ? PublicURL.TrimEnd('/') + "/mcp" : null;
        internal bool IsRunning => FunnelActive;

        private const string TailscaleNotFoundMessage =
            "Tailscale was not found on PATH. Install it from https://tailscale.com/download, sign in, and try again.";

        private const string TailscaleNotSignedInMessage =
            "Tailscale is not signed in or its daemon is not running. Open Tailscale, sign in, and try again.";

        internal static async Task<Host> StartAsync(
            string LocalURL,
            TimeSpan Timeout,
            CancellationToken CancellationToken = default,
            Action<string>? OutputLine = null
        )

        {
            int Port = ServerSettings.DefaultPort;

            if (Uri.TryCreate(LocalURL, UriKind.Absolute, out Uri? LocalURI))

            {
                Port = LocalURI.Port;

            }

            DateTime Deadline = DateTime.UtcNow + Timeout;

            TimeSpan Remaining()

            {
                return Deadline - DateTime.UtcNow;

            }

            (int StatusExitCode, string StatusOutput, string StatusError) = await RunTailscaleAsync(
                ["status", "--json"],
                TimeSpan.FromSeconds(15),
                CancellationToken
            );

            if (StatusExitCode != 0)

            {
                string StatusDetail = Shorten((StatusError + " " + StatusOutput).Trim(), 160);

                throw new InvalidOperationException(
                    StatusDetail.Length > 0
                        ? $"{TailscaleNotSignedInMessage} (tailscale status exit {StatusExitCode}: {StatusDetail})"
                        : TailscaleNotSignedInMessage
                );

            }

            string? DNSName = null;

            try

            {
                using JsonDocument Document = JsonDocument.Parse(StatusOutput);

                string? BackendState = Document.RootElement.TryGetProperty(
                    "BackendState",
                    out JsonElement BackendStateElement
                )
                    ? BackendStateElement.GetString()
                    : null;

                if (
                    BackendState != null
                    && !string.Equals(BackendState, "Running", StringComparison.OrdinalIgnoreCase)
                )

                {
                    throw new InvalidOperationException(
                        $"{TailscaleNotSignedInMessage} (BackendState: {BackendState})"
                    );

                }

                if (
                    Document.RootElement.TryGetProperty("Self", out JsonElement Self)
                    && Self.TryGetProperty("DNSName", out JsonElement DNSElement)
                )

                {
                    DNSName = DNSElement.GetString();

                }

            }
            catch (Exception Ex) when (Ex is JsonException or InvalidOperationException) { }

            TimeSpan FunnelTimeout = Remaining();

            if (FunnelTimeout <= TimeSpan.Zero)

            {
                throw new TimeoutException(
                    $"Tunnel did not become ready within {Timeout.TotalSeconds:0} seconds."
                );

            }

            (int FunnelExitCode, string FunnelOutput, string FunnelError) =
                await RunTailscaleAsync(
                    ["funnel", "--bg", Port.ToString(System.Globalization.CultureInfo.InvariantCulture)],
                    FunnelTimeout,
                    CancellationToken,
                    OutputLine,
                    TrackAsActiveTunnel: true
                );

            bool FunnelStarted = FunnelExitCode == 0;

            try

            {
                if (!FunnelStarted)

                {
                    throw new InvalidOperationException(
                        FunnelFailureMessage(FunnelOutput, FunnelError)
                    );

                }

                string? PublicURL = await TryGetFunnelURLAsync(Port, CancellationToken);

                PublicURL ??= DNSName != null ? "https://" + DNSName.TrimEnd('.') : null;

                if (PublicURL == null)

                {
                    throw new InvalidOperationException(
                        "Tailscale Funnel started but its public URL could not be determined. Run 'tailscale funnel status' to check."
                    );

                }

                Host Host = new();

                Host.LocalPort = Port;
                Host.PublicURL = PublicURL.TrimEnd('/');
                Host.FunnelActive = true;

                return Host;

            }
            catch
            {
                if (FunnelStarted)

                {
                    await StopFunnelAsync();
                }

                throw;
            }

        }

        internal async Task StopAsync()

        {
            bool WasActive = FunnelActive;

            FunnelActive = false;
            PublicURL = null;

            if (!WasActive)

            {
                return;

            }

            await StopFunnelAsync();
        }

        internal async Task RefreshStateAsync()

        {
            (bool Succeeded, string? Url) = await QueryFunnelURLAsync(
                LocalPort,
                CancellationToken.None
            );

            if (!Succeeded)

            {
                return;

            }

            if (Url != null)

            {
                PublicURL = Url.TrimEnd('/');
                FunnelActive = true;

            }
            else

            {
                FunnelActive = false;

                PublicURL = null;

            }

        }

        public async ValueTask DisposeAsync()

        {
            await StopAsync();
        }

        private static async Task StopFunnelAsync()

        {
            try

            {
                (int ExitCode, string Output, string Error) = await RunTailscaleAsync(
                    ["funnel", "off"],
                    TimeSpan.FromSeconds(15),
                    CancellationToken.None
                );

                if (ExitCode != 0)

                {
                    string Combined = (Output + " " + Error).Trim();

                    App.Warning(
                        "Tailscale Funnel could not be turned off: " + Shorten(Combined, 220)
                    );
                }

            }
            catch (Exception Ex) when (Ex is InvalidOperationException or TimeoutException)

            {
                App.Warning("Tailscale Funnel could not be turned off: " + Ex.Message);
            }

        }

        internal static async Task StopActiveTunnelAsync()

        {
            Process? Active = ActiveTunnelProcess;

            if (Active != null)

            {
                try

                {
                    if (!Active.HasExited)

                    {
                        Active.Kill(entireProcessTree: true);
                    }

                }
                catch (Exception Ex)

                {
                    App.Warning(
                        "Active tunnel process could not be stopped: " + Ex.Message
                    );
                }

            }

            CloseActiveTunnelJob();
            await StopFunnelAsync();
        }

        private static async Task<string?> TryGetFunnelURLAsync(
            int Port,
            CancellationToken CancellationToken
        )

        {
            (_, string? Url) = await QueryFunnelURLAsync(Port, CancellationToken);

            return Url;

        }

        private static async Task<(bool Succeeded, string? Url)> QueryFunnelURLAsync(
            int Port,
            CancellationToken CancellationToken
        )

        {
            try

            {
                (int ExitCode, string Output, _) = await RunTailscaleAsync(
                    ["funnel", "status", "--json"],
                    TimeSpan.FromSeconds(6),
                    CancellationToken
                );

                if (ExitCode != 0)

                {
                    return (false, null);

                }

                using JsonDocument Document = JsonDocument.Parse(Output);

                JsonElement Root = Document.RootElement;

                if (Root.ValueKind != JsonValueKind.Object)

                {
                    return (true, null);

                }

                if (
                    Root.TryGetProperty("Web", out JsonElement Web)
                    && Web.ValueKind == JsonValueKind.Object
                )

                {
                    foreach (JsonProperty Server in Web.EnumerateObject())

                    {
                        if (FindProxyForPort(Server.Value, Port) != null)

                        {
                            string HostName = Server.Name;
                            int Colon = HostName.LastIndexOf(':');

                            if (Colon > 0)

                            {
                                HostName = HostName[..Colon];

                            }

                            return (true, "https://" + HostName);

                        }

                    }

                    return (true, null);

                }

                string PortText = ":" + Port.ToString(System.Globalization.CultureInfo.InvariantCulture);

                foreach (JsonProperty Server in Root.EnumerateObject())

                {
                    string ServerText = Server.Value.GetRawText();
                    bool PortMatches =
                        ServerText.Contains(PortText + "\"", StringComparison.Ordinal)
                        || ServerText.Contains(PortText + "/", StringComparison.Ordinal);

                    if (
                        Server.Name.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                        && PortMatches
                    )

                    {
                        return (true, Server.Name.TrimEnd('/'));

                    }

                }

                return (true, null);

            }
            catch (Exception Ex)
                when (Ex is JsonException
                    or InvalidOperationException
                    or TimeoutException
                    or IOException)

            {
                return (false, null);

            }

        }

        private static string? FindProxyForPort(JsonElement Element, int Port)

        {
            if (Element.ValueKind == JsonValueKind.Object)

            {
                foreach (JsonProperty Property in Element.EnumerateObject())

                {
                    if (
                        string.Equals(Property.Name, "Proxy", StringComparison.OrdinalIgnoreCase)
                        && Property.Value.ValueKind == JsonValueKind.String
                        && Uri.TryCreate(
                            Property.Value.GetString(),
                            UriKind.Absolute,
                            out Uri? ProxyURI
                        )
                        && ProxyURI.Port == Port
                    )

                    {
                        return Property.Value.GetString();

                    }

                    string? Nested = FindProxyForPort(Property.Value, Port);

                    if (Nested != null)

                    {
                        return Nested;

                    }

                }

            }
            else if (Element.ValueKind == JsonValueKind.Array)

            {
                foreach (JsonElement Item in Element.EnumerateArray())

                {
                    string? Nested = FindProxyForPort(Item, Port);

                    if (Nested != null)

                    {
                        return Nested;

                    }

                }

            }

            return null;

        }

        private static string FunnelFailureMessage(string Output, string Error)

        {
            string Combined = (Output + " " + Error).Trim();
            string Tail = Combined.Length <= 300 ? Combined : Combined[^300..];

            return Tail.Length == 0
                ? "Could not enable Tailscale Funnel."
                : "Could not enable Tailscale Funnel: " + Tail;

        }

        private static string Shorten(string Text, int MaxLength)

        {
            return Text.Length <= MaxLength ? Text : Text[..MaxLength] + "...";

        }

        private static readonly Lock PinnedHostNameLock = new();
        private static string? CachedPinnedHostName;
        private static DateTime PinnedResolutionLastFailureUTC;

        internal static string? ResolvePinnedFunnelHostName()

        {
            lock (PinnedHostNameLock)

            {
                if (CachedPinnedHostName != null)

                {
                    return CachedPinnedHostName;

                }

                if (
                    PinnedResolutionLastFailureUTC != default
                    && DateTime.UtcNow - PinnedResolutionLastFailureUTC
                        < TimeSpan.FromSeconds(30L)
                )

                {
                    return null;

                }

                try

                {
                    (int ExitCode, string Stdout, _) = RunTailscaleAsync(
                        ["status", "--json"],
                        TimeSpan.FromSeconds(5L),
                        CancellationToken.None
                    ).GetAwaiter().GetResult();

                    if (ExitCode != 0)

                    {
                        PinnedResolutionLastFailureUTC = DateTime.UtcNow;

                        return null;

                    }

                    using JsonDocument Document = JsonDocument.Parse(Stdout);
                    if (
                        Document.RootElement.TryGetProperty("Self", out JsonElement Self)
                        && Self.TryGetProperty("DNSName", out JsonElement DNSElement)
                    )

                    {
                        string? DNSName = DNSElement.GetString()?.TrimEnd('.');

                        if (
                            !string.IsNullOrWhiteSpace(DNSName)
                            && DNSName.Contains('.')
                            && DNSName.All(Character =>
                                char.IsAsciiLetterOrDigit(Character)
                                || Character is '-' or '.' or '_'
                            )
                        )

                        {
                            CachedPinnedHostName = DNSName.ToLowerInvariant();

                            return CachedPinnedHostName;

                        }

                    }

                }
                catch (Exception)

                {
                    PinnedResolutionLastFailureUTC = DateTime.UtcNow;

                }

                PinnedResolutionLastFailureUTC = DateTime.UtcNow;

                return null;

            }

        }

        private static string? ResolveTailscalePath()

        {
            string? OverridePath = Environment.GetEnvironmentVariable(
                "OPEN_GATE_TAILSCALE_PATH"
            );

            if (!string.IsNullOrWhiteSpace(OverridePath) && File.Exists(OverridePath))

            {
                return OverridePath;

            }

            string PathVariable = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;

            foreach (
                string DirectoryName in PathVariable.Split(
                    Path.PathSeparator,
                    StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
                )
            )

            {
                string Candidate = Path.Combine(DirectoryName, "tailscale.exe");

                if (File.Exists(Candidate))

                {
                    return Candidate;

                }

            }

            string?[] KnownDirectories =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetEnvironmentVariable("ProgramFiles(x86)"),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            ];

            foreach (string? DirectoryName in KnownDirectories)

            {
                if (string.IsNullOrWhiteSpace(DirectoryName))

                {
                    continue;

                }

                string Candidate = Path.Combine(DirectoryName, "Tailscale", "tailscale.exe");

                if (File.Exists(Candidate))

                {
                    return Candidate;

                }

                string ProgramsCandidate = Path.Combine(
                    DirectoryName,
                    "Programs",
                    "Tailscale",
                    "tailscale.exe"
                );

                if (File.Exists(ProgramsCandidate))

                {
                    return ProgramsCandidate;

                }

            }

            return null;

        }

        private static void AssignToKillOnCloseJob(Process Process)

        {
            try

            {
                nint JobHandle = CreateJobObjectW(nint.Zero, null);

                if (JobHandle == 0)

                {
                    return;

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
                    Limited && AssignProcessToJobObject(JobHandle, Process.Handle);

                if (!Assigned)

                {
                    _ = CloseHandle(JobHandle);

                    return;

                }

                nint PreviousJobHandle = Interlocked.Exchange(
                    ref ActiveTunnelJobHandle,
                    JobHandle
                );

                if (PreviousJobHandle != 0 && PreviousJobHandle != JobHandle)

                {
                    _ = CloseHandle(PreviousJobHandle);

                }

            }
            catch (Exception) { }
        }

        private static void CloseActiveTunnelJob()

        {
            nint JobToClose = Interlocked.Exchange(ref ActiveTunnelJobHandle, 0);

            if (JobToClose != 0)

            {
                _ = CloseHandle(JobToClose);

            }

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
        private static partial bool CloseHandle(nint Object);

        private static async Task<(int ExitCode, string Stdout, string Stderr)> RunTailscaleAsync(
            string[] Arguments,
            TimeSpan Timeout,
            CancellationToken CancellationToken,
            Action<string>? OutputLine = null,
            bool TrackAsActiveTunnel = false
        )

        {
            string? TailscalePath = ResolveTailscalePath();

            if (TailscalePath == null)

            {
                throw new InvalidOperationException(TailscaleNotFoundMessage);

            }

            ProcessStartInfo StartInfo = new()

            {
                FileName = TailscalePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            foreach (string Argument in Arguments)

            {
                StartInfo.ArgumentList.Add(Argument);
            }

            using Process Process = new() { StartInfo = StartInfo };

            StringBuilder StdoutBuilder = new();
            StringBuilder StderrBuilder = new();
            object OutputLock = new();
            DateTime StartedAtUTC = DateTime.UtcNow;
            DateTime DeadlineUTC = StartedAtUTC + Timeout;
            bool ApprovalDeadlineExtended = false;

            void AppendLine(StringBuilder Builder, string? Line)

            {
                if (Line == null)

                {
                    return;

                }

                lock (OutputLock)

                {
                    _ = Builder.AppendLine(Line);

                    if (
                        !ApprovalDeadlineExtended
                        && Line.Contains(
                            "login.tailscale.com",
                            StringComparison.OrdinalIgnoreCase
                        )
                    )

                    {
                        DateTime ApprovalDeadline = DateTime.UtcNow + TimeSpan.FromMinutes(5);

                        if (ApprovalDeadline > DeadlineUTC)

                        {
                            DeadlineUTC = ApprovalDeadline;

                        }

                        ApprovalDeadlineExtended = true;

                    }

                }

                OutputLine?.Invoke(Line);
            }

            string Snapshot(StringBuilder Builder)

            {
                lock (OutputLock)

                {
                    return Builder.ToString();

                }

            }

            Process.OutputDataReceived += (_, EventArgs) =>
                AppendLine(StdoutBuilder, EventArgs.Data);
            Process.ErrorDataReceived += (_, EventArgs) =>
                AppendLine(StderrBuilder, EventArgs.Data);

            try

            {
                _ = Process.Start();

            }
            catch (Win32Exception Ex)

            {
                throw new InvalidOperationException(TailscaleNotFoundMessage, Ex);

            }

            Process.BeginOutputReadLine();
            Process.BeginErrorReadLine();

            if (TrackAsActiveTunnel)

            {
                ActiveTunnelProcess = Process;

                AssignToKillOnCloseJob(Process);
            }

            Task ExitTask = Process.WaitForExitAsync(CancellationToken);
            bool TimedOut = false;

            try

            {
                while (!ExitTask.IsCompleted)

                {
                    TimeSpan Remaining = DeadlineUTC - DateTime.UtcNow;

                    if (Remaining <= TimeSpan.Zero)

                    {
                        TimedOut = true;

                        break;

                    }

                    try

                    {
                        await ExitTask.WaitAsync(
                            Remaining < TimeSpan.FromMilliseconds(250)
                                ? Remaining
                                : TimeSpan.FromMilliseconds(250)
                        );
                    }
                    catch (TimeoutException)

                    {
                    }

                }

                if (!TimedOut)

                {
                    await ExitTask;

                }

            }
            catch (OperationCanceledException)

            {
                try

                {
                    if (!Process.HasExited)

                    {
                        Process.Kill(entireProcessTree: true);
                    }

                }
                catch (Exception) { }
                if (ReferenceEquals(ActiveTunnelProcess, Process))

                {
                    ActiveTunnelProcess = null;

                    CloseActiveTunnelJob();
                }

                await Task.Delay(250);

                throw;

            }

            if (TimedOut)

            {
                try

                {
                    Process.Kill(entireProcessTree: true);
                }
                catch (Exception) { }
                if (ReferenceEquals(ActiveTunnelProcess, Process))

                {
                    ActiveTunnelProcess = null;

                    CloseActiveTunnelJob();
                }

                await Task.Delay(250);

                string PartialOutput = (Snapshot(StdoutBuilder) + " " + Snapshot(StderrBuilder))
                    .Trim();
                string ApprovalHint = string.Empty;
                int URLIndex = PartialOutput.IndexOf(
                    "https://",
                    StringComparison.OrdinalIgnoreCase
                );

                if (URLIndex >= 0)

                {
                    int URLEnd = PartialOutput.IndexOfAny([' ', '\r', '\n', '\t'], URLIndex);
                    string Url =
                        URLEnd >= 0 ? PartialOutput[URLIndex..URLEnd] : PartialOutput[URLIndex..];

                    ApprovalHint = " Approval may be required in your browser: " + Url;

                }

                double WaitedSeconds = (DateTime.UtcNow - StartedAtUTC).TotalSeconds;

                throw new TimeoutException(
                    $"The tailscale command timed out after {WaitedSeconds:0} seconds."
                        + ApprovalHint
                );

            }

            string PreviousStdout = Snapshot(StdoutBuilder);
            string PreviousStderr = Snapshot(StderrBuilder);

            for (int DrainAttempt = 0; DrainAttempt < 40; DrainAttempt++)

            {
                await Task.Delay(50);

                string CurrentStdout = Snapshot(StdoutBuilder);
                string CurrentStderr = Snapshot(StderrBuilder);

                if (
                    CurrentStdout == PreviousStdout && CurrentStderr == PreviousStderr
                )

                {
                    break;

                }

                PreviousStdout = CurrentStdout;
                PreviousStderr = CurrentStderr;

            }

            if (ReferenceEquals(ActiveTunnelProcess, Process))

            {
                ActiveTunnelProcess = null;

                CloseActiveTunnelJob();
            }

            return (Process.ExitCode, Snapshot(StdoutBuilder), Snapshot(StderrBuilder));

        }

    }

}
