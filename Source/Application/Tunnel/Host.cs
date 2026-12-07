using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using OpenGate.Activity;

namespace OpenGate.Tunnel
{
    internal sealed partial class Host : IAsyncDisposable
    {
        private Process? Process;

        private nint JobHandle;

        private TaskCompletionSource<string>? URLReady;

        private readonly Queue<string> RecentLines = [];

        private readonly Lock LinesLock = new();

        private int? ExitCode;

        internal string? PublicURL { get; private set; }

        internal string? MCPURL => PublicURL != null ? PublicURL.TrimEnd('/') + "/mcp" : null;

        internal bool IsRunning => Process is not null && !Process.HasExited;

        [GeneratedRegex(@"https://[a-z0-9-]+\.trycloudflare\.com", RegexOptions.IgnoreCase)]
        private static partial Regex TunnelURLPattern();

        private const string CloudflaredVersion = "2026.12.0";

        private const string CloudflaredSHA256 =
            "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba";

        private const string CloudflaredDownloadURL =
            "https://github.com/cloudflare/cloudflared/releases/download/"
            + CloudflaredVersion
            + "/cloudflared-windows-amd64.exe";

        internal static async Task<Host> StartAsync(
            string LocalURL,
            TimeSpan Timeout,
            CancellationToken CancellationToken = default
        )
        {
            Exception? LastException = null;
            int NonRateLimitFailures = 0;
            DateTime Deadline = DateTime.UtcNow + Timeout;
            for (int Attempt = 1; ; Attempt++)
            {
                TimeSpan Remaining = Deadline - DateTime.UtcNow;
                if (Remaining <= TimeSpan.Zero)
                {
                    throw LastException
                        ?? new TimeoutException(
                            $"Tunnel did not become ready within {Timeout.TotalSeconds:0} seconds."
                        );
                }
                try
                {
                    return await StartOnceAsync(LocalURL, Remaining, CancellationToken);
                }
                catch (Exception Ex) when (
                    (
                        Ex is InvalidOperationException
                            or TimeoutException
                            or HttpRequestException
                            or IOException
                    )
                    && !CancellationToken.IsCancellationRequested
                )
                {
                    LastException = Ex;
                    // Cloudflare rate-limits quick-tunnel provisioning
                    // (status 429); back off hard instead of re-hammering.
                    bool RateLimited =
                        Ex.Message.Contains("429", StringComparison.Ordinal)
                        || Ex.Message.Contains("provisioning failed", StringComparison.OrdinalIgnoreCase);
                    if (!RateLimited)
                    {
                        // Deterministic failures (bad binary, repeated early
                        // exit) do not heal by retrying until the deadline;
                        // fail fast so the user sees the real error.
                        NonRateLimitFailures++;
                        if (NonRateLimitFailures >= 3)
                        {
                            throw;
                        }
                    }
                    TimeSpan Delay = RateLimited
                        ? TimeSpan.FromSeconds(Attempt * 10)
                        : TimeSpan.FromSeconds(Attempt);
                    if (DateTime.UtcNow + Delay >= Deadline)
                    {
                        throw;
                    }
                    string Reason = RateLimited ? "rate limited (429)" : Shorten(Ex.Message, 160);
                    App.Warning(
                        "Tunnel start attempt "
                            + Attempt.ToString(CultureInfo.InvariantCulture)
                            + " failed ("
                            + Reason
                            + "). Retrying in "
                            + Delay.TotalSeconds.ToString("0", CultureInfo.InvariantCulture)
                            + "s."
                    );
                    await Task.Delay(Delay, CancellationToken);
                }
            }
        }

        private static async Task<Host> StartOnceAsync(
            string LocalURL,
            TimeSpan Timeout,
            CancellationToken CancellationToken = default
        )
        {
            string FileName = await EnsureCloudflaredAsync(CancellationToken);
            Host Host = new();
            TaskCompletionSource<string> Ready = new(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            Host.URLReady = Ready;
            ProcessStartInfo ProcessStartInfo = new()
            {
                FileName = FileName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            ProcessStartInfo.ArgumentList.Add("tunnel");
            ProcessStartInfo.ArgumentList.Add("--url");
            ProcessStartInfo.ArgumentList.Add(LocalURL);
            ProcessStartInfo.ArgumentList.Add("--no-autoupdate");
            Process Process = new() { StartInfo = ProcessStartInfo, EnableRaisingEvents = true };
            Process.OutputDataReceived += (_, EventArgs) =>
            {
                Host.OnOutputLine(EventArgs.Data);
            };
            Process.ErrorDataReceived += (_, EventArgs) =>
            {
                Host.OnOutputLine(EventArgs.Data);
            };
            Process.Exited += (_, _) =>
            {
                try
                {
                    Host.ExitCode = Process.ExitCode;
                }
                catch (Exception) { }
                _ = Ready.TrySetException(new InvalidOperationException(Host.DescribeExit()));
            };
            try
            {
                _ = Process.Start();
            }
            catch (Exception Ex)
            {
                Process.Dispose();
                throw new InvalidOperationException("Could not start cloudflared: " + Ex.Message, Ex);
            }
            Host.Process = Process;
            Host.AssignToJob();
            Process.BeginOutputReadLine();
            Process.BeginErrorReadLine();
            using (
                CancellationToken.Register(() =>
                {
                    _ = Ready.TrySetCanceled(CancellationToken);
                })
            )
            {
                string PublicURL;
                try
                {
                    PublicURL = await Ready.Task.WaitAsync(Timeout, CancellationToken);
                }
                catch (TimeoutException)
                {
                    await Host.StopAsync();
                    throw new TimeoutException(
                        $"Tunnel did not become ready within {Timeout.TotalSeconds:0} seconds."
                    );
                }
                catch
                {
                    // Give the async readers a moment to deliver the final
                    // lines so the failure message carries cloudflared's
                    // own last output instead of a generic reason.
                    try
                    {
                        await Task.Delay(300, CancellationToken.None);
                    }
                    catch (Exception) { }
                    await Host.StopAsync();
                    if (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    throw new InvalidOperationException(Host.DescribeExit());
                }
                Host.URLReady = null;
                Host.PublicURL = PublicURL;
                return Host;
            }
        }

        internal async Task StopAsync()
        {
            Process? TunnelProcess = Process;
            Process = null;
            PublicURL = null;
            if (TunnelProcess == null)
            {
                return;
            }
            try
            {
                if (!TunnelProcess.HasExited)
                {
                    TunnelProcess.Kill(entireProcessTree: true);
                }
            }
            catch (Exception) { }
            try
            {
                await TunnelProcess.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(3L));
            }
            catch (Exception) { }
            try
            {
                if (!TunnelProcess.HasExited)
                {
                    TunnelProcess.Kill(entireProcessTree: true);
                    await TunnelProcess.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(1L));
                }
            }
            catch (Exception) { }
            TunnelProcess.Dispose();
            if (JobHandle != 0)
            {
                _ = CloseHandle(JobHandle);
                JobHandle = 0;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
        }

        private void AssignToJob()
        {
            // Put cloudflared in a kill-on-close job so the OS terminates it
            // whenever this app exits for any reason (normal exit, Ctrl+C
            // during startup, window close, or crash). Without this, abrupt
            // app death mid-start orphans a live public tunnel.
            try
            {
                JobHandle = CreateJobObjectW(nint.Zero, null);
                if (JobHandle == 0)
                {
                    App.Warning("Could not create a job object for cloudflared.");
                    return;
                }
                JobObjectExtendedLimitInformation Info = new();
                Info.BasicLimitInformation.LimitFlags = JobObjectLimitKillOnJobClose;
                bool Limited = SetInformationJobObject(
                    JobHandle,
                    JobObjectExtendedLimitInformationClass,
                    ref Info,
                    (uint)Marshal.SizeOf<JobObjectExtendedLimitInformation>()
                );
                bool Assigned =
                    Limited
                    && Process != null
                    && AssignProcessToJobObject(JobHandle, Process.Handle);
                if (!Assigned)
                {
                    App.Warning(
                        "Could not assign cloudflared to a kill-on-close job object."
                    );
                    _ = CloseHandle(JobHandle);
                    JobHandle = 0;
                }
            }
            catch (Exception Ex)
            {
                App.Warning("Could not assign cloudflared to a job object: " + Ex.Message);
                if (JobHandle != 0)
                {
                    _ = CloseHandle(JobHandle);
                    JobHandle = 0;
                }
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
        private struct JobObjectIoCounters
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

            public JobObjectIoCounters IoInfo;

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

        private void OnOutputLine(string? Line)
        {
            if (string.IsNullOrWhiteSpace(Line))
            {
                return;
            }
            string Trimmed = Line.Trim();
            if (Trimmed.Length > 160)
            {
                Trimmed = Trimmed[..160];
            }
            lock (LinesLock)
            {
                RecentLines.Enqueue(Trimmed);
                while (RecentLines.Count > 12)
                {
                    _ = RecentLines.Dequeue();
                }
            }
            if (URLReady == null)
            {
                return;
            }
            Match Match = TunnelURLPattern().Match(Line);
            if (Match.Success)
            {
                _ = URLReady.TrySetResult(Match.Value.TrimEnd('/'));
            }
        }

        private string DescribeExit()
        {
            string Tail;
            lock (LinesLock)
            {
                Tail = string.Join(" | ", RecentLines.TakeLast(3));
            }
            string Code = ExitCode.HasValue
                ? ExitCode.Value.ToString(CultureInfo.InvariantCulture)
                : "?";
            string Message =
                $"cloudflared exited with code {Code} before the tunnel became ready.";
            return Tail.Length == 0 ? Message : Message + " Last output: " + Tail;
        }

        private static string Shorten(string Text, int MaxLength)
        {
            return Text.Length <= MaxLength ? Text : Text[..MaxLength] + "...";
        }

        private static async Task<string> EnsureCloudflaredAsync(CancellationToken CancellationToken)
        {
            string Text2 = Path.Combine(Path.GetTempPath(), "Open-Gate");
            _ = Directory.CreateDirectory(Text2);
            string TargetPath = Path.Combine(Text2, "cloudflared.exe");
            HashSet<string> SeenCandidates = new(StringComparer.OrdinalIgnoreCase);
            foreach (string Candidate in GetCloudflaredCandidates(TargetPath))
            {
                if (!SeenCandidates.Add(Candidate) || !File.Exists(Candidate))
                {
                    continue;
                }
                bool MatchesPinnedHash;
                try
                {
                    MatchesPinnedHash = MatchesPinnedCloudflaredHash(Candidate);
                }
                catch (Exception Ex)
                    when (Ex is IOException
                        or UnauthorizedAccessException
                        or ArgumentException
                        or NotSupportedException)
                {
                    App.Warning(
                        $"Ignored cloudflared at '{Candidate}' because it could not be verified: "
                            + Ex.Message
                    );
                    continue;
                }
                if (MatchesPinnedHash)
                {
                    return Candidate;
                }
                App.Warning(
                    $"Ignored cloudflared at '{Candidate}' because it does not match the pinned SHA-256 hash."
                );
                if (string.Equals(Candidate, TargetPath, StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        File.Delete(TargetPath);
                    }
                    catch (Exception Ex)
                        when (Ex is IOException or UnauthorizedAccessException)
                    {
                        App.Warning(
                            "Could not delete the unverified cached cloudflared: " + Ex.Message
                        );
                    }
                }
            }
            App.Info("cloudflared not found. Downloading pinned version " + CloudflaredVersion + ".");
            string TemporaryPath = TargetPath + ".download";
            using (HttpClient Client = new()
            { Timeout = TimeSpan.FromSeconds(120L) })
            {
                using HttpResponseMessage Response = await Client.GetAsync(
                    CloudflaredDownloadURL,
                    HttpCompletionOption.ResponseHeadersRead,
                    CancellationToken
                );
                _ = Response.EnsureSuccessStatusCode();
                await using Stream Source = await Response.Content.ReadAsStreamAsync(CancellationToken);
                await using FileStream Target = File.Create(TemporaryPath);
                await Source.CopyToAsync(Target, CancellationToken);
            }
            if (!MatchesPinnedCloudflaredHash(TemporaryPath))
            {
                try
                {
                    File.Delete(TemporaryPath);
                }
                catch (Exception) { }
                throw new InvalidDataException(
                    "Downloaded cloudflared failed SHA-256 verification for pinned version "
                        + CloudflaredVersion
                        + "."
                );
            }
            File.Move(TemporaryPath, TargetPath, overwrite: true);
            return TargetPath;
        }

        private static bool MatchesPinnedCloudflaredHash(string FilePath)
        {
            using FileStream Stream = File.OpenRead(FilePath);
            string Hash = Convert.ToHexString(SHA256.HashData(Stream)).ToLowerInvariant();
            return string.Equals(Hash, CloudflaredSHA256, StringComparison.OrdinalIgnoreCase);
        }

        private static IEnumerable<string> GetCloudflaredCandidates(string TargetPath)
        {
            string[] Names = OperatingSystem.IsWindows()
                ? ["cloudflared.exe", "cloudflared"]
                : ["cloudflared"];
            foreach (string CandidateName in Names)
            {
                yield return Path.Combine(AppContext.BaseDirectory, CandidateName);
            }
            yield return TargetPath;
            string? EnvironmentVariable = Environment.GetEnvironmentVariable("PATH");
            if (string.IsNullOrWhiteSpace(EnvironmentVariable))
            {
                yield break;
            }
            foreach (string DirectoryName in EnvironmentVariable.Split(
                Path.PathSeparator,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
            ))
            {
                foreach (string CandidateFileName in Names)
                {
                    string? Candidate = null;
                    try
                    {
                        Candidate = Path.Combine(DirectoryName, CandidateFileName);
                    }
                    catch (Exception) { }
                    if (Candidate != null)
                    {
                        yield return Candidate;
                    }
                }
            }
        }
    }
}
