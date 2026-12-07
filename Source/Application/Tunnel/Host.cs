using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using OpenGate.Activity;

namespace OpenGate.Tunnel
{
    internal sealed partial class Host : IAsyncDisposable
    {
        private Process? Process;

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
                    (Ex is InvalidOperationException or TimeoutException)
                    && !CancellationToken.IsCancellationRequested
                )
                {
                    LastException = Ex;
                    // Cloudflare rate-limits quick-tunnel provisioning
                    // (status 429); back off hard instead of re-hammering.
                    bool RateLimited =
                        Ex.Message.Contains("429", StringComparison.Ordinal)
                        || Ex.Message.Contains("provisioning failed", StringComparison.OrdinalIgnoreCase);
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
            TunnelProcess.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
        }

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
            string? Text = LocateCloudflared();
            if (
                Text != null
                && !string.Equals(Text, TargetPath, StringComparison.OrdinalIgnoreCase)
            )
            {
                return Text;
            }
            if (File.Exists(TargetPath))
            {
                if (MatchesPinnedCloudflaredHash(TargetPath))
                {
                    return TargetPath;
                }
                App.Warning(
                    "Cached cloudflared failed SHA-256 verification. Downloading the pinned version."
                );
                try
                {
                    File.Delete(TargetPath);
                }
                catch (Exception) { }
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

        private static string? LocateCloudflared()
        {
            string[] Array = !OperatingSystem.IsWindows()
                ? ["cloudflared"]
                : ["cloudflared.exe", "cloudflared"];
            string BaseDirectory = AppContext.BaseDirectory;
            string[] Array2 = Array;
            foreach (string CandidateName in Array2)
            {
                string Text = Path.Combine(BaseDirectory, CandidateName);
                if (File.Exists(Text))
                {
                    return Text;
                }
            }
            string Text2 = Path.Combine(
                Path.GetTempPath(),
                "Open-Gate",
                OperatingSystem.IsWindows() ? "cloudflared.exe" : "cloudflared"
            );
            if (File.Exists(Text2))
            {
                return Text2;
            }
            string? EnvironmentVariable = Environment.GetEnvironmentVariable("PATH");
            if (string.IsNullOrWhiteSpace(EnvironmentVariable))
            {
                return null;
            }
            char[] Separator = [Path.PathSeparator];
            Array2 = EnvironmentVariable.Split(
                Separator,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
            );
            foreach (string DirectoryName in Array2)
            {
                string[] Array3 = Array;
                foreach (string CandidateFileName in Array3)
                {
                    try
                    {
                        string Text3 = Path.Combine(DirectoryName, CandidateFileName);
                        if (File.Exists(Text3))
                        {
                            return Text3;
                        }
                    }
                    catch (Exception) { }
                }
            }
            return null;
        }
    }
}
