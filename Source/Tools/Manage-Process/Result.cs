using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.ManageProcess

{
    internal sealed class Result

    {
        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Manage-Process";

        [Description("Action that was performed: Start, List, Read, Write, or Stop.")]
        public string Action { get; set; } = string.Empty;

        [Description("One-line state of the operation.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether a Start call was a dry run (nothing was launched).")]
        public bool DryRun { get; set; }

        [Description("Session this result refers to, when the action targets one.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? SessionID { get; set; }

        [Description("Process ID of the session's process, when it was running.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? ProcessID { get; set; }

        [Description("Running or Exited.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? State { get; set; }

        [Description("Exit code once the session's process has exited.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? ExitCode { get; set; }

        [Description("Shell used for a started session: Cmd, PowerShell, Pwsh, or Direct.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? Shell { get; set; }

        [Description("Full path of the executable for a started session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ExecutablePath { get; set; }

        [Description("Arguments passed to the executable for a started session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<string>? Arguments { get; set; }

        [Description("Working directory of the session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? WorkingDirectory { get; set; }

        [Description("Standard output produced since the previous Read of this session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? StandardOutput { get; set; }

        [Description("Standard error produced since the previous Read of this session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? StandardError { get; set; }

        [Description("Whether a Read hit its character cap or the session buffer dropped earlier output.")]
        public bool OutputTruncated { get; set; }

        [Description("Wall-clock age of the session in milliseconds.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? DurationMilliseconds { get; set; }

        [Description("UTC start time of the session.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? StartedUTC { get; set; }

        [Description("Every known session for List, newest first.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public List<SessionInfo>? Sessions { get; set; }

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

    internal sealed class SessionInfo

    {
        [Description("Session identifier used by Read, Write and Stop.")]
        public string SessionID { get; set; } = string.Empty;

        [Description("Running or Exited.")]
        public string State { get; set; } = string.Empty;

        [Description("Process ID while running.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? ProcessID { get; set; }

        [Description("Exit code once exited.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? ExitCode { get; set; }

        [Description("Command summary.")]
        public string Command { get; set; } = string.Empty;

        [Description("UTC start time.")]
        public string StartedUTC { get; set; } = string.Empty;

        [Description("Age in milliseconds.")]
        public long DurationMilliseconds { get; set; }

    }

}
