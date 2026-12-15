using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.RunCommand

{
    internal sealed class Result

    {
        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Run-Command";

        [Description("Preview for a dry run, Completed for an executed command.")]
        public string Status { get; set; } = string.Empty;

        [Description("Whether the command was actually executed.")]
        public bool Committed { get; set; }

        [Description("Whether this call was a dry run (nothing was executed).")]
        public bool DryRun { get; set; }

        [Description("Shell that runs the command: Cmd, PowerShell, Pwsh, or Direct.")]
        public string Shell { get; set; } = string.Empty;

        [Description("Full path of the executable that was or would be started.")]
        public string ExecutablePath { get; set; } = string.Empty;

        [Description("Arguments passed to the executable, one entry per argument.")]
        public List<string> Arguments { get; set; } = [];

        [Description("Working directory of the command.")]
        public string WorkingDirectory { get; set; } = string.Empty;

        [Description("Process exit code. Omitted for previews and for commands that were stopped.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public int? ExitCode { get; set; }

        [Description("Whether the command was stopped because it exceeded the timeout.")]
        public bool TimedOut { get; set; }

        [Description("Wall-clock duration in milliseconds.")]
        public long DurationMilliseconds { get; set; }

        [Description("Captured standard output, capped at MaxOutputCharacters with the middle elided.")]
        public string StandardOutput { get; set; } = string.Empty;

        [Description("Captured standard error, capped at MaxOutputCharacters with the middle elided.")]
        public string StandardError { get; set; } = string.Empty;

        [Description("Total characters produced across both output streams.")]
        public long OutputCharacters { get; set; }

        [Description("Whether either output stream was elided because it exceeded the cap.")]
        public bool Truncated { get; set; }

        [Description("Token returned by a dry run, bound to this exact command plan. Present it on the execution to prove the previewed plan is the one started.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PreviewToken { get; set; }

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
