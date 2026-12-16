using System.ComponentModel;

using System.Text.Json.Serialization;

namespace OpenGate.Tools.SendInput

{
    internal sealed class Result

    {
        [Description("Operation that produced this result.")]
        public string Mode { get; set; } = "Send-Input";

        [Description("Action that was performed: TypeText, PressKeys, Click, Scroll, or Hover.")]
        public string Action { get; set; } = string.Empty;

        [Description("Title of the target window.")]
        public string WindowTitle { get; set; } = string.Empty;

        [Description("Handle of the target window.")]
        public long WindowHandle { get; set; }

        [Description("Process ID that owns the target window.")]
        public int ProcessID { get; set; }

        [Description("Whether this call was a dry run (nothing was posted).")]
        public bool DryRun { get; set; }

        [Description("Number of window messages posted successfully.")]
        public int MessagesPosted { get; set; }

        [Description("Number of window messages the target window refused.")]
        public int MessagesFailed { get; set; }

        [Description("Characters sent by TypeText.")]
        public int CharactersSent { get; set; }

        [Description("Key down/up events sent by PressKeys.")]
        public int KeysSent { get; set; }

        [Description("Mouse button events sent by Click.")]
        public int ClicksSent { get; set; }

        [Description("Short human-readable description of each planned message, capped for display.")]
        public List<string> Sequence { get; set; } = [];

        [Description("Whether Sequence was capped before the whole message list was described.")]
        public bool SequenceTruncated { get; set; }

        [Description("Token returned by a dry run, bound to this exact message plan. Present it on the commit to prove the previewed plan is the one sent.")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? PreviewToken { get; set; }

        [Description("Short textual summary of the operation.")]
        public string Content { get; set; } = string.Empty;

    }

}
