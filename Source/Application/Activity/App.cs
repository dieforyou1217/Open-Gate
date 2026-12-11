namespace OpenGate.Activity
{
    internal static class App
    {
        private const int Capacity = 500;
        private static readonly Queue<Entry> Entries = [];
        private static readonly Lock SyncRoot = new();
        private static long TotalWritten;

        internal static void Info(string Message)
        {
            Write(Severity.Info, Message);
        }

        internal static void Warning(string Message)
        {
            Write(Severity.Warning, Message);
        }

        internal static void Error(string Message)
        {
            Write(Severity.Error, Message);
        }

        internal static void Write(Severity EntrySeverity, string Message)
        {
            if (string.IsNullOrWhiteSpace(Message))
            {
                return;
            }
            string Sanitized = SanitizeTerminalText(Message.Trim());
            if (Sanitized.Length > MaxMessageLength)
            {
                Sanitized = Sanitized[..MaxMessageLength] + "…";
            }
            lock (SyncRoot)
            {
                TotalWritten++;
                Entries.Enqueue(new(DateTime.UtcNow, EntrySeverity, Sanitized));
                while (Entries.Count > Capacity)
                {
                    _ = Entries.Dequeue();
                }
            }
        }

        private const int MaxMessageLength = 2000;

        // Log/detail text is rendered into notices and the footer;
        // strip terminal control sequences (C0/C1 controls except tab)
        // and Unicode bidi/format controls so message content — which
        // can include client/server-influenced error text — cannot
        // spoof terminal output when displayed.

        internal static string SanitizeTerminalText(string Text)
        {
            char[] Chars = Text.ToCharArray();
            for (int I = 0; I < Chars.Length; I++)
            {
                char Character = Chars[I];
                if (
                    Character is not '\t'
                    && (
                        Character < ' '
                        || Character is '\u007f' or '\u009b'
                        || Character is >= '\u0080' and <= '\u009f'
                        || Character is '\u00ad' or '\u200e' or '\u200f' or '\ufeff'
                        || Character is >= '\u202a' and <= '\u202e'
                        || Character is >= '\u2066' and <= '\u2069'
                    )
                )
                {
                    Chars[I] = '?';
                }
            }
            return new string(Chars);
        }

        internal static long Mark()
        {
            lock (SyncRoot)
            {
                return TotalWritten;
            }
        }

        internal static IReadOnlyList<Entry> Since(long Mark)
        {
            lock (SyncRoot)
            {
                long Available = TotalWritten - Mark;
                int Take = (int)Math.Min(Entries.Count, Math.Max(0, Available));
                int SkipCount = Entries.Count - Take;
                return [.. Entries.Skip(SkipCount)];
            }
        }
    }
}
