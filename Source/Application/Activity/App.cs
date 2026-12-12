namespace OpenGate.Activity

{
    internal static class App

    {
        private const int Capacity = 500;
        private const int MaxMessageLength = 2000;

        private static readonly Queue<Entry> Entries = [];
        private static readonly Lock SyncRoot = new();

        private static long TotalWritten;

        internal static void Information(string Message)

        {
            Write(Severity.Information, Message);
        }

        internal static void Warning(string Message)

        {
            Write(Severity.Warning, Message);
        }

        internal static void Error(string Message)

        {
            Write(Severity.Error, Message);
        }

        internal static void Write(Severity Entry, string Message)

        {
            if (string.IsNullOrWhiteSpace(Message))

            {
                return;

            }

            string Sanitized = SanitizeTerminalText(Message.Trim());

            if (Sanitized.Length > MaxMessageLength)

            {
                Sanitized = Sanitized[..MaxMessageLength] + '…';

            }

            lock (SyncRoot)

            {
                TotalWritten++;

                Entries.Enqueue(new(DateTime.UtcNow, Entry, Sanitized));

                while (Entries.Count > Capacity)

                {
                    _ = Entries.Dequeue();

                }

            }

        }

        internal static string SanitizeTerminalText(string Text)

        {
            char[] Characters = Text.ToCharArray();

            for (int Index = 0; Index < Characters.Length; Index++)

            {
                char Character = Characters[Index];

                if (Character is not '\t' and (< ' '

                        or '\u007f' or '\u009b'
                        or (>= '\u0080' and <= '\u009f')

                        or '\u00ad' or '\u200e' or '\u200f' or '\ufeff'

                        or (>= '\u202a' and <= '\u202e')
                        or (>= '\u2066' and <= '\u2069'))
                )

                {
                    Characters[Index] = '?';

                }

            }

            return new string(Characters);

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
