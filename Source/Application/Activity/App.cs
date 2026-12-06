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
            lock (SyncRoot)
            {
                TotalWritten++;
                Entries.Enqueue(new(DateTime.UtcNow, EntrySeverity, Message.Trim()));
                while (Entries.Count > Capacity)
                {
                    _ = Entries.Dequeue();
                }
            }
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
