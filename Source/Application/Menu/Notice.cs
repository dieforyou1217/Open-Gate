using OpenGate.Activity;

namespace OpenGate.Menu

{
    internal sealed class Notice

    {
        internal Notice(
            string Title,
            ConsoleColor TitleColor,
            IReadOnlyList<string> DetailLines,
            IReadOnlyList<Entry> Entries,
            bool BlankAfterTitle = false,
            int BlankBeforeLastCount = 0
        )

        {
            this.Title = Title;
            this.TitleColor = TitleColor;
            this.DetailLines = DetailLines;
            this.Entries = Entries;
            this.BlankAfterTitle = BlankAfterTitle;
            this.BlankBeforeLastCount = BlankBeforeLastCount;

        }

        internal string Title { get; }
        internal ConsoleColor TitleColor { get; }

        internal IReadOnlyList<string> DetailLines { get; }
        internal IReadOnlyList<Entry> Entries { get; }

        internal bool BlankAfterTitle { get; }
        internal int BlankBeforeLastCount { get; }
    }

}
