using System.Text;
using System.Text.RegularExpressions;
using OpenGate.Activity;
using OpenGate.Display;

namespace OpenGate.Menu
{
    internal static partial class Runner
    {
        private readonly record struct MessageSegment(string Text, ConsoleColor? Color);

        private static bool UserScrolledDown;

        [GeneratedRegex(@"(?<Key>[A-Za-z][A-Za-z0-9]*)\s*=\s*(?<Value>[^,]+)")]
        private static partial Regex AssignmentPattern();

        internal static Option ShowMenu(
            string HeaderText,
            IReadOnlyList<Option> MenuOptions,
            bool ShowBanner,
            Status ServerStatus,
            Status TunnelStatus
        )
        {
            return Run(MenuOptions, SelectedIndex =>
            {
                RenderMenu(
                    HeaderText,
                    MenuOptions,
                    ShowBanner,
                    SelectedIndex,
                    ServerStatus,
                    TunnelStatus
                );
            });
        }

        internal static Option ShowNotice(
            Notice ScreenNotice,
            IReadOnlyList<Option> MenuOptions,
            Status ServerStatus,
            Status TunnelStatus
        )
        {
            return Run(MenuOptions, SelectedIndex =>
            {
                RenderNotice(
                    ScreenNotice,
                    MenuOptions,
                    SelectedIndex,
                    ServerStatus,
                    TunnelStatus
                );
            });
        }

        private static Option Run(IReadOnlyList<Option> MenuOptions, Action<int> Render)
        {
            if (MenuOptions.Count == 0)
            {
                throw new ArgumentException("At least one menu option is required.", nameof(MenuOptions));
            }
            int Num = 0;
            Painter.SetCursorVisible(IsVisible: false);
            Painter.EnterFullscreen();
            try
            {
                Render(Num);
                int LastWidth = Painter.SafeWindowWidth();
                int LastHeight = Painter.SafeWindowHeight();
                while (true)
                {
                    bool HasKey;
                    try
                    {
                        HasKey = Console.KeyAvailable;
                    }
                    catch (InvalidOperationException)
                    {
                        return MenuOptions[MenuOptions.Count - 1];
                    }
                    catch (IOException)
                    {
                        return MenuOptions[MenuOptions.Count - 1];
                    }
                    if (!HasKey)
                    {
                        // Poll the terminal size so a resize re-renders
                        // immediately (Console.ReadKey would block through it).
                        int Width = Painter.SafeWindowWidth();
                        int Height = Painter.SafeWindowHeight();
                        if (Width != LastWidth || Height != LastHeight)
                        {
                            LastWidth = Width;
                            LastHeight = Height;
                            Render(Num);
                        }
                        Thread.Sleep(50);
                        continue;
                    }
                    ConsoleKeyInfo ConsoleKeyInfo;
                    try
                    {
                        ConsoleKeyInfo = Console.ReadKey(intercept: true);
                    }
                    catch (InvalidOperationException)
                    {
                        return MenuOptions[MenuOptions.Count - 1];
                    }
                    catch (IOException)
                    {
                        return MenuOptions[MenuOptions.Count - 1];
                    }
                    if (ConsoleKeyInfo.Key == ConsoleKey.UpArrow)
                    {
                        Num = (Num - 1 + MenuOptions.Count) % MenuOptions.Count;
                        Render(Num);
                    }
                    else if (ConsoleKeyInfo.Key == ConsoleKey.DownArrow)
                    {
                        Num = (Num + 1) % MenuOptions.Count;
                        Render(Num);
                    }
                    else if (ConsoleKeyInfo.Key == ConsoleKey.Enter)
                    {
                        break;
                    }
                    // All other input (including mouse reports) is ignored:
                    // it never moves the selection and never re-renders.
                }
                return MenuOptions[Num];
            }
            finally
            {
                Painter.SetCursorVisible(IsVisible: true);
                Painter.ExitFullscreen();
            }
        }

        private static void RenderMenu(
            string HeaderText,
            IReadOnlyList<Option> MenuOptions,
            bool ShowBanner,
            int SelectedIndex,
            Status ServerStatus,
            Status TunnelStatus
        )
        {
            BeginRender();
            if (ShowBanner)
            {
                Painter.WriteBanner();
            }
            else if (!string.IsNullOrWhiteSpace(HeaderText))
            {
                Painter.WriteStatus(HeaderText, ConsoleColor.Yellow);
            }
            if (ShowBanner && !string.IsNullOrWhiteSpace(HeaderText))
            {
                Painter.WriteStatus(HeaderText, ConsoleColor.DarkGray);
            }
            WriteOptions(MenuOptions, SelectedIndex);
            WriteFooter(ServerStatus, TunnelStatus);
            EndRender();
        }

        private static void RenderNotice(
            Notice ScreenNotice,
            IReadOnlyList<Option> MenuOptions,
            int SelectedIndex,
            Status ServerStatus,
            Status TunnelStatus
        )
        {
            BeginRender();
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ScreenNotice.TitleColor;
            Console.WriteLine(ScreenNotice.Title);
            Console.ForegroundColor = ForegroundColor;
            if (ScreenNotice.BlankAfterTitle)
            {
                Console.WriteLine();
            }
            foreach (string DetailLine in ScreenNotice.DetailLines)
            {
                Console.WriteLine(DetailLine);
            }
            int FooterLines = Painter.IsCompactLayout() ? 10 : 11;
            int FixedLines =
                1
                + (ScreenNotice.BlankAfterTitle ? 1 : 0)
                + ScreenNotice.DetailLines.Count
                + (ScreenNotice.DetailLines.Count > 0 && ScreenNotice.Entries.Count > 0 ? 1 : 0)
                + 1
                + MenuOptions.Count
                + FooterLines;
            int MaxEntries = Math.Max(0, Painter.SafeWindowHeight() - FixedLines);
            IReadOnlyList<Entry> DisplayEntries = ScreenNotice.Entries;
            if (ScreenNotice.Entries.Count > MaxEntries)
            {
                DisplayEntries = [.. ScreenNotice.Entries.Skip(ScreenNotice.Entries.Count - MaxEntries)];
            }
            if (ScreenNotice.DetailLines.Count > 0 && DisplayEntries.Count > 0)
            {
                Console.WriteLine();
            }
            int Num = DisplayEntries.Count - ScreenNotice.BlankBeforeLastCount;
            bool Flag = false;
            Severity PreviousSeverity = Severity.Info;
            for (int I = 0; I < DisplayEntries.Count; I++)
            {
                bool IsRequestEntry = DisplayEntries[I].Message.EndsWith(
                    "requested.",
                    StringComparison.Ordinal
                );
                bool IsStopEntry = DisplayEntries[I].Message.StartsWith(
                    "Stop requested.",
                    StringComparison.Ordinal
                );
                bool SeverityChanged = Flag && DisplayEntries[I].Severity != PreviousSeverity;
                if (ScreenNotice.BlankBeforeLastCount > 0 && I == Num && I > 0)
                {
                    Console.WriteLine();
                }
                else if ((IsRequestEntry || IsStopEntry || SeverityChanged) & Flag)
                {
                    Console.WriteLine();
                }
                WriteEntry(DisplayEntries[I]);
                PreviousSeverity = DisplayEntries[I].Severity;
                Flag = true;
            }
            Console.WriteLine();
            WriteOptions(MenuOptions, SelectedIndex);
            WriteFooter(ServerStatus, TunnelStatus);
            EndRender();
        }

        private static void BeginRender()
        {
            try
            {
                // Re-assert synchronized output, alternate-scroll off, and
                // mouse reporting every frame so a registration dropped by
                // the terminal (e.g. on move/resize) self-heals.
                Console.Write("\u001b[?2026h\u001b[?1007l\u001b[?1000h\u001b[?1002h\u001b[?1006h");
            }
            catch (Exception) { }
            Painter.CaptureMouse();
            UserScrolledDown = Painter.SafeWindowTop() > 0;
            Painter.ClearScreen();
        }

        private static void EndRender()
        {
            try
            {
                Console.Write("\u001b[J\u001b[?2026l");
            }
            catch (Exception) { }
            if (!UserScrolledDown)
            {
                Painter.ResetScroll();
            }
        }

        private static void WriteOptions(IReadOnlyList<Option> MenuOptions, int SelectedIndex)
        {
            for (int I = 0; I < MenuOptions.Count; I++)
            {
                Option Option = MenuOptions[I];
                bool Flag = I == SelectedIndex;
                string Value = Flag ? ">" : " ";
                string Value2 = $"{Value} [{Option.OptionKey}]: {Option.OptionLabel}";
                if (Flag)
                {
                    ConsoleColor ForegroundColor = Console.ForegroundColor;
                    Console.ForegroundColor = ConsoleColor.DarkYellow;
                    Console.WriteLine(Value2);
                    Console.ForegroundColor = ForegroundColor;
                }
                else
                {
                    Console.WriteLine(Value2);
                }
                if (Painter.SafeWindowHeight() >= 24 && IsGroupSeparator(MenuOptions.Count, Option.OptionKey))
                {
                    Console.WriteLine();
                }
            }
        }

        private static bool IsGroupSeparator(int MenuCount, string OptionKey)
        {
            // Main menu: blank after Disconnect Server and after Disconnect Tunnel,
            // keeping each Start/Disconnect pair together.
            return MenuCount == 5 && (OptionKey == "2" || OptionKey == "4");
        }

        private static void WriteFooter(Status ServerStatus, Status TunnelStatus)
        {
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.DarkGray;
            Painter.WriteDivider();
            Console.ForegroundColor = ForegroundColor;
            Console.WriteLine();
            Painter.WriteHint();
            Painter.WriteVersionLine(ServerStatus, TunnelStatus);
            Painter.WriteCredits();
        }

        private static void WriteEntry(Entry Entry)
        {
            string TimeText = Entry.TimeText;
            string Text = "[" + Entry.SeverityText + "]";
            int Num = TimeText.Length + 1;
            int Width = Math.Max(20, GetContentWidth() - Num - Text.Length - 1);
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.Write(TimeText);
            Console.ForegroundColor = ForegroundColor;
            Console.Write(" ");
            Console.ForegroundColor = GetSeverityColor(Entry.Severity);
            Console.Write(Text);
            Console.ForegroundColor = ForegroundColor;
            Console.Write(" ");
            WriteRichText(BuildMessageSegments(Entry.Message), Width, new string(' ', Num));
            Console.WriteLine();
        }

        private static List<MessageSegment> BuildMessageSegments(string Message)
        {
            List<MessageSegment> List = [];
            int Num = 0;
            foreach (Match Item in AssignmentPattern().Matches(Message))
            {
                if (Item.Index > Num)
                {
                    int Num2 = Num;
                    List.Add(new MessageSegment(Message[Num2..Item.Index], null));
                }
                List.Add(new MessageSegment(Item.Groups["Key"].Value, null));
                List.Add(new MessageSegment(" = ", null));
                List.Add(new MessageSegment(Item.Groups["Value"].Value.Trim(), ConsoleColor.Cyan));
                Num = Item.Index + Item.Length;
            }
            if (Num < Message.Length)
            {
                List.Add(new MessageSegment(Message[Num..], null));
            }
            return List;
        }

        private static void WriteRichText(
            IReadOnlyList<MessageSegment> Segments,
            int Width,
            string Indent
        )
        {
            List<List<MessageSegment>> List = MergeAssignments(Tokenize(Segments));
            if (List.Count == 0)
            {
                return;
            }
            ConsoleColor ForegroundColor = Console.ForegroundColor;
            int Num = 0;
            bool Flag = false;
            foreach (List<MessageSegment> Item in List)
            {
                int Num2 = 0;
                foreach (MessageSegment Item2 in Item)
                {
                    Num2 += Item2.Text.Length;
                }
                if (Flag && Num + 1 + Num2 > Width)
                {
                    Console.WriteLine();
                    Console.Write(Indent);
                    Num = Indent.Length;
                    Flag = false;
                }
                if (Flag)
                {
                    Console.Write(' ');
                    Num++;
                }
                foreach (MessageSegment Item3 in Item)
                {
                    Console.ForegroundColor = Item3.Color ?? ForegroundColor;
                    Console.Write(Item3.Text);
                }
                Num += Num2;
                Flag = true;
            }
            Console.ForegroundColor = ForegroundColor;
        }

        private static List<List<MessageSegment>> MergeAssignments(List<List<MessageSegment>> Words)
        {
            List<List<MessageSegment>> List = [];
            for (int I = 0; I < Words.Count; I++)
            {
                List<MessageSegment> List2 = Words[I];
                if (
                    List2.Count == 1
                    && string.Equals(List2[0].Text, "=", StringComparison.Ordinal)
                    && List.Count > 0
                    && I + 1 < Words.Count
                )
                {
                    List<MessageSegment> List3 = [.. List[^1]];
                    List3.Add(new MessageSegment(" = ", null));
                    List3.AddRange(Words[I + 1]);
                    List[^1] = List3;
                    I++;
                }
                else
                {
                    List.Add(List2);
                }
            }
            return List;
        }

        private static List<List<MessageSegment>> Tokenize(IReadOnlyList<MessageSegment> Segments)
        {
            List<List<MessageSegment>> Words = [];
            List<MessageSegment> CurrentWord = [];
            StringBuilder CurrentText = new();
            ConsoleColor? CurrentColor = null;
            foreach (MessageSegment Segment in Segments)
            {
                string Text = Segment.Text;
                foreach (char C in Text)
                {
                    if (C == ' ')
                    {
                        FlushWord();
                        continue;
                    }
                    if (CurrentColor != Segment.Color)
                    {
                        FlushPiece();
                        CurrentColor = Segment.Color;
                    }
                    _ = CurrentText.Append(C);
                }
            }
            FlushWord();
            return Words;
            void FlushPiece()
            {
                if (CurrentText.Length != 0)
                {
                    CurrentWord.Add(new MessageSegment(CurrentText.ToString(), CurrentColor));
                    _ = CurrentText.Clear();
                }
            }
            void FlushWord()
            {
                FlushPiece();
                if (CurrentWord.Count != 0)
                {
                    Words.Add(CurrentWord);
                    CurrentWord = [];
                }
            }
        }

        private static int GetContentWidth()
        {
            try
            {
                if (!Console.IsOutputRedirected && Console.WindowWidth > 0)
                {
                    return Math.Max(40, Console.WindowWidth - 1);
                }
            }
            catch (Exception) { }
            return 100;
        }

        private static ConsoleColor GetSeverityColor(Severity EntrySeverity)
        {
            return EntrySeverity switch
            {
                Severity.Warning => ConsoleColor.Yellow,
                Severity.Error => ConsoleColor.Red,
                Severity.Info => ConsoleColor.Green,
                _ => ConsoleColor.Green,
            };
        }
    }
}
