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
            return Run(MenuOptions, (SelectedIndex, Options) =>
            {
                RenderMenu(
                    HeaderText,
                    Options,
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
            return Run(MenuOptions, (SelectedIndex, Options) =>
            {
                RenderNotice(
                    ScreenNotice,
                    Options,
                    SelectedIndex,
                    ServerStatus,
                    TunnelStatus
                );
            });
        }

        internal static Option ShowInteractiveMenu(
            string HeaderText,
            Func<IReadOnlyList<Option>> GetOptions,
            Func<Option, bool> HandleEnter,
            Status ServerStatus,
            Status TunnelStatus
        )
        {
            return Run(
                GetOptions(),
                (SelectedIndex, Options) =>
                {
                    RenderMenu(
                        HeaderText,
                        Options,
                        ShowBanner: false,
                        SelectedIndex,
                        ServerStatus,
                        TunnelStatus
                    );
                },
                HandleEnter,
                GetOptions
            );
        }

        internal static void ShowProgress(string Title, Task Operation)
        {
            // Long-running actions (tunnel start can take seconds) must not
            // leave the user staring at the blank main console buffer after
            // the menu exits fullscreen. Stay in the alternate screen, paint
            // the title once, then rewrite only the spinner line in place
            // each tick: full-screen redraws every 100 ms flicker and smear.
            // Faults surface through the caller's await, not here.
            Painter.EnterFullscreen();
            Painter.SetCursorVisible(IsVisible: false);
            try
            {
                Painter.ClearScreen();
                Painter.WriteStatus(Title, ConsoleColor.Yellow);
                int SpinnerRow = Math.Min(2, Math.Max(0, Painter.SafeWindowHeight() - 1));
                long StartedAt = Environment.TickCount64;
                char[] Spinner = ['|', '/', '-', '\\'];
                while (true)
                {
                    long ElapsedMs = Environment.TickCount64 - StartedAt;
                    char Frame = Spinner[(int)(ElapsedMs / 200 % 4)];
                    string Line = $"{Frame} Elapsed {ElapsedMs / 1000}s";
                    try
                    {
                        Console.SetCursorPosition(0, SpinnerRow);
                        Console.Write(Line.PadRight(Math.Min(40, Painter.SafeWindowWidth())));
                    }
                    catch (Exception Ex) when (Ex is IOException or ArgumentOutOfRangeException)
                    {
                        // Terminal too small or gone; stop animating but let
                        // the caller's await observe the real result.
                        break;
                    }
                    if (Operation.IsCompleted)
                    {
                        break;
                    }
                    Thread.Sleep(100);
                }
            }
            finally
            {
                Painter.SetCursorVisible(IsVisible: true);
                Painter.ExitFullscreen();
            }
        }

        private static Option Run(
            IReadOnlyList<Option> MenuOptions,
            Action<int, IReadOnlyList<Option>> Render,
            Func<Option, bool>? EnterHandler = null,
            Func<IReadOnlyList<Option>>? OptionsProvider = null
        )
        {
            if (MenuOptions.Count == 0)
            {
                throw new ArgumentException("At least one menu option is required.", nameof(MenuOptions));
            }
            IReadOnlyList<Option> CurrentOptions = MenuOptions;
            int Num = 0;
            Painter.SetCursorVisible(IsVisible: false);
            Painter.EnterFullscreen();
            try
            {
                Render(Num, CurrentOptions);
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
                        return CurrentOptions[CurrentOptions.Count - 1];
                    }
                    catch (IOException)
                    {
                        return CurrentOptions[CurrentOptions.Count - 1];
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
                            if (OptionsProvider != null)
                            {
                                CurrentOptions = OptionsProvider();
                                if (Num >= CurrentOptions.Count)
                                {
                                    Num = CurrentOptions.Count - 1;
                                }
                            }
                            Render(Num, CurrentOptions);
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
                        return CurrentOptions[CurrentOptions.Count - 1];
                    }
                    catch (IOException)
                    {
                        return CurrentOptions[CurrentOptions.Count - 1];
                    }
                    if (ConsoleKeyInfo.Key == ConsoleKey.UpArrow)
                    {
                        Num = (Num - 1 + CurrentOptions.Count) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (ConsoleKeyInfo.Key == ConsoleKey.DownArrow)
                    {
                        Num = (Num + 1) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (ConsoleKeyInfo.Key == ConsoleKey.Enter)
                    {
                        if (EnterHandler == null)
                        {
                            break;
                        }
                        Option SelectedOption = CurrentOptions[Num];
                        if (!EnterHandler(SelectedOption))
                        {
                            return SelectedOption;
                        }
                        if (OptionsProvider != null)
                        {
                            CurrentOptions = OptionsProvider();
                            if (Num >= CurrentOptions.Count)
                            {
                                Num = CurrentOptions.Count - 1;
                            }
                        }
                        Render(Num, CurrentOptions);
                    }
                    // All other input (including mouse reports) is ignored:
                    // it never moves the selection and never re-renders.
                }
                return CurrentOptions[Num];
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
                else if ((IsRequestEntry || IsStopEntry || SeverityChanged) && Flag)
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
                ConsoleColor BaseColor = Flag ? ConsoleColor.DarkYellow : Console.ForegroundColor;
                WriteOptionText(Value2, BaseColor);
                Console.WriteLine();
                bool IsBeforeBack =
                    I + 1 < MenuOptions.Count
                    && string.Equals(
                        MenuOptions[I + 1].OptionLabel,
                        "Back",
                        StringComparison.Ordinal
                    );
                if (
                    IsBeforeBack
                    || (Painter.SafeWindowHeight() >= 30 && IsGroupSeparator(MenuOptions.Count, Option))
                )
                {
                    Console.WriteLine();
                }
            }
        }

        private static void WriteOptionText(string Text, ConsoleColor BaseColor)
        {
            int OnIndex = Text.IndexOf("[ON]", StringComparison.Ordinal);
            int OffIndex = Text.IndexOf("[OFF]", StringComparison.Ordinal);
            int TokenIndex = -1;
            bool IsOn = false;
            if (OnIndex >= 0 && (OffIndex < 0 || OnIndex < OffIndex))
            {
                TokenIndex = OnIndex;
                IsOn = true;
            }
            else if (OffIndex >= 0)
            {
                TokenIndex = OffIndex;
            }
            if (TokenIndex < 0)
            {
                Console.ForegroundColor = BaseColor;
                Console.Write(Text);
                Console.ResetColor();
                return;
            }
            string Token = IsOn ? "[ON]" : "[OFF]";
            int Row = Console.CursorTop;
            Console.ForegroundColor = BaseColor;
            Console.Write(Text + " ");
            Console.ResetColor();
            Painter.ApplyAttributes(Row, TokenIndex, 1, ConsoleColor.White);
            Painter.ApplyAttributes(
                Row,
                TokenIndex + 1,
                Token.Length - 2,
                IsOn ? ConsoleColor.Green : ConsoleColor.Red
            );
            Painter.ApplyAttributes(Row, TokenIndex + Token.Length - 1, 1, ConsoleColor.White);
        }

        private static bool IsGroupSeparator(int MenuCount, Option Option)
        {
            // Main menu: blanks after Disconnect Server, Disconnect Tunnel, and
            // Configure Tools, keeping each group together and separated.
            // Permissions tools menu: blank after the tool list, before navigation.
            return (MenuCount == 7 && (Option.OptionKey == "2" || Option.OptionKey == "4" || Option.OptionKey == "6"))
                || Option.OptionLabel == "Read-File";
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
