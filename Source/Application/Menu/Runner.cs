using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

using OpenGate.Activity;
using OpenGate.Authentication;
using OpenGate.Display;

namespace OpenGate.Menu

{
    internal static partial class Runner

    {
        private readonly record struct MessageSegment(string Text, ConsoleColor? Color);

        private static readonly List<int> OptionRows = [];
        private static bool UserScrolledDown;

        private const ushort KeyEventRecordType = 0x0001;
        private const ushort MouseEventRecordType = 0x0002;
        private const ushort WindowBufferSizeEventType = 0x0004;

        private const uint MouseWheelFlag = 0x0004;
        private const uint MouseDoubleClickFlag = 0x0002;
        private const uint MouseHorizontalWheelFlag = 0x0008;

        private const uint MouseMovedFlag = 0x0001;
        private const uint ShiftPressedControlState = 0x0010;

        private const ushort VirtualKeyReturn = 0x0D;
        private const ushort VirtualKeyEscape = 0x1B;

        private const uint LeftControlPressedState = 0x0008;
        private const uint RightControlPressedState = 0x0004;

        private const ushort VirtualKeyTab = 0x09;
        private const ushort VirtualKeyPageUp = 0x21;
        private const ushort VirtualKeyPageDown = 0x22;

        private const ushort VirtualKeyUp = 0x26;
        private const ushort VirtualKeyEnd = 0x23;
        private const ushort VirtualKeyHome = 0x24;
        private const ushort VirtualKeyDown = 0x28;

        [GeneratedRegex(@"(?<Key>[A-Za-z][A-Za-z0-9]*)\s*=\s*(?<Value>[^,]+)")]
        private static partial Regex AssignmentPattern();

        [StructLayout(LayoutKind.Explicit, Size = 20)]
        private struct InputRecord

        {
            [FieldOffset(0)]
            public ushort EventType;

            [FieldOffset(4)]
            public KeyEventRecord KeyEvent;

            [FieldOffset(4)]
            public MouseEventRecord MouseEvent;
        }

        [StructLayout(LayoutKind.Explicit, Size = 16)]
        private struct KeyEventRecord

        {
            [FieldOffset(0)]
            [MarshalAs(UnmanagedType.Bool)]
            public bool KeyDown;

            [FieldOffset(4)]
            public ushort RepeatCount;

            [FieldOffset(6)]
            public ushort VirtualKeyCode;

            [FieldOffset(8)]
            public ushort VirtualScanCode;

            [FieldOffset(10)]
            public ushort UnicodeChar;

            [FieldOffset(12)]
            public uint ControlKeyState;
        }

        [StructLayout(LayoutKind.Explicit, Size = 16)]
        private struct MouseEventRecord

        {
            [FieldOffset(0)]
            public short MouseX;

            [FieldOffset(2)]
            public short MouseY;

            [FieldOffset(4)]
            public uint ButtonState;

            [FieldOffset(8)]
            public uint ControlKeyState;

            [FieldOffset(12)]
            public uint EventFlags;
        }

        [LibraryImport("kernel32.dll", SetLastError = true)]
        private static partial nint GetStdHandle(int StandardHandle);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool PeekConsoleInputW(
            nint ConsoleInput,
            ref InputRecord Source,
            uint Length,
            out uint NumberOfEventsRead
        );

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ReadConsoleInputW(
            nint ConsoleInput,
            ref InputRecord Source,
            uint Length,
            out uint NumberOfEventsRead
        );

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
            Func<IReadOnlyList<Option>?> GetOptions,
            Func<Option, bool> HandleEnter,
            Status ServerStatus,
            Status TunnelStatus
        )

        {
            IReadOnlyList<Option>? InitialOptions = GetOptions();

            return InitialOptions == null
                ? new Option("0", string.Empty)
                : Run(
                InitialOptions,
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

        internal static void ShowProgress(
            string Title,
            Task Operation,
            Func<string?>? DetailProvider = null,
            Action? CancelRequested = null
        )

        {
            Painter.EnterFullscreen();
            Painter.SetCursorVisible(IsVisible: false);

            nint InputHandle = GetStdHandle(-10);
            bool InputHandleValid =
                InputHandle != IntPtr.Zero && InputHandle != new IntPtr(-1);

            try

            {
                Painter.ClearScreen();
                Painter.WriteStatus(Title, ConsoleColor.Yellow);

                long StartedAt = Environment.TickCount64;
                char[] Spinner = ['|', '/', '-', '\\'];
                bool CancelRequestedInvoked = false;

                while (true)

                {
                    long ElapsedMs = Environment.TickCount64 - StartedAt;
                    char Frame = Spinner[(int)(ElapsedMs / 200 % 4)];
                    string Line = $"{Frame} Elapsed {ElapsedMs / 1000}s";

                    if (CancelRequested != null)

                    {
                        Line += " · Esc to cancel";

                    }

                    try

                    {
                        int WindowHeight = Painter.SafeWindowHeight();
                        int SpinnerRow = Math.Min(
                            3,
                            Math.Max(0, WindowHeight - 1)
                        );
                        int DetailRow = Math.Min(
                            1,
                            Math.Max(0, WindowHeight - 1)
                        );
                        int WindowWidth = Painter.SafeWindowWidth();
                        string DisplayLine = Line;

                        if (DisplayLine.Length > WindowWidth)

                        {
                            DisplayLine = DisplayLine[..WindowWidth];

                        }

                        Console.SetCursorPosition(0, SpinnerRow);
                        Console.Write(DisplayLine.PadRight(Math.Min(40, WindowWidth)));

                        string Detail = DetailProvider?.Invoke()?.Trim() ?? string.Empty;
                        int DetailWidth = Math.Min(WindowWidth, 120);

                        if (Detail.Length > DetailWidth)

                        {
                            Detail =
                                DetailWidth > 3
                                    ? "..." + Detail[^(DetailWidth - 3)..]
                                    : Detail[..DetailWidth];

                        }

                        Console.SetCursorPosition(0, DetailRow);
                        Console.Write(Detail.PadRight(DetailWidth));
                    }
                    catch (Exception Ex) when (Ex is IOException or ArgumentOutOfRangeException)

                    {
                        break;

                    }

                    if (InputHandleValid)

                    {
                        for (int DrainAttempt = 0; DrainAttempt < 64; DrainAttempt++)

                        {
                            InputRecord PendingRecord = default;
                            uint PendingAvailable;

                            if (
                                !PeekConsoleInputW(
                                    InputHandle,
                                    ref PendingRecord,
                                    1,
                                    out PendingAvailable
                                )
                                || PendingAvailable == 0
                            )

                            {
                                break;

                            }

                            if (
                                !ReadConsoleInputW(
                                    InputHandle,
                                    ref PendingRecord,
                                    1,
                                    out _
                                )
                            )

                            {
                                break;

                            }

                            if (
                                CancelRequested != null
                                && !CancelRequestedInvoked
                                && PendingRecord.EventType == KeyEventRecordType
                                && PendingRecord.KeyEvent.KeyDown
                                && PendingRecord.KeyEvent.VirtualKeyCode
                                    == VirtualKeyEscape
                            )

                            {
                                CancelRequestedInvoked = true;

                                CancelRequested();
                            }

                        }

                    }

                    if (Operation.IsCompleted)

                    {
                        break;

                    }

                    Thread.Sleep(100);
                }

                if (InputHandleValid)

                {
                    for (int DrainAttempt = 0; DrainAttempt < 256; DrainAttempt++)

                    {
                        InputRecord PendingRecord = default;
                        uint PendingAvailable;

                        if (
                            !PeekConsoleInputW(
                                InputHandle,
                                ref PendingRecord,
                                1,
                                out PendingAvailable
                            )
                            || PendingAvailable == 0
                        )

                        {
                            break;

                        }

                        _ = ReadConsoleInputW(
                            InputHandle,
                            ref PendingRecord,
                            1,
                            out _
                        );

                    }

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
            Func<IReadOnlyList<Option>?>? OptionsProvider = null
        )

        {
            if (MenuOptions.Count == 0)

            {
                throw new ArgumentException("At least one menu option is required.", nameof(MenuOptions));

            }

            IReadOnlyList<Option> CurrentOptions = MenuOptions;
            int Number = 0;

            Painter.SetCursorVisible(IsVisible: false);
            Painter.EnterFullscreen();

            nint InputHandle = GetStdHandle(-10);
            bool InputHandleValid =
                InputHandle != IntPtr.Zero && InputHandle != new IntPtr(-1);

            try

            {
                Render(Number, CurrentOptions);

                int LastWidth = Painter.SafeWindowWidth();
                int LastHeight = Painter.SafeWindowHeight();
                long LastOptionsRefreshTick = Environment.TickCount64;

                int PendingWidth = LastWidth;
                int PendingHeight = LastHeight;
                long PendingSinceTick = Environment.TickCount64;

                bool PendingSizeSettled()

                {
                    int Width = Painter.SafeWindowWidth();
                    int Height = Painter.SafeWindowHeight();

                    if (Width == LastWidth && Height == LastHeight)

                    {
                        PendingWidth = Width;
                        PendingHeight = Height;
                        PendingSinceTick = Environment.TickCount64;

                        return false;

                    }

                    if (Width != PendingWidth || Height != PendingHeight)

                    {
                        PendingWidth = Width;
                        PendingHeight = Height;
                        PendingSinceTick = Environment.TickCount64;

                        return false;

                    }

                    return Environment.TickCount64 - PendingSinceTick >= 250;

                }

                bool ActivateSelected(out Option? ActivatedOption)

                {
                    ActivatedOption = null;

                    if (EnterHandler == null)

                    {
                        return true;

                    }

                    Option SelectedOption = CurrentOptions[Number];

                    if (!EnterHandler(SelectedOption))

                    {
                        ActivatedOption = SelectedOption;

                        return true;

                    }

                    if (OptionsProvider != null)

                    {
                        IReadOnlyList<Option>? RefreshedOptions = OptionsProvider();

                        if (RefreshedOptions == null)

                        {
                            ActivatedOption = CurrentOptions[Number];

                            return true;

                        }

                        CurrentOptions = RefreshedOptions;

                        if (Number >= CurrentOptions.Count)

                        {
                            Number = CurrentOptions.Count - 1;

                        }

                    }

                    Render(Number, CurrentOptions);

                    return false;

                }

                bool TryHandleMouse(MouseEventRecord Mouse, out Option? ActivatedOption)

                {
                    ActivatedOption = null;

                    if ((Mouse.EventFlags & MouseWheelFlag) != 0)

                    {
                        return false;

                    }

                    if ((Mouse.EventFlags & MouseDoubleClickFlag) != 0)

                    {
                        return false;

                    }

                    if (
                        (Mouse.EventFlags & MouseMovedFlag) != 0
                        || (Mouse.EventFlags & MouseHorizontalWheelFlag) != 0
                        || (Mouse.ButtonState & 1) == 0
                    )

                    {
                        return false;

                    }

                    int BufferMouseY = Mouse.MouseY + Painter.SafeWindowTop();
                    bool ControlPressed =
                        (
                            Mouse.ControlKeyState
                            & (LeftControlPressedState | RightControlPressedState)
                        ) != 0;

                    if (
                        ControlPressed
                        && Painter.OwnerSecretRow >= 0
                        && BufferMouseY == Painter.OwnerSecretRow
                    )

                    {
                        string? Secret = Service.OwnerSecretDisplay();

                        if (Secret != null && Clipboard.TryCopy(Secret))

                        {
                            App.Information("Owner secret copied to clipboard.");
                        }

                        Render(Number, CurrentOptions);

                        return false;

                    }

                    int ClickedIndex = OptionRows.IndexOf(BufferMouseY);

                    if (ClickedIndex < 0)

                    {
                        return false;

                    }

                    Number = ClickedIndex;

                    return ActivateSelected(out ActivatedOption);

                }

                while (true)

                {
                    InputRecord Record = default;
                    uint RecordsAvailable = 0;
                    bool HasRecord =
                        InputHandleValid
                        && PeekConsoleInputW(InputHandle, ref Record, 1, out RecordsAvailable)
                        && RecordsAvailable > 0;

                    if (!HasRecord)

                    {
                        if (PendingSizeSettled())

                        {
                            LastWidth = PendingWidth;
                            LastHeight = PendingHeight;

                            if (OptionsProvider != null)

                            {
                                IReadOnlyList<Option>? ResizedOptions = OptionsProvider();

                                if (ResizedOptions == null)

                                {
                                    return CurrentOptions[Number];

                                }

                                CurrentOptions = ResizedOptions;

                                if (Number >= CurrentOptions.Count)

                                {
                                    Number = CurrentOptions.Count - 1;

                                }

                            }

                            Render(Number, CurrentOptions);
                        }

                        if (
                            OptionsProvider != null
                            && Environment.TickCount64 - LastOptionsRefreshTick >= 1000
                        )

                        {
                            LastOptionsRefreshTick = Environment.TickCount64;

                            IReadOnlyList<Option>? RefreshedOptions = OptionsProvider();

                            if (RefreshedOptions == null)

                            {
                                return CurrentOptions[Number];

                            }

                            bool OptionsChanged =
                                RefreshedOptions.Count != CurrentOptions.Count;

                            for (
                                int OptionIndex = 0;
                                !OptionsChanged && OptionIndex < RefreshedOptions.Count;
                                OptionIndex++
                            )

                            {
                                if (!RefreshedOptions[OptionIndex].Equals(CurrentOptions[OptionIndex]))

                                {
                                    OptionsChanged = true;

                                }

                            }

                            if (OptionsChanged)

                            {
                                CurrentOptions = RefreshedOptions;

                                if (Number >= CurrentOptions.Count)

                                {
                                    Number = CurrentOptions.Count - 1;

                                }

                                Render(Number, CurrentOptions);
                            }

                        }

                        Thread.Sleep(50);

                        continue;

                    }

                    uint RecordsRead = 0;

                    if (
                        !ReadConsoleInputW(InputHandle, ref Record, 1, out RecordsRead)
                        || RecordsRead == 0
                    )

                    {
                        return CurrentOptions[CurrentOptions.Count - 1];

                    }

                    if (Record.EventType == WindowBufferSizeEventType)

                    {
                        _ = PendingSizeSettled();

                        continue;

                    }

                    if (Record.EventType == MouseEventRecordType)

                    {
                        if (TryHandleMouse(Record.MouseEvent, out Option? MouseActivatedOption))

                        {
                            return MouseActivatedOption ?? CurrentOptions[Number];

                        }

                        continue;

                    }

                    if (Record.EventType != KeyEventRecordType || !Record.KeyEvent.KeyDown)

                    {
                        continue;

                    }

                    ushort VirtualKeyCode = Record.KeyEvent.VirtualKeyCode;
                    bool ShiftPressed =
                        (Record.KeyEvent.ControlKeyState & ShiftPressedControlState) != 0;

                    if (VirtualKeyCode == VirtualKeyUp)

                    {
                        Number = (Number - 1 + CurrentOptions.Count) % CurrentOptions.Count;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyDown)

                    {
                        Number = (Number + 1) % CurrentOptions.Count;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab && ShiftPressed)

                    {
                        Number = (Number - 1 + CurrentOptions.Count) % CurrentOptions.Count;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab)

                    {
                        Number = (Number + 1) % CurrentOptions.Count;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyHome)

                    {
                        Number = 0;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyEnd)

                    {
                        Number = CurrentOptions.Count - 1;

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageDown)

                    {
                        Number = Math.Min(CurrentOptions.Count - 1, Number + 10);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageUp)

                    {
                        Number = Math.Max(0, Number - 10);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyReturn)

                    {
                        if (ActivateSelected(out Option? ActivatedOption))

                        {
                            return ActivatedOption ?? CurrentOptions[Number];

                        }

                    }

                }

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

            if (ShowBanner)

            {
                Console.WriteLine();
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

            int WindowHeight = Painter.SafeWindowHeight();
            int FooterLines = WindowHeight < 32 ? 9 : WindowHeight < 34 ? 10 : 11;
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

            int Number = DisplayEntries.Count - ScreenNotice.BlankBeforeLastCount;
            bool Flag = false;
            Severity PreviousSeverity = Severity.Information;

            for (int Index = 0; Index < DisplayEntries.Count; Index++)

            {
                bool IsRequestEntry = DisplayEntries[Index].Message.EndsWith(
                    "requested.",
                    StringComparison.Ordinal
                );
                bool IsStopEntry = DisplayEntries[Index].Message.StartsWith(
                    "Stop requested.",
                    StringComparison.Ordinal
                );
                bool SeverityChanged = Flag && DisplayEntries[Index].Severity != PreviousSeverity;

                if (ScreenNotice.BlankBeforeLastCount > 0 && Index == Number && Index > 0)

                {
                    Console.WriteLine();
                }
                else if ((IsRequestEntry || IsStopEntry || SeverityChanged) && Flag)

                {
                    Console.WriteLine();
                }

                WriteEntry(DisplayEntries[Index]);

                PreviousSeverity = DisplayEntries[Index].Severity;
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
            OptionRows.Clear();

            for (int Index = 0; Index < MenuOptions.Count; Index++)

            {
                Option Option = MenuOptions[Index];
                bool Flag = Index == SelectedIndex;
                string Value = Flag ? ">" : " ";
                string Value2 = $"{Value} [{Option.OptionKey}]: {Option.OptionLabel}";
                ConsoleColor BaseColor = Flag ? ConsoleColor.DarkYellow : Console.ForegroundColor;

                OptionRows.Add(Console.CursorTop);
                WriteOptionText(Value2, BaseColor);
                Console.WriteLine();

                bool IsBeforeBack =
                    Index + 1 < MenuOptions.Count
                    && string.Equals(
                        MenuOptions[Index + 1].OptionLabel,
                        "Back",
                        StringComparison.Ordinal
                    );
                bool IsBeforeReturn =
                    Index + 1 < MenuOptions.Count
                    && string.Equals(
                        MenuOptions[Index + 1].OptionLabel,
                        "Return to Menu",
                        StringComparison.Ordinal
                    );

                if (
                    IsBeforeBack
                    || IsBeforeReturn
                    || (
                        Painter.SafeWindowHeight() >= 30
                        && IsGroupSeparator(MenuOptions.Count, Option)
                        && MenuOptions[0].OptionLabel == "Start Server"
                    )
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
            return MenuCount == 7
                && (Option.OptionKey == "2" || Option.OptionKey == "4" || Option.OptionKey == "6");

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
            int Number = TimeText.Length + 1;
            int Width = Math.Max(20, GetContentWidth() - Number - Text.Length - 1);
            ConsoleColor ForegroundColor = Console.ForegroundColor;

            Console.ForegroundColor = ConsoleColor.Cyan;

            Console.Write(TimeText);

            Console.ForegroundColor = ForegroundColor;

            Console.Write(" ");

            Console.ForegroundColor = GetSeverityColor(Entry.Severity);

            Console.Write(Text);

            Console.ForegroundColor = ForegroundColor;

            Console.Write(" ");
            WriteRichText(BuildMessageSegments(Entry.Message), Width, new string(' ', Number));
            Console.WriteLine();
        }

        private static List<MessageSegment> BuildMessageSegments(string Message)

        {
            List<MessageSegment> List = [];
            int Number = 0;

            foreach (Match Item in AssignmentPattern().Matches(Message))

            {
                if (Item.Index > Number)

                {
                    int Number2 = Number;

                    List.Add(new MessageSegment(Message[Number2..Item.Index], null));
                }

                List.Add(new MessageSegment(Item.Groups["Key"].Value, null));
                List.Add(new MessageSegment(" = ", null));
                List.Add(new MessageSegment(Item.Groups["Value"].Value.Trim(), ConsoleColor.Cyan));

                Number = Item.Index + Item.Length;

            }

            if (Number < Message.Length)

            {
                List.Add(new MessageSegment(Message[Number..], null));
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
            int Number = 0;
            bool Flag = false;

            foreach (List<MessageSegment> Item in List)

            {
                int Number2 = 0;

                foreach (MessageSegment Item2 in Item)

                {
                    Number2 += Item2.Text.Length;

                }

                if (Flag && Number + 1 + Number2 > Width)

                {
                    Console.WriteLine();
                    Console.Write(Indent);

                    Number = Indent.Length;
                    Flag = false;

                }

                if (Flag)

                {
                    Console.Write(' ');

                    Number++;

                }

                foreach (MessageSegment Item3 in Item)

                {
                    Console.ForegroundColor = Item3.Color ?? ForegroundColor;

                    Console.Write(Item3.Text);
                }

                Number += Number2;
                Flag = true;

            }

            Console.ForegroundColor = ForegroundColor;

        }

        private static List<List<MessageSegment>> MergeAssignments(List<List<MessageSegment>> Words)

        {
            List<List<MessageSegment>> List = [];

            for (int Index = 0; Index < Words.Count; Index++)

            {
                List<MessageSegment> List2 = Words[Index];

                if (
                    List2.Count == 1
                    && string.Equals(List2[0].Text, "=", StringComparison.Ordinal)
                    && List.Count > 0
                    && Index + 1 < Words.Count
                )

                {
                    List<MessageSegment> List3 = [.. List[^1]];

                    List3.Add(new MessageSegment(" = ", null));
                    List3.AddRange(Words[Index + 1]);
                    List[^1] = List3;

                    Index++;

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

                foreach (char Character in Text)

                {
                    if (Character == ' ')

                    {
                        FlushWord();

                        continue;

                    }

                    if (CurrentColor != Segment.Color)

                    {
                        FlushPiece();

                        CurrentColor = Segment.Color;

                    }

                    _ = CurrentText.Append(Character);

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

        private static ConsoleColor GetSeverityColor(Severity Entry)

        {
            return Entry switch

            {
                Severity.Warning => ConsoleColor.Yellow,
                Severity.Error => ConsoleColor.Red,
                Severity.Information => ConsoleColor.Green,
                _ => ConsoleColor.Green,
            };

        }

    }

}
