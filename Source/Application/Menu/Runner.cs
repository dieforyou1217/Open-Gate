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

        private static bool UserScrolledDown;
        private static readonly List<int> OptionRows = [];
        private const ushort KeyEventRecordType = 0x0001;
        private const ushort MouseEventRecordType = 0x0002;
        private const ushort WindowBufferSizeEventType = 0x0004;
        private const uint MouseWheelFlag = 0x0004;
        private const uint MouseDoubleClickFlag = 0x0002;
        private const uint MouseHorizontalWheelFlag = 0x0008;

        // MOUSE_MOVED: a press-and-drag emits move records with the
        // button bit still set; treating them as clicks would toggle
        // every row crossed.

        private const uint MouseMovedFlag = 0x0001;
        private const uint ShiftPressedControlState = 0x0010;
        private const ushort VirtualKeyEscape = 0x1B;
        private const ushort VirtualKeyReturn = 0x0D;
        private const uint LeftControlPressedState = 0x0008;
        private const uint RightControlPressedState = 0x0004;
        private const ushort VirtualKeyTab = 0x09;
        private const ushort VirtualKeyPageUp = 0x21;
        private const ushort VirtualKeyPageDown = 0x22;
        private const ushort VirtualKeyEnd = 0x23;
        private const ushort VirtualKeyHome = 0x24;
        private const ushort VirtualKeyUp = 0x26;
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
            if (InitialOptions == null)
            {
                return new Option("0", string.Empty);
            }
            return Run(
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
            // Long-running actions (tunnel start can take seconds) must not
            // leave the user staring at the blank main console buffer after
            // the menu exits fullscreen. Stay in the alternate screen, paint
            // the title once, then rewrite only the spinner line in place
            // each tick: full-screen redraws every 100 ms flicker and smear.
            // Faults surface through the caller's await, not here.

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
                        // Terminal too small or gone; stop animating but let
                        // the caller's await observe the real result.

                        break;
                    }
                    if (InputHandleValid)
                    {
                        // Drain queued input so stale keys/clicks cannot
                        // activate the next menu; Esc is the one key a busy
                        // screen acts on (cancel, when the caller allows it).

                        for (int DrainAttempt = 0; DrainAttempt < 64; DrainAttempt++)
                        {
                            InputRecord PendingRecord = default;
                            uint PendingAvailable = 0;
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
                            uint PendingRead = 0;
                            if (
                                !ReadConsoleInputW(
                                    InputHandle,
                                    ref PendingRecord,
                                    1,
                                    out PendingRead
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
                    // Discard everything queued while the busy screen
                    // was up (keys and mouse records alike) so stale
                    // input cannot activate the next menu. The drain
                    // must not stop at the first non-mouse record —
                    // keys queued behind mouse records would leak into
                    // the following notice/menu.

                    for (int DrainAttempt = 0; DrainAttempt < 256; DrainAttempt++)
                    {
                        InputRecord PendingRecord = default;
                        uint PendingAvailable = 0;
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
                        uint PendingRead = 0;
                        _ = ReadConsoleInputW(
                            InputHandle,
                            ref PendingRecord,
                            1,
                            out PendingRead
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
            int Num = 0;
            Painter.SetCursorVisible(IsVisible: false);
            Painter.EnterFullscreen();
            nint InputHandle = GetStdHandle(-10);
            bool InputHandleValid =
                InputHandle != IntPtr.Zero && InputHandle != new IntPtr(-1);
            try
            {
                Render(Num, CurrentOptions);
                int LastWidth = Painter.SafeWindowWidth();
                int LastHeight = Painter.SafeWindowHeight();
                long LastOptionsRefreshTick = Environment.TickCount64;
                // Resize renders are debounced: terminal size reports
                // can flap during window creation, drag-resize, and
                // scrollbar appearance, and re-rendering on every flap
                // makes the menu visibly churn. A new size must hold
                // steady for 250 ms before it is applied.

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
                    Option SelectedOption = CurrentOptions[Num];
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
                            ActivatedOption = CurrentOptions[Num];
                            return true;
                        }
                        CurrentOptions = RefreshedOptions;
                        if (Num >= CurrentOptions.Count)
                        {
                            Num = CurrentOptions.Count - 1;
                        }
                    }
                    Render(Num, CurrentOptions);
                    return false;
                }

                bool TryHandleMouse(MouseEventRecord Mouse, out Option? ActivatedOption)
                {
                    ActivatedOption = null;
                    if ((Mouse.EventFlags & MouseWheelFlag) != 0)
                    {
                        // Mouse scrolling never moves the selection.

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
                    // Mouse reports use screen (viewport) coordinates;
                    // OptionRows and OwnerSecretRow are buffer rows from
                    // Console.CursorTop. When the buffer is scrolled
                    // (content taller than the window), the two differ
                    // by the scroll offset and clicks would land rows
                    // away from their targets.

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
                        // Ctrl+click on the Owner Secret footer line copies
                        // it, like clicking a link: no console text
                        // selection in the fullscreen buffer is needed.

                        string? Secret = Service.OwnerSecretDisplay();
                        if (Secret != null && Clipboard.TryCopy(Secret))
                        {
                            App.Info("Owner secret copied to clipboard.");
                        }
                        Render(Num, CurrentOptions);
                        return false;
                    }
                    int ClickedIndex = OptionRows.IndexOf(BufferMouseY);
                    if (ClickedIndex < 0)
                    {
                        return false;
                    }
                    Num = ClickedIndex;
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
                        // Poll the terminal size so a settled resize
                        // re-renders; input records are read below.

                        if (PendingSizeSettled())
                        {
                            LastWidth = PendingWidth;
                            LastHeight = PendingHeight;
                            if (OptionsProvider != null)
                            {
                                IReadOnlyList<Option>? ResizedOptions = OptionsProvider();
                                if (ResizedOptions == null)
                                {
                                    return CurrentOptions[Num];
                                }
                                CurrentOptions = ResizedOptions;
                                if (Num >= CurrentOptions.Count)
                                {
                                    Num = CurrentOptions.Count - 1;
                                }
                            }
                            Render(Num, CurrentOptions);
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
                                return CurrentOptions[Num];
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
                                if (Num >= CurrentOptions.Count)
                                {
                                    Num = CurrentOptions.Count - 1;
                                }
                                Render(Num, CurrentOptions);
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
                        // Applied by the poll path once the new size has
                        // held steady (see PendingSizeSettled); rendering
                        // on every buffer-size event during a drag or
                        // window-creation settle only churns the screen.

                        _ = PendingSizeSettled();
                        continue;
                    }
                    if (Record.EventType == MouseEventRecordType)
                    {
                        if (TryHandleMouse(Record.MouseEvent, out Option? MouseActivatedOption))
                        {
                            return MouseActivatedOption ?? CurrentOptions[Num];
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
                        Num = (Num - 1 + CurrentOptions.Count) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyDown)
                    {
                        Num = (Num + 1) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab && ShiftPressed)
                    {
                        Num = (Num - 1 + CurrentOptions.Count) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab)
                    {
                        Num = (Num + 1) % CurrentOptions.Count;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyHome)
                    {
                        Num = 0;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyEnd)
                    {
                        Num = CurrentOptions.Count - 1;
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageDown)
                    {
                        Num = Math.Min(CurrentOptions.Count - 1, Num + 10);
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageUp)
                    {
                        Num = Math.Max(0, Num - 10);
                        Render(Num, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyReturn)
                    {
                        if (ActivateSelected(out Option? ActivatedOption))
                        {
                            return ActivatedOption ?? CurrentOptions[Num];
                        }
                    }
                    // All other input (including key releases) is ignored:
                    // it never moves the selection and never re-renders.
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
                // Breathing room between the banner and the first option
                // at every window height (replaces the banner's own
                // trailing blank, so tall windows are unchanged).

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
            // Footer rows at full height: hint (0 below 32 rows, 1 at
            // 32-33, 2 at 34+) + version/blank (2) + server/tunnel (2) +
            // owner blank+line (2) + diagnostics (0-1, present only when
            // a diagnostic exists) + credits blank+line (the blank only
            // at 30+ rows). The estimate below (9/10/11 by height) keeps
            // slack over the minimum so a present diagnostics line
            // cannot push the options off-screen.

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
            OptionRows.Clear();
            for (int I = 0; I < MenuOptions.Count; I++)
            {
                Option Option = MenuOptions[I];
                bool Flag = I == SelectedIndex;
                string Value = Flag ? ">" : " ";
                string Value2 = $"{Value} [{Option.OptionKey}]: {Option.OptionLabel}";
                ConsoleColor BaseColor = Flag ? ConsoleColor.DarkYellow : Console.ForegroundColor;
                OptionRows.Add(Console.CursorTop);
                WriteOptionText(Value2, BaseColor);
                Console.WriteLine();
                bool IsBeforeBack =
                    I + 1 < MenuOptions.Count
                    && string.Equals(
                        MenuOptions[I + 1].OptionLabel,
                        "Back",
                        StringComparison.Ordinal
                    );
                bool IsBeforeReturn =
                    I + 1 < MenuOptions.Count
                    && string.Equals(
                        MenuOptions[I + 1].OptionLabel,
                        "Return to Menu",
                        StringComparison.Ordinal
                    );
                if (
                    IsBeforeBack
                    || IsBeforeReturn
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
