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
        private static int FirstVisibleOption;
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
            Status TunnelStatus,
            bool ShowHeaderDivider = false,
            Func<string?>? GetCtrlClickCopyText = null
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
                        TunnelStatus,
                        ShowHeaderDivider
                    );
                },
                HandleEnter,
                GetOptions,
                GetCtrlClickCopyText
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
                int ConsecutiveDrawFailures = 0;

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

                        if (WindowHeight >= 3)

                        {
                            Console.SetCursorPosition(0, DetailRow);
                            Console.Write(Detail.PadRight(DetailWidth));
                        }
                    }
                    catch (Exception Ex) when (Ex is IOException or ArgumentOutOfRangeException)

                    {
                        if (++ConsecutiveDrawFailures >= 10)

                        {
                            break;

                        }

                        Thread.Sleep(100);

                        continue;

                    }

                    ConsecutiveDrawFailures = 0;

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
            Func<IReadOnlyList<Option>?>? OptionsProvider = null,
            Func<string?>? GetCtrlClickCopyText = null
        )

        {
            if (MenuOptions.Count == 0)

            {
                throw new ArgumentException("At least one menu option is required.", nameof(MenuOptions));

            }

            IReadOnlyList<Option> CurrentOptions = MenuOptions;
            int Number = 0;
            for (int StartIndex = 0; StartIndex < CurrentOptions.Count; StartIndex++)
            {
                if (CurrentOptions[StartIndex].Selectable)
                {
                    Number = StartIndex;
                    break;
                }
            }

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

                bool IsSelectable(int Index)
                {
                    return Index >= 0 && Index < CurrentOptions.Count && CurrentOptions[Index].Selectable;
                }


                int Move(int Start, int Direction)
                {
                    if (CurrentOptions.Count == 0)
                    {
                        return 0;
                    }

                    int Index = Start;
                    for (int Step = 0; Step < CurrentOptions.Count; Step++)
                    {
                        Index = (Index + Direction + CurrentOptions.Count) % CurrentOptions.Count;
                        if (CurrentOptions[Index].Selectable)
                        {
                            return Index;
                        }
                    }

                    return Start;
                }

                void ApplyRefreshedOptions(IReadOnlyList<Option> RefreshedOptions)
                {
                    Option PreviousSelected = CurrentOptions[Number];
                    CurrentOptions = RefreshedOptions;
                    int AnchoredIndex = -1;
                    for (int AnchorIndex = 0; AnchorIndex < CurrentOptions.Count; AnchorIndex++)
                    {
                        if (CurrentOptions[AnchorIndex].Equals(PreviousSelected))
                        {
                            AnchoredIndex = AnchorIndex;
                            break;
                        }
                    }
                    int NextIndex = AnchoredIndex >= 0
                        ? AnchoredIndex
                        : Math.Min(Number, CurrentOptions.Count - 1);
                    if (NextIndex >= 0 && NextIndex < CurrentOptions.Count && !CurrentOptions[NextIndex].Selectable)
                    {
                        int Forward = NextIndex;
                        bool Found = false;
                        for (int Step = 0; Step < CurrentOptions.Count; Step++)
                        {
                            int Candidate = (NextIndex + Step) % CurrentOptions.Count;
                            if (CurrentOptions[Candidate].Selectable)
                            {
                                Forward = Candidate;
                                Found = true;
                                break;
                            }
                        }
                        NextIndex = Found ? Forward : Math.Clamp(NextIndex, 0, CurrentOptions.Count - 1);
                    }
                    Number = NextIndex;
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

                        ApplyRefreshedOptions(RefreshedOptions);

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

                    int BufferMouseY = Mouse.MouseY;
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

                    if (ControlPressed && GetCtrlClickCopyText != null)

                    {
                        string? CopyText = GetCtrlClickCopyText();

                        if (!string.IsNullOrEmpty(CopyText) && Clipboard.TryCopy(CopyText))

                        {
                            App.Information("Logs copied to clipboard.");
                        }

                        Render(Number, CurrentOptions);

                        return false;

                    }

                    int ClickedIndex = OptionRows.IndexOf(BufferMouseY);

                    if (ClickedIndex < 0)

                    {
                        return false;

                    }

                    ClickedIndex += FirstVisibleOption;

                    if (!CurrentOptions[ClickedIndex].Selectable)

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

                                ApplyRefreshedOptions(ResizedOptions);

                            }

                            Render(Number, CurrentOptions);
                        }

                        if (
                            OptionsProvider != null
                            && Environment.TickCount64 - LastOptionsRefreshTick >= 100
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
                                ApplyRefreshedOptions(RefreshedOptions);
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
                        OptionRows.Clear();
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
                        Number = Move(Number, -1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyDown)

                    {
                        Number = Move(Number, 1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab && ShiftPressed)

                    {
                        Number = Move(Number, -1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyTab)

                    {
                        Number = Move(Number, 1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyHome)

                    {
                        Number = Move(-1, 1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyEnd)

                    {
                        Number = Move(CurrentOptions.Count, -1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageDown)

                    {
                        int Target = Math.Min(CurrentOptions.Count - 1, Number + 10);
                        Number = IsSelectable(Target) ? Target : Move(Target, -1);

                        Render(Number, CurrentOptions);
                    }
                    else if (VirtualKeyCode == VirtualKeyPageUp)

                    {
                        int Target = Math.Max(0, Number - 10);
                        Number = IsSelectable(Target) ? Target : Move(Target, 1);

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
            Status TunnelStatus,
            bool ShowHeaderDivider = false
        )

        {
            BeginRender();

            if (ShowBanner)

            {
                Painter.WriteBanner();
                Console.WriteLine();
            }
            else if (!string.IsNullOrWhiteSpace(HeaderText))

            {
                ConsoleColor ForegroundColor = Console.ForegroundColor;
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine(HeaderText);
                Console.ForegroundColor = ForegroundColor;
            }

            if (ShowBanner && !string.IsNullOrWhiteSpace(HeaderText))

            {
                Painter.WriteStatus(HeaderText, ConsoleColor.DarkGray);
            }

            if (ShowBanner || ShowHeaderDivider)

            {
                Console.ForegroundColor = ConsoleColor.DarkGray;
                Painter.WriteDivider();
                Console.ResetColor();

                if (!ShowBanner)
                {
                    Console.WriteLine();
                }
            }
            else if (!string.IsNullOrWhiteSpace(HeaderText))

            {
                Console.WriteLine();
            }

            int HeaderLines = ShowBanner
                ? 9 + (string.IsNullOrWhiteSpace(HeaderText) ? 0 : 1)
                : (string.IsNullOrWhiteSpace(HeaderText) ? 0 : 1)
                    + (ShowHeaderDivider ? 2 : 0)
                    + (!ShowHeaderDivider && !string.IsNullOrWhiteSpace(HeaderText) ? 1 : 0);
            int WindowHeight = Painter.SafeWindowHeight();
            int FooterLineBudget = 8 + (WindowHeight >= 32 ? 1 : 0);
            int OptionsBudget =
                WindowHeight - HeaderLines - FooterLineBudget - (ShowBanner ? 0 : 1);

            WriteOptions(MenuOptions, SelectedIndex, OptionsBudget, TrailingGap: !ShowBanner);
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
            WriteOptions(MenuOptions, SelectedIndex, int.MaxValue);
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

        private static void WriteOptions(
            IReadOnlyList<Option> MenuOptions,
            int SelectedIndex,
            int OptionsBudget,
            bool TrailingGap = true
        )

        {
            OptionRows.Clear();
            int SeparatorMode = 0;

            bool AutoSeparators =
                Painter.SafeWindowHeight() >= 30
                && MenuOptions.Count > 0
                && MenuOptions[0].OptionLabel == "Start Server";

            int SeparatorRows(int Mode)

            {
                int Rows = 0;

                for (int Index = 0; Index < MenuOptions.Count - 1; Index++)

                {
                    if (
                        IsUnconditionalSeparator(MenuOptions, Index)
                        || (Mode > 0 && IsGroupSeparator(Mode, MenuOptions.Count, Index))
                    )
                    {
                        Rows++;
                    }

                }

                return Rows;
            }

            if (AutoSeparators)

            {
                for (int Mode = 3; Mode >= 1; Mode--)
                {
                    if (MenuOptions.Count + SeparatorRows(Mode) <= OptionsBudget)
                    {
                        SeparatorMode = Mode;

                        break;
                    }
                }
            }

            (int FirstVisible, int LastVisible) = ComputeVisibleWindow(
                MenuOptions.Count,
                SelectedIndex,
                OptionsBudget
            );
            FirstVisibleOption = FirstVisible;

            for (int Index = FirstVisible; Index < LastVisible; Index++)

            {
                Option Option = MenuOptions[Index];
                bool Flag = Index == SelectedIndex;
                string Value = Flag ? ">" : " ";
                string Value2 = Option.OptionKey.Length == 0
                    ? $"{Value} {Option.OptionLabel}"
                    : $"{Value} [{Option.OptionKey}]: {Option.OptionLabel}";
                ConsoleColor BaseColor = Flag
                    ? ConsoleColor.DarkYellow
                    : Option.Color ?? Console.ForegroundColor;

                OptionRows.Add(Console.CursorTop);
                WriteOptionText(Value2, BaseColor, Option.Error, Option.Color != null && !Flag);
                Console.WriteLine();

                bool UnconditionalSeparator = IsUnconditionalSeparator(MenuOptions, Index);

                if (
                    UnconditionalSeparator
                    || (
                        SeparatorMode > 0
                        && IsGroupSeparator(SeparatorMode, MenuOptions.Count, Index)
                    )
                )

                {
                    Console.WriteLine();
                }

            }

            if (TrailingGap)
            {
                Console.WriteLine();
            }

        }

        internal static (int First, int Last) ComputeVisibleWindow(
            int Count,
            int SelectedIndex,
            int OptionsBudget
        )

        {
            int Visible = OptionsBudget == int.MaxValue ? Count : Math.Max(1, OptionsBudget);
            int FirstVisible = 0;

            if (Count > Visible)

            {
                FirstVisible = Math.Clamp(SelectedIndex - (Visible / 2), 0, Count - Visible);

                if (SelectedIndex < FirstVisible)

                {
                    FirstVisible = SelectedIndex;
                }

                if (SelectedIndex >= FirstVisible + Visible)

                {
                    FirstVisible = SelectedIndex - Visible + 1;
                }
            }

            return (FirstVisible, Math.Min(Count, FirstVisible + Visible));
        }

        private static void WriteFlaggedOptionText(string Text)

        {
            bool IsError = Text.Contains("[ERROR]", StringComparison.Ordinal);
            string LevelColor = IsError ? "\u001b[91m" : "\u001b[38;2;203;166;247m";
            int TagStart = Text.IndexOf('[');
            int TagEnd = TagStart >= 0 ? Text.IndexOf(']', TagStart + 1) : -1;
            int TimeStart = -1;

            for (int Index = 0; Index + 8 <= Text.Length && Index < 4; Index++)

            {
                if (
                    char.IsDigit(Text[Index])
                    && char.IsDigit(Text[Index + 1])
                    && Text[Index + 2] == ':'
                    && char.IsDigit(Text[Index + 3])
                    && char.IsDigit(Text[Index + 4])
                    && Text[Index + 5] == ':'
                    && char.IsDigit(Text[Index + 6])
                    && char.IsDigit(Text[Index + 7])
                )
                {
                    TimeStart = Index;
                    break;
                }
            }

            StringBuilder Builder = new();
            int BodyStart = 0;

            if (TimeStart >= 0)
            {
                Builder.Append(Text, 0, TimeStart).Append("\u001b[94m");
                Builder.Append(Text, TimeStart, 8);
                BodyStart = TimeStart + 8;
            }

            if (TagStart >= BodyStart && TagEnd > TagStart)
            {
                Builder.Append(Text, BodyStart, TagStart - BodyStart).Append("\u001b[97m[");
                Builder.Append(LevelColor).Append(Text, TagStart + 1, TagEnd - TagStart - 1);
                Builder.Append("\u001b[97m]").Append(LevelColor);
                BodyStart = TagEnd + 1;
            }

            Builder.Append(ColorFlaggedVariables(Text[BodyStart..], LevelColor)).Append("\u001b[0m");
            Console.Write(Builder.ToString());
            Console.Write(' ');
        }

        private static string ColorFlaggedVariables(string Body, string LevelColor)

        {
            (int Start, int Length)? MatchColonLabel(int Start, int SegmentEnd)

            {
                if (Start >= SegmentEnd || !char.IsLetter(Body[Start]))
                {

                    return null;

                }

                int Index = Start;
                int Spaces = 0;

                while (
                    Index < SegmentEnd
                    && (
                        char.IsLetterOrDigit(Body[Index])
                        || Body[Index] is ' ' or '/' or '#' or '-' or '.'
                    )
                )
                {
                    if (Body[Index] == ' ')
                    {
                        Spaces++;
                    }

                    Index++;
                }

                while (Index > Start && Body[Index - 1] == ' ')
                {
                    Index--;
                }

                int Length = Index - Start;

                if (
                    Length is < 1 or > 24
                    || Spaces > 2
                    || Index + 1 >= Body.Length
                    || Body[Index] != ':'
                    || Body[Index + 1] != ' '
                )
                {
                    return null;
                }

                return (Start, Length);

            }

            (int Start, int Length)? MatchAssignmentLabel(int Start, int SegmentEnd)

            {
                if (Start >= SegmentEnd || !char.IsLetter(Body[Start]))
                {

                    return null;

                }

                int Index = Start;

                while (Index < SegmentEnd && char.IsLetterOrDigit(Body[Index]))
                {
                    Index++;
                }

                if (
                    Index + 2 >= Body.Length
                    || Body[Index] != ' '
                    || Body[Index + 1] != '='
                    || Body[Index + 2] != ' '
                )
                {
                    return null;
                }

                return (Start, Index - Start);

            }

            List<(int Start, int End)> Segments = [];
            int Scan = 0;

            while (Scan < Body.Length)

            {
                int Start = Scan;
                while (Start < Body.Length && Body[Start] == ' ')
                {
                    Start++;
                }
                int End = Body.IndexOf(", ", Scan, StringComparison.Ordinal);
                if (End < 0)
                {
                    End = Body.Length;
                }
                Segments.Add((Start, End));
                if (End >= Body.Length)
                {
                    break;
                }
                Scan = End + 2;

            }

            int ColonLabelCount = 0;

            foreach ((int Start, int End) in Segments)

            {
                if (MatchColonLabel(Start, End) != null)
                {
                    ColonLabelCount++;
                }

            }

            StringBuilder Builder = new();
            int Cursor = 0;
            bool FirstSegment = true;

            foreach ((int Start, int End) in Segments)

            {

                (int Start, int Length)? Label = MatchAssignmentLabel(Start, End);

                if (Label == null && (FirstSegment || ColonLabelCount >= 2))
                {
                    Label = MatchColonLabel(Start, End);
                }

                if (Label != null)

                {
                    Builder.Append(Body, Cursor, Label.Value.Start - Cursor);
                    Builder.Append("\u001b[93m");
                    Builder.Append(Body, Label.Value.Start, Label.Value.Length);
                    Builder.Append(LevelColor);
                    Cursor = Label.Value.Start + Label.Value.Length;

                }

                FirstSegment = false;

            }

            Builder.Append(Body, Cursor, Body.Length - Cursor);

            return Builder.ToString();

        }


        private static void WriteOptionText(
            string Text,
            ConsoleColor BaseColor,
            bool Error,
            bool ExplicitColor = false
        )

        {
            if (Error)

            {

                WriteFlaggedOptionText(Text);

                return;

            }

            int Row = Console.CursorTop;

            Console.ForegroundColor = BaseColor;

            Console.Write(Text + " ");
            Console.ResetColor();
            for (int Index = 0; Index + 8 <= Text.Length; Index++)

            {
                if (
                    char.IsDigit(Text[Index])
                    && char.IsDigit(Text[Index + 1])
                    && Text[Index + 2] == ':'
                    && char.IsDigit(Text[Index + 3])
                    && char.IsDigit(Text[Index + 4])
                    && Text[Index + 5] == ':'
                    && char.IsDigit(Text[Index + 6])
                    && char.IsDigit(Text[Index + 7])
                )
                {
                    Painter.ApplyAttributes(Row, Index, 8, ConsoleColor.Blue);

                    break;
                }
            }

            int SearchFrom = 0;

            while (true)

            {
                int TagStart = Text.IndexOf('[', SearchFrom);

                if (TagStart < 0)

                {
                    break;

                }

                int TagEnd = Text.IndexOf(']', TagStart + 1);

                if (TagEnd <= TagStart + 1)

                {
                    SearchFrom = TagStart + 1;

                    continue;

                }

                string Tag = Text.Substring(TagStart + 1, TagEnd - TagStart - 1);
                ConsoleColor? TagColor = Tag switch

                {
                    "ON" => ConsoleColor.Green,
                    "OFF" => ConsoleColor.Red,
                    "LOCAL" => ConsoleColor.Green,
                    "SERVER" => ConsoleColor.Cyan,
                    "WARNING" => ConsoleColor.Yellow,
                    "ERROR" => ConsoleColor.Red,
                    "Read-File" or "Edit-File" or "Undo-Edit" => ConsoleColor.DarkGray,
                    "Read-Image" or "Read-PDF" or "Read-Notebook" => ConsoleColor.DarkGray,
                    "Read-Structured" or "Edit-Notebook" or "Edit-Symbol" => ConsoleColor.DarkGray,
                    "List-Directory" or "Grep" => ConsoleColor.DarkGray,
                    "Write-File" or "Move-File" or "Run-Command" or "Delete-File" => ConsoleColor.DarkGray,
                    "Manage-Process" or "Take-Screenshot" => ConsoleColor.DarkGray,
                    "Send-Input" => ConsoleColor.DarkGray,
                    "Create-Directory" => ConsoleColor.DarkGray,
                    _ => null,
                };

                if (TagColor != null)

                {
                    Painter.ApplyAttributes(Row, TagStart, 1, ConsoleColor.White);
                    Painter.ApplyAttributes(Row, TagStart + 1, Tag.Length, TagColor.Value);
                    Painter.ApplyAttributes(Row, TagEnd, 1, ConsoleColor.White);
                }

                SearchFrom = TagEnd + 1;
            }

            int LabelSearch = 0;
            int FirstLabelStart = -1;
            int FirstLabelLength = 0;

            while (LabelSearch < Text.Length)
            {
                int ColonIndex = Text.IndexOf(": ", LabelSearch, StringComparison.Ordinal);
                if (ColonIndex < 0)
                {
                    break;
                }

                int LabelStart = ColonIndex;
                while (LabelStart > 0 && Text[LabelStart - 1] != ',' && Text[LabelStart - 1] != ']' && !(Text[LabelStart - 1] == ' ' && LabelStart > 1 && Text[LabelStart - 2] == ' '))
                {
                    LabelStart--;
                }

                while (LabelStart < ColonIndex && Text[LabelStart] == ' ')
                {
                    LabelStart++;
                }

                int LabelLength = ColonIndex - LabelStart;
                if (LabelLength > 0 && LabelStart > 0)
                {
                    string Label = Text.Substring(LabelStart, LabelLength);
                    bool LooksLikeTime = LabelLength == 2 && char.IsDigit(Label[0]) && char.IsDigit(Label[1]);
                    if (!LooksLikeTime)
                    {
                        Painter.ApplyAttributes(Row, LabelStart, LabelLength, ConsoleColor.Yellow);

                        if (FirstLabelStart < 0)

                        {
                            FirstLabelStart = LabelStart;
                            FirstLabelLength = LabelLength;
                        }

                    }
                }

                LabelSearch = ColonIndex + 2;
            }

            int ValueStart = Text.IndexOf(": ", StringComparison.Ordinal);

            if (ExplicitColor && ValueStart >= 0)

            {
                ValueStart += 2;

                Painter.ApplyAttributes(Row, ValueStart, Text.Length - ValueStart, BaseColor);

            }

            if (ExplicitColor && FirstLabelStart >= 0)

            {
                Painter.ApplyAttributes(Row, FirstLabelStart, FirstLabelLength, BaseColor);
            }

        }

        private static bool IsUnconditionalSeparator(
            IReadOnlyList<Option> MenuOptions,
            int Index
        )

        {
            if (Index + 1 >= MenuOptions.Count)

            {
                return false;

            }

            string NextLabel = MenuOptions[Index + 1].OptionLabel;

            return string.Equals(NextLabel, "Back", StringComparison.Ordinal)
                || string.Equals(NextLabel, "Return to Menu", StringComparison.Ordinal)
                || (
                    string.Equals(NextLabel, "Exit", StringComparison.Ordinal)
                    && !string.Equals(
                        MenuOptions[Index].OptionLabel,
                        "Return to Menu",
                        StringComparison.Ordinal
                    )
                    && !string.Equals(
                        MenuOptions[Index].OptionLabel,
                        "Back",
                        StringComparison.Ordinal
                    )
                );

        }

        private static bool IsGroupSeparator(int SeparatorMode, int MenuCount, int Index)

        {
            if (Index >= MenuCount - 1)

            {
                return false;

            }

            return SeparatorMode == 3
                || (
                    SeparatorMode == 2
                    && (Index % 2 == 1 || Index == MenuCount - 2)
                )
                || (SeparatorMode == 1 && Index % 2 == 1);

        }

        private static void WriteFooter(Status ServerStatus, Status TunnelStatus)

        {
            int WindowHeight = Painter.SafeWindowHeight();
            ConsoleColor ForegroundColor = Console.ForegroundColor;

            bool Room(int Needed)
            {
                return Console.CursorTop + Needed < WindowHeight;

            }

            Console.ForegroundColor = ConsoleColor.DarkGray;

            Painter.WriteDivider();

            Console.ForegroundColor = ForegroundColor;

            Console.WriteLine();

            if (WindowHeight >= 32 && Room(1))

            {
                Painter.WriteHint();
            }

            Painter.WriteVersionLine(ServerStatus, TunnelStatus);
            Painter.WriteOwnerLine();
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
