using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.SendInput

{
    internal static partial class Processor

    {
        private const int AbsoluteMaxMessages = 20000;
        private const int AbsoluteMaxTextLength = 10000;
        private const int AbsoluteMaxChordLength = 64;
        private const int AbsoluteMaxChordParts = 5;
        private const int MaxPreviewMessages = 40;

        private const uint MessageKeyDown = 0x0100;
        private const uint MessageKeyUp = 0x0101;
        private const uint MessageChar = 0x0102;
        private const uint MessageSysKeyDown = 0x0104;
        private const uint MessageSysKeyUp = 0x0105;
        private const uint MessageMouseMove = 0x0200;
        private const uint MessageLeftButtonDown = 0x0201;
        private const uint MessageLeftButtonUp = 0x0202;
        private const uint MessageLeftButtonDoubleClick = 0x0203;
        private const uint MessageRightButtonDown = 0x0204;
        private const uint MessageRightButtonUp = 0x0205;
        private const uint MessageRightButtonDoubleClick = 0x0206;
        private const uint MessageMiddleButtonDown = 0x0207;
        private const uint MessageMiddleButtonUp = 0x0208;
        private const uint MessageMiddleButtonDoubleClick = 0x0209;
        private const uint MessageMouseWheel = 0x020A;
        private const uint MessageMouseHorizontalWheel = 0x020C;

        private const ushort VirtualKeyShift = 0x10;
        private const ushort VirtualKeyControl = 0x11;
        private const ushort VirtualKeyMenu = 0x12;
        private const ushort VirtualKeyPacket = 0xE7;

        private const int MouseLeftButton = 0x0001;
        private const int MouseRightButton = 0x0002;
        private const int MouseMiddleButton = 0x0010;

        private static readonly string[] SupportedModes = ["Keyboard", "Mouse"];

        private static readonly string[] KeyboardActions =
        [
            "TypeText",
            "PressKeys",
            "KeyDown",
            "KeyUp",
        ];

        private static readonly string[] MouseActions = ["Click", "Drag", "Scroll", "Hover"];

        private static readonly string[] SupportedActions =
        [
            "TypeText",
            "PressKeys",
            "KeyDown",
            "KeyUp",
            "Click",
            "Drag",
            "Scroll",
            "Hover",
        ];

        private static readonly string[] SupportedButtons = ["Left", "Right", "Middle"];

        internal sealed class InputException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed class InputMessage

        {
            internal required uint Message { get; init; }
            internal required nint WParameter { get; init; }
            internal required nint LParameter { get; init; }
            internal required string Description { get; init; }
        }

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            SendInputPermissionSettings Permissions =
                Settings.SendInput
                ?? throw new InputException(
                    "AccessDenied",
                    "Local configuration is invalid. Send-Input refused the request."
                );
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();
            string Mode = NormalizeEnumValue(
                Request.Mode,
                "Keyboard",
                SupportedModes,
                "Mode must be one of: Keyboard, Mouse."
            );
            string[] ModeActions = Mode == "Mouse" ? MouseActions : KeyboardActions;
            string Action = NormalizeEnumValue(
                Request.Action,
                Mode == "Mouse" ? "Click" : "TypeText",
                SupportedActions,
                "Action must be one of: TypeText, PressKeys, KeyDown, KeyUp, Click, Drag, Scroll, Hover."
            );

            if (!ModeActions.Contains(Action, StringComparer.Ordinal))

            {
                throw new InputException(
                    "InvalidParameters",
                    $"Action {Action} is not available in Mode {Mode}; use one of: {string.Join(", ", ModeActions)}."
                );
            }

            if (Action == "TypeText" && !Permissions.AllowTyping)

            {
                throw new InputException(
                    "AccessDenied",
                    "Typing text is disabled by local permissions."
                );
            }

            if (Action == "PressKeys" && !Permissions.AllowKeyPresses)

            {
                throw new InputException(
                    "AccessDenied",
                    "Key presses are disabled by local permissions."
                );
            }

            if (Action is "KeyDown" or "KeyUp" && !Permissions.AllowKeyPresses)

            {
                throw new InputException(
                    "AccessDenied",
                    "Key presses are disabled by local permissions."
                );
            }

            if (Action is "Click" or "Drag" or "Scroll" or "Hover" && !Permissions.AllowMouse)

            {
                throw new InputException(
                    "AccessDenied",
                    "Mouse input is disabled by local permissions."
                );
            }

            if (Request.DelayMilliseconds is < 0 or > 1000)

            {
                throw new InputException(
                    "InvalidParameters",
                    "DelayMilliseconds must be between 0 and 1000."
                );
            }

            (nint Window, string Title, int ProcessID) = ResolveTarget(Request);
            List<InputMessage> Messages = [];
            int CharactersSent = 0;
            int KeysSent = 0;
            int ClicksSent = 0;

            if (Action == "TypeText")

            {
                string Text = Request.Text ?? string.Empty;
                int TextCap = Math.Min(
                    AbsoluteMaxTextLength,
                    Math.Max(1, Limits.DefaultInputTextLength)
                );

                if (Text.Length == 0)

                {
                    throw new InputException(
                        "InvalidParameters",
                        "TypeText requires non-empty Text."
                    );
                }

                if (Text.Length > TextCap)

                {
                    throw new InputException(
                        "InvalidParameters",
                        $"Text exceeds the maximum length of {TextCap} characters."
                    );
                }

                CharactersSent = Text.Length;
                BuildTextMessages(Text, Messages);
            }
            else if (Action is "PressKeys" or "KeyDown" or "KeyUp")

            {
                string Chord = Request.Keys ?? string.Empty;

                if (Chord.Length == 0)

                {
                    throw new InputException(
                        "InvalidParameters",
                        Action + " requires Keys, for example Ctrl+Shift+S."
                    );
                }

                KeysSent = Action switch
                {
                    "KeyDown" => BuildKeyStateMessages(Chord, KeyDown: true, Messages),
                    "KeyUp" => BuildKeyStateMessages(Chord, KeyDown: false, Messages),
                    _ => BuildKeyMessages(Chord, Messages),
                };
            }
            else

            {
                (int X, int Y) = ResolveClientPoint(Window, Request);

                if (Action == "Hover")

                {
                    Messages.Add(MouseMessage(MessageMouseMove, 0, X, Y, "WM_MOUSEMOVE"));
                }
                else if (Action == "Scroll")

                {
                    Messages.Add(
                        BuildScrollMessage(Window, X, Y, Request.ScrollDelta, Request.Horizontal)
                    );
                }
                else if (Action == "Drag")

                {
                    (int EndX, int EndY) = ResolveEndPoint(Window, Request);
                    string Button = NormalizeEnumValue(
                        Request.Button,
                        "Left",
                        SupportedButtons,
                        "Button must be one of: Left, Right, Middle."
                    );

                    ClicksSent = 1;
                    BuildDragMessages(Button, X, Y, EndX, EndY, Messages);
                }
                else

                {
                    string Button = NormalizeEnumValue(
                        Request.Button,
                        "Left",
                        SupportedButtons,
                        "Button must be one of: Left, Right, Middle."
                    );

                    ClicksSent = Request.DoubleClick ? 2 : 1;
                    BuildClickMessages(Button, X, Y, Request.DoubleClick, Messages);
                }
            }

            if (Messages.Count > AbsoluteMaxMessages)

            {
                throw new InputException(
                    "InvalidParameters",
                    $"The plan contains more than {AbsoluteMaxMessages} messages."
                );
            }

            string PlanHash = ComputePlanHash(Window, Action, Messages);
            Result Result = new()
            {
                Action = Action,
                WindowTitle = Title,
                WindowHandle = (long)Window,
                ProcessID = ProcessID,
                DryRun = Request.DryRun,
                CharactersSent = Request.DryRun ? 0 : CharactersSent,
                KeysSent = Request.DryRun ? 0 : KeysSent,
                ClicksSent = Request.DryRun ? 0 : ClicksSent,
            };

            foreach (InputMessage Entry in Messages.Take(MaxPreviewMessages))

            {
                Result.Sequence.Add(Entry.Description);
            }

            Result.SequenceTruncated = Messages.Count > MaxPreviewMessages;

            if (Request.DryRun)

            {
                try

                {
                    Result.PreviewToken = TokenGuard.MintPreview(
                        Title,
                        WindowIdentity(Window),
                        PlanHash,
                        PlanHash,
                        "SendInput",
                        PlanHash
                    );
                }
                catch (Exception)

                {
                    Result.PreviewToken = null;
                }

                Result.Content =
                    "Preview: would post "
                    + Messages.Count
                    + " message(s) to "
                    + Title
                    + " without moving focus or the cursor.";

                return Result;
            }

            if (!string.IsNullOrEmpty(Request.PreviewToken))

            {
                (string Category, string Message)? PreviewError = TokenGuard.VerifyPreview(
                    Request.PreviewToken,
                    Title,
                    WindowIdentity(Window),
                    PlanHash,
                    PlanHash,
                    "SendInput",
                    PlanHash,
                    Consume: true
                );

                if (PreviewError != null)

                {
                    throw new InputException(
                        PreviewError.Value.Category,
                        PreviewError.Value.Message
                    );
                }
            }

            foreach (InputMessage Entry in Messages)

            {
                if (PostMessageW(Window, Entry.Message, Entry.WParameter, Entry.LParameter))

                {
                    Result.MessagesPosted++;
                }
                else

                {
                    Result.MessagesFailed++;
                }

                if (Request.DelayMilliseconds > 0)

                {
                    Thread.Sleep(Request.DelayMilliseconds);
                }
            }

            if (Result.MessagesPosted == 0 && Result.MessagesFailed > 0)

            {
                throw new InputException(
                    "NativeOperationFailed",
                    "The target window refused every message; it may have been closed."
                );
            }

            Result.Content =
                "Posted "
                + Result.MessagesPosted
                + " message(s) to "
                + Title
                + (Result.MessagesFailed > 0 ? " (" + Result.MessagesFailed + " refused)" : string.Empty)
                + " (queued; the application's reaction is not confirmed).";

            return Result;
        }

        private static void BuildTextMessages(string Text, List<InputMessage> Messages)

        {
            foreach (char Character in Text)

            {
                short Scan = VkKeyScanW(Character);
                ushort VirtualKey = Scan == -1 ? VirtualKeyPacket : (ushort)(Scan & 0xFF);
                string Display = char.IsControl(Character)
                    ? "0x" + ((int)Character).ToString("X2", System.Globalization.CultureInfo.InvariantCulture)
                    : Character.ToString();

                Messages.Add(
                    new InputMessage
                    {
                        Message = MessageKeyDown,
                        WParameter = VirtualKey,
                        LParameter = MakeKeyParameter(VirtualKey, KeyUp: false),
                        Description = "WM_KEYDOWN VK=" + VirtualKey,
                    }
                );
                Messages.Add(
                    new InputMessage
                    {
                        Message = MessageChar,
                        WParameter = (nint)(uint)Character,
                        LParameter = MakeKeyParameter(VirtualKey, KeyUp: false),
                        Description = "WM_CHAR '" + Display + "'",
                    }
                );
                Messages.Add(
                    new InputMessage
                    {
                        Message = MessageKeyUp,
                        WParameter = VirtualKey,
                        LParameter = MakeKeyParameter(VirtualKey, KeyUp: true),
                        Description = "WM_KEYUP VK=" + VirtualKey,
                    }
                );
            }
        }

        private static nint MakeKeyParameter(ushort VirtualKey, bool KeyUp)

        {
            uint ScanCode = MapVirtualKeyW(VirtualKey, 0);
            uint Value = 1u | (ScanCode << 16);

            if (IsExtendedKey(VirtualKey))

            {
                Value |= 1u << 24;
            }

            if (KeyUp)

            {
                Value |= 0xC0000000u;
            }

            return (nint)Value;
        }

        private static bool IsExtendedKey(ushort VirtualKey)

        {
            return VirtualKey
                is 0x21
                    or 0x22
                    or 0x23
                    or 0x24
                    or 0x25
                    or 0x26
                    or 0x27
                    or 0x28
                    or 0x2D
                    or 0x2E
                    or 0x5B
                    or 0x6F
                    or 0x90
                    or 0xA3
                    or 0xA5;
        }

        private static (List<ushort> Modifiers, ushort Key) ParseChord(string Chord)

        {
            if (Chord.Length > AbsoluteMaxChordLength)

            {
                throw new InputException(
                    "InvalidParameters",
                    $"Keys exceeds the maximum length of {AbsoluteMaxChordLength} characters."
                );
            }

            string[] Parts = Chord.Split(
                '+',
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
            );

            if (Parts.Length is 0 or > AbsoluteMaxChordParts)

            {
                throw new InputException(
                    "InvalidParameters",
                    $"A chord must have between 1 and {AbsoluteMaxChordParts} parts, for example Ctrl+Shift+S."
                );
            }

            List<ushort> Modifiers = [];
            ushort Key = 0;

            foreach (string Part in Parts)

            {
                ushort? Modifier = Part.ToLowerInvariant() switch
                {
                    "ctrl" or "control" => VirtualKeyControl,
                    "shift" => VirtualKeyShift,
                    "alt" => VirtualKeyMenu,
                    _ => null,
                };

                if (Modifier != null)

                {
                    if (Key != 0)

                    {
                        throw new InputException(
                            "InvalidParameters",
                            "Modifiers must come before the key in a chord."
                        );
                    }

                    Modifiers.Add(Modifier.Value);
                }
                else

                {
                    if (Key != 0)

                    {
                        throw new InputException(
                            "InvalidParameters",
                            "A chord may name only one non-modifier key."
                        );
                    }

                    Key = ResolveKeyName(Part);
                }
            }

            if (Key == 0)

            {
                throw new InputException(
                    "InvalidParameters",
                    "A chord must name a key, for example Ctrl+S."
                );
            }

            return (Modifiers, Key);
        }

        private static int BuildKeyMessages(string Chord, List<InputMessage> Messages)

        {
            (List<ushort> Modifiers, ushort Key) = ParseChord(Chord);
            bool Sys = Modifiers.Contains(VirtualKeyMenu);
            int Count = 0;

            foreach (ushort Modifier in Modifiers)

            {
                Messages.Add(KeyMessage(Modifier, KeyUp: false, Sys));
                Count++;
            }

            Messages.Add(KeyMessage(Key, KeyUp: false, Sys));
            Messages.Add(KeyMessage(Key, KeyUp: true, Sys));
            Count += 2;

            for (int Index = Modifiers.Count - 1; Index >= 0; Index--)

            {
                Messages.Add(KeyMessage(Modifiers[Index], KeyUp: true, Sys));
                Count++;
            }

            return Count;
        }

        private static int BuildKeyStateMessages(
            string Chord,
            bool KeyDown,
            List<InputMessage> Messages
        )

        {
            (List<ushort> Modifiers, ushort Key) = ParseChord(Chord);
            bool Sys = Modifiers.Contains(VirtualKeyMenu);
            int Count = 0;

            if (KeyDown)

            {
                foreach (ushort Modifier in Modifiers)

                {
                    Messages.Add(KeyMessage(Modifier, KeyUp: false, Sys));
                    Count++;
                }

                Messages.Add(KeyMessage(Key, KeyUp: false, Sys));
                Count++;
            }
            else

            {
                Messages.Add(KeyMessage(Key, KeyUp: true, Sys));
                Count++;

                for (int Index = Modifiers.Count - 1; Index >= 0; Index--)

                {
                    Messages.Add(KeyMessage(Modifiers[Index], KeyUp: true, Sys));
                    Count++;
                }
            }

            return Count;
        }

        private static InputMessage KeyMessage(ushort VirtualKey, bool KeyUp, bool Sys)

        {
            string Name = KeyName(VirtualKey);
            uint Message = Sys
                ? (KeyUp ? MessageSysKeyUp : MessageSysKeyDown)
                : (KeyUp ? MessageKeyUp : MessageKeyDown);
            string Description = Sys
                ? (KeyUp ? "WM_SYSKEYUP " : "WM_SYSKEYDOWN ")
                : (KeyUp ? "WM_KEYUP " : "WM_KEYDOWN ");

            return new InputMessage
            {
                Message = Message,
                WParameter = VirtualKey,
                LParameter = MakeKeyParameter(VirtualKey, KeyUp),
                Description = Description + Name,
            };
        }

        private static ushort ResolveKeyName(string Name)

        {
            if (Name.Length == 1)

            {
                short Scan = VkKeyScanW(Name[0]);

                if (Scan == -1)

                {
                    throw new InputException(
                        "InvalidParameters",
                        $"Key '{Name}' has no virtual-key mapping; use TypeText for characters without a keyboard mapping."
                    );
                }

                return (ushort)(Scan & 0xFF);
            }

            string Lower = Name.ToLowerInvariant();

            if (
                Lower.StartsWith('f')
                && int.TryParse(Lower[1..], out int Function)
                && Function is >= 1 and <= 24
            )

            {
                return (ushort)(0x70 + Function - 1);
            }

            return Lower switch
            {
                "enter" or "return" => 0x0D,
                "tab" => 0x09,
                "esc" or "escape" => 0x1B,
                "space" => 0x20,
                "backspace" or "back" => 0x08,
                "delete" or "del" => 0x2E,
                "insert" or "ins" => 0x2D,
                "home" => 0x24,
                "end" => 0x23,
                "pageup" or "pgup" => 0x21,
                "pagedown" or "pgdn" => 0x22,
                "up" => 0x26,
                "down" => 0x28,
                "left" => 0x25,
                "right" => 0x27,
                "capslock" => 0x14,
                "printscreen" => 0x2C,
                "pause" => 0x13,
                "apps" or "menu" => 0x5D,
                "win" or "lwin" => 0x5B,
                _ => throw new InputException(
                    "InvalidParameters",
                    $"Unknown key name '{Name}'."
                ),
            };
        }

        private static string KeyName(ushort VirtualKey)

        {
            return VirtualKey switch
            {
                VirtualKeyControl => "Ctrl",
                VirtualKeyShift => "Shift",
                VirtualKeyMenu => "Alt",
                _ => "VK=" + VirtualKey,
            };
        }

        private static (int X, int Y) ResolveClientPoint(nint Window, Request Request)

        {
            if (Request.MouseX == null || Request.MouseY == null)

            {
                throw new InputException(
                    "InvalidParameters",
                    "Mouse actions require MouseX and MouseY in client coordinates."
                );
            }

            if (!GetClientRect(Window, out Rect ClientArea))

            {
                throw new InputException(
                    "NativeOperationFailed",
                    "The target window's client area could not be determined."
                );
            }

            int Width = ClientArea.Right - ClientArea.Left;
            int Height = ClientArea.Bottom - ClientArea.Top;

            if (
                Request.MouseX < 0
                || Request.MouseY < 0
                || Request.MouseX >= Width
                || Request.MouseY >= Height
            )

            {
                throw new InputException(
                    "InvalidParameters",
                    $"MouseX/MouseY must be inside the client area (0..{Width - 1}, 0..{Height - 1})."
                );
            }

            return (Request.MouseX.Value, Request.MouseY.Value);
        }

        private static InputMessage MouseMessage(
            uint Message,
            int WParameter,
            int X,
            int Y,
            string Name
        )

        {
            return new InputMessage
            {
                Message = Message,
                WParameter = WParameter,
                LParameter = MakeMouseParameter(X, Y),
                Description = Name + " (" + X + ", " + Y + ")",
            };
        }

        private static nint MakeMouseParameter(int X, int Y)

        {
            return (nint)(uint)(((Y & 0xFFFF) << 16) | (X & 0xFFFF));
        }

        private static void BuildClickMessages(
            string Button,
            int X,
            int Y,
            bool DoubleClick,
            List<InputMessage> Messages
        )

        {
            (uint Down, uint Up, uint Double, int Flag, string Name) = Button switch
            {
                "Right" => (
                    MessageRightButtonDown,
                    MessageRightButtonUp,
                    MessageRightButtonDoubleClick,
                    MouseRightButton,
                    "R"
                ),
                "Middle" => (
                    MessageMiddleButtonDown,
                    MessageMiddleButtonUp,
                    MessageMiddleButtonDoubleClick,
                    MouseMiddleButton,
                    "M"
                ),
                _ => (
                    MessageLeftButtonDown,
                    MessageLeftButtonUp,
                    MessageLeftButtonDoubleClick,
                    MouseLeftButton,
                    "L"
                ),
            };

            Messages.Add(MouseMessage(MessageMouseMove, 0, X, Y, "WM_MOUSEMOVE"));
            Messages.Add(MouseMessage(Down, Flag, X, Y, "WM_" + Name + "BUTTONDOWN"));
            Messages.Add(MouseMessage(Up, 0, X, Y, "WM_" + Name + "BUTTONUP"));

            if (DoubleClick)

            {
                Messages.Add(MouseMessage(Double, Flag, X, Y, "WM_" + Name + "BUTTONDBLCLK"));
                Messages.Add(MouseMessage(Up, 0, X, Y, "WM_" + Name + "BUTTONUP"));
            }
        }

        private static InputMessage BuildScrollMessage(
            nint Window,
            int X,
            int Y,
            int? RequestedDelta,
            bool Horizontal
        )

        {
            int Delta = RequestedDelta ?? 120;

            if (Delta is < -12000 or > 12000 or 0)

            {
                throw new InputException(
                    "InvalidParameters",
                    "ScrollDelta must be between -12000 and 12000 and not 0."
                );
            }

            Point ScreenPoint = new() { X = X, Y = Y };

            if (!ClientToScreen(Window, ref ScreenPoint))

            {
                throw new InputException(
                    "NativeOperationFailed",
                    "The client point could not be converted to screen coordinates."
                );
            }

            return new InputMessage
            {
                Message = Horizontal ? MessageMouseHorizontalWheel : MessageMouseWheel,
                WParameter = (nint)(uint)(Delta << 16),
                LParameter = MakeMouseParameter(ScreenPoint.X, ScreenPoint.Y),
                Description = (Horizontal ? "WM_MOUSEHWHEEL " : "WM_MOUSEWHEEL ") + Delta,
            };
        }

        private static (int X, int Y) ResolveEndPoint(nint Window, Request Request)

        {
            if (Request.EndX == null || Request.EndY == null)

            {
                throw new InputException(
                    "InvalidParameters",
                    "Drag requires EndX and EndY in client coordinates."
                );
            }

            if (!GetClientRect(Window, out Rect ClientArea))

            {
                throw new InputException(
                    "NativeOperationFailed",
                    "The target window's client area could not be determined."
                );
            }

            int Width = ClientArea.Right - ClientArea.Left;
            int Height = ClientArea.Bottom - ClientArea.Top;

            if (
                Request.EndX < 0
                || Request.EndY < 0
                || Request.EndX >= Width
                || Request.EndY >= Height
            )

            {
                throw new InputException(
                    "InvalidParameters",
                    $"EndX/EndY must be inside the client area (0..{Width - 1}, 0..{Height - 1})."
                );
            }

            return (Request.EndX.Value, Request.EndY.Value);
        }

        private static void BuildDragMessages(
            string Button,
            int StartX,
            int StartY,
            int EndX,
            int EndY,
            List<InputMessage> Messages
        )

        {
            (uint Down, uint Up, int Flag, string Name) = Button switch
            {
                "Right" => (
                    MessageRightButtonDown,
                    MessageRightButtonUp,
                    MouseRightButton,
                    "R"
                ),
                "Middle" => (
                    MessageMiddleButtonDown,
                    MessageMiddleButtonUp,
                    MouseMiddleButton,
                    "M"
                ),
                _ => (
                    MessageLeftButtonDown,
                    MessageLeftButtonUp,
                    MouseLeftButton,
                    "L"
                ),
            };
            const int Steps = 8;

            Messages.Add(MouseMessage(MessageMouseMove, 0, StartX, StartY, "WM_MOUSEMOVE"));
            Messages.Add(
                MouseMessage(Down, Flag, StartX, StartY, "WM_" + Name + "BUTTONDOWN")
            );

            for (int Step = 1; Step <= Steps; Step++)

            {
                int X = StartX + ((EndX - StartX) * Step / Steps);
                int Y = StartY + ((EndY - StartY) * Step / Steps);

                Messages.Add(MouseMessage(MessageMouseMove, Flag, X, Y, "WM_MOUSEMOVE"));
            }

            Messages.Add(MouseMessage(Up, 0, EndX, EndY, "WM_" + Name + "BUTTONUP"));
        }

        private static string ComputePlanHash(nint Window, string Action, List<InputMessage> Messages)

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(((ulong)Window).ToString("X", System.Globalization.CultureInfo.InvariantCulture));
            AppendField(Action);

            foreach (InputMessage Entry in Messages)

            {
                AppendField(Entry.Message.ToString(System.Globalization.CultureInfo.InvariantCulture));
                AppendField(Entry.WParameter.ToString(System.Globalization.CultureInfo.InvariantCulture));
                AppendField(Entry.LParameter.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        private static string WindowIdentity(nint Window)

        {
            return "0x" + ((ulong)Window).ToString("X", System.Globalization.CultureInfo.InvariantCulture);
        }

        private static string NormalizeEnumValue(
            string? Value,
            string DefaultValue,
            string[] AllowedValues,
            string ErrorMessage
        )

        {
            string Normalized = string.IsNullOrWhiteSpace(Value) ? DefaultValue : Value.Trim();

            foreach (string AllowedValue in AllowedValues)

            {
                if (string.Equals(Normalized, AllowedValue, StringComparison.OrdinalIgnoreCase))

                {
                    return AllowedValue;
                }
            }

            throw new InputException("InvalidParameters", ErrorMessage);
        }

        private static (nint Window, string Title, int ProcessID) ResolveTarget(Request Request)

        {
            nint Window;

            if (Request.WindowHandle is { } Handle)

            {
                Window = (nint)Handle;

                if (!IsWindow(Window))

                {
                    throw new InputException(
                        "InvalidParameters",
                        "WindowHandle does not name an existing window."
                    );
                }
            }
            else

            {
                string Filter = Request.WindowTitle?.Trim() ?? string.Empty;
                string ClassFilter = Request.WindowClass?.Trim() ?? string.Empty;

                if (Filter.Length == 0 && ClassFilter.Length == 0)

                {
                    throw new InputException(
                        "InvalidParameters",
                        "Provide WindowHandle, WindowTitle or WindowClass to name the target window."
                    );
                }

                Window = FindWindow(Filter, ClassFilter, Request.IncludeChildren);

                if (Window == 0)

                {
                    throw new InputException(
                        "InvalidParameters",
                        "No window matches the requested title and class."
                    );
                }
            }

            string Title = WindowTitleOf(Window);
            _ = GetWindowThreadProcessId(Window, out uint ProcessID);

            return (Window, Title, (int)ProcessID);
        }

        private const int AbsoluteMaxScannedWindows = 5000;

        private static nint FindWindow(string TitleFilter, string ClassFilter, bool IncludeChildren)

        {
            List<(nint Window, string Title, bool Visible, int Depth)> Matches = [];
            int Scanned = 0;

            void ConsiderWindow(nint Window, int Depth)

            {
                Scanned++;
                string Title = WindowTitleOf(Window);
                string Class = WindowClassOf(Window);
                bool TitleOk =
                    TitleFilter.Length == 0
                    || (Title.Length > 0
                        && Title.Contains(TitleFilter, StringComparison.OrdinalIgnoreCase));
                bool ClassOk =
                    ClassFilter.Length == 0
                    || Class.Contains(ClassFilter, StringComparison.OrdinalIgnoreCase);

                if (TitleOk && ClassOk)

                {
                    Matches.Add((Window, Title, IsWindowVisible(Window), Depth));
                }
            }

            EnumWindowsDelegate Callback = (nint Window, nint Data) =>
            {
                ConsiderWindow(Window, 0);

                if (IncludeChildren && Scanned < AbsoluteMaxScannedWindows)

                {
                    EnumChildWindowsDelegate ChildCallback = (nint Child, nint ChildData) =>
                    {
                        ConsiderWindow(Child, 1);

                        return Scanned < AbsoluteMaxScannedWindows;
                    };
                    _ = EnumChildWindows(Window, ChildCallback, nint.Zero);
                    GC.KeepAlive(ChildCallback);
                }

                return Scanned < AbsoluteMaxScannedWindows;
            };
            _ = EnumWindows(Callback, nint.Zero);
            GC.KeepAlive(Callback);

            if (Matches.Count == 0)

            {
                return 0;
            }

            return Matches
                .OrderByDescending(Match =>
                    TitleFilter.Length > 0
                    && string.Equals(Match.Title, TitleFilter, StringComparison.OrdinalIgnoreCase)
                )
                .ThenByDescending(Match => Match.Visible)
                .ThenBy(Match => Match.Depth)
                .ThenBy(Match => Match.Title.Length)
                .First()
                .Window;
        }

        private static string WindowClassOf(nint Window)

        {
            char[] Buffer = new char[256];
            int Length = GetClassNameW(Window, Buffer, Buffer.Length);

            return Length <= 0 ? string.Empty : new string(Buffer, 0, Length);
        }

        private static string WindowTitleOf(nint Window)

        {
            char[] Buffer = new char[512];
            int Length = GetWindowTextW(Window, Buffer, Buffer.Length);

            return Length <= 0 ? string.Empty : new string(Buffer, 0, Length);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Rect

        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Point

        {
            public int X;
            public int Y;
        }

        private delegate bool EnumWindowsDelegate(nint Window, nint Data);

        private delegate bool EnumChildWindowsDelegate(nint Window, nint Data);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool EnumChildWindows(
            nint Parent,
            EnumChildWindowsDelegate Callback,
            nint Data
        );

        [LibraryImport("user32.dll", EntryPoint = "GetClassNameW", SetLastError = true)]
        private static partial int GetClassNameW(nint Window, [Out] char[] Text, int MaxCount);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool PostMessageW(nint Window, uint Message, nint WParameter, nint LParameter);

        [LibraryImport("user32.dll", SetLastError = true)]
        private static partial uint MapVirtualKeyW(uint Code, uint MapType);

        [LibraryImport("user32.dll", SetLastError = true)]
        private static partial short VkKeyScanW(char Character);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool IsWindow(nint Window);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool IsWindowVisible(nint Window);

        [LibraryImport("user32.dll", EntryPoint = "GetWindowTextW", SetLastError = true)]
        private static partial int GetWindowTextW(nint Window, [Out] char[] Text, int MaxCount);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool GetClientRect(nint Window, out Rect ClientArea);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ClientToScreen(nint Window, ref Point ScreenPoint);

        [LibraryImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool EnumWindows(EnumWindowsDelegate Callback, nint Data);

        [LibraryImport("user32.dll", SetLastError = true)]
        private static partial uint GetWindowThreadProcessId(nint Window, out uint ProcessID);

    }

}
