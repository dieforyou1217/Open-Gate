using System;
using System.IO;
using System.Collections.Generic;

using OpenGate.Display;

namespace OpenGate.Menu;

internal static class Runner
{
    internal static Option ShowMenu(string HeaderText, IReadOnlyList<Option> MenuOptions, bool ShowBanner)
    {
        if (MenuOptions.Count == 0)
        {
            throw new ArgumentException("At least one menu option is required.", nameof(MenuOptions));
        }

        int SelectedIndex = 0;
        Painter.SetCursorVisible(false);

        try
        {
            while (true)
            {
                RenderMenu(HeaderText, MenuOptions, ShowBanner, SelectedIndex);

                ConsoleKeyInfo KeyInfo;
                try
                {
                    KeyInfo = Console.ReadKey(intercept: true);
                }
                catch (InvalidOperationException)
                {
                    return MenuOptions[^1];
                }
                catch (IOException)
                {
                    return MenuOptions[^1];
                }

                if (KeyInfo.Key == ConsoleKey.UpArrow)
                {
                    SelectedIndex = (SelectedIndex - 1 + MenuOptions.Count) % MenuOptions.Count;
                    continue;
                }

                if (KeyInfo.Key == ConsoleKey.DownArrow)
                {
                    SelectedIndex = (SelectedIndex + 1) % MenuOptions.Count;
                    continue;
                }

                if (KeyInfo.Key == ConsoleKey.Enter)
                {
                    return MenuOptions[SelectedIndex];
                }
            }
        }
        finally
        {
            Painter.SetCursorVisible(true);
        }
    }

    private static void RenderMenu(string HeaderText, IReadOnlyList<Option> MenuOptions, bool ShowBanner, int SelectedIndex)
    {
        Painter.ClearScreen();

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

        for (int OptionIndex = 0; OptionIndex < MenuOptions.Count; OptionIndex++)
        {
            Option CurrentOption = MenuOptions[OptionIndex];
            bool IsSelected = OptionIndex == SelectedIndex;
            string PrefixText = IsSelected ? ">" : " ";
            string LineText = $"{PrefixText} [{CurrentOption.OptionKey}]: {CurrentOption.OptionLabel}";

            if (IsSelected)
            {
                ConsoleColor PreviousColor = Console.ForegroundColor;
                Console.ForegroundColor = ConsoleColor.DarkYellow;
                Console.WriteLine(LineText);
                Console.ForegroundColor = PreviousColor;
            }
            else
            {
                Console.WriteLine(LineText);
            }
        }

        ConsoleColor PreviousDividerColor = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine("______________________________________________________");
        Console.ForegroundColor = PreviousDividerColor;
        Console.WriteLine();
        Painter.WriteHint();
        Painter.WriteVersionLine();
        Painter.WriteCredits();
    }
}
