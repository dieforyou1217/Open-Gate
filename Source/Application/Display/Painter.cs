using System;
using System.IO;

using System.Reflection;

namespace OpenGate.Display;

internal static class Painter
{
    internal static void SetCursorVisible(bool IsVisible)
    {
        try
        {
            Console.CursorVisible = IsVisible;
        }
        catch (Exception)
        {
            // Cursor visibility may be unavailable in some environments.
        }
    }

    internal static void ClearScreen()
    {
        try
        {
            Console.Clear();
        }
        catch (Exception)
        {
            // Output may be redirected or unavailable; continue without clearing.
        }
    }

    internal static void WriteBanner()
    {
        string[] BannerLines = Banner.MainBanner.Replace("\r\n", "\n").Split('\n');
        ConsoleColor[] GradientColors =
        [
            ConsoleColor.Yellow,
            ConsoleColor.Yellow,
            ConsoleColor.DarkYellow,
            ConsoleColor.Gray,
            ConsoleColor.White,
            ConsoleColor.DarkGray,
            ConsoleColor.White,
            ConsoleColor.DarkGray
        ];

        for (int LineIndex = 0; LineIndex < BannerLines.Length; LineIndex++)
        {
            ConsoleColor LineColor = LineIndex < GradientColors.Length
                ? GradientColors[LineIndex]
                : ConsoleColor.White;
            ConsoleColor PreviousColor = Console.ForegroundColor;
            Console.ForegroundColor = LineColor;
            Console.WriteLine(BannerLines[LineIndex]);
            Console.ForegroundColor = PreviousColor;
        }

        Console.WriteLine();
    }

    internal static void WriteStatus(string StatusText, ConsoleColor StatusColor)
    {
        ConsoleColor PreviousColor = Console.ForegroundColor;
        Console.ForegroundColor = StatusColor;
        Console.WriteLine(StatusText);
        Console.ForegroundColor = PreviousColor;
        Console.WriteLine();
    }

    internal static void WriteHint()
    {
        ConsoleColor PreviousColor = Console.ForegroundColor;

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Use ");

        Console.ForegroundColor = ConsoleColor.White;
        Console.Write("Up");

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write(" / ");

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.Write("Down");

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write(" arrows and ");

        Console.ForegroundColor = ConsoleColor.DarkYellow;
        Console.Write("Enter");

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.WriteLine(" to select.");

        Console.ForegroundColor = PreviousColor;
    }

    internal static void WriteVersionLine()
    {
        ConsoleColor PreviousColor = Console.ForegroundColor;

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Version: ");

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.Write(GetVersionText());

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write(" | ");

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Type: ");

        Console.ForegroundColor = GetBuildTypeColor();
        Console.Write(GetBuildType());

        Console.ForegroundColor = PreviousColor;
        Console.WriteLine();
    }

    internal static void WriteCredits()
    {
        ConsoleColor PreviousColor = Console.ForegroundColor;

        Console.WriteLine();

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Made by: ");

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("dieforyou1217");

        Console.WriteLine();

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Github Repository: ");

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("https://github.com/dieforyou1217/Open-Gate");

        Console.ForegroundColor = ConsoleColor.DarkGray;
        Console.Write("Guns.lol: ");

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("https://guns.lol/dieforyou1217");

        Console.ForegroundColor = PreviousColor;
    }

    private static string GetVersionText()
    {
        string? InformationalVersion = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;

        if (string.IsNullOrWhiteSpace(InformationalVersion))
        {
            return "Unknown";
        }

        int PlusIndex = InformationalVersion.IndexOf('+');
        return PlusIndex >= 0 ? InformationalVersion[..PlusIndex] : InformationalVersion;
    }

    private static string GetBuildType()
    {
#if DEBUG
        return "Debug";
#else
        return "Release";
#endif
    }

    private static ConsoleColor GetBuildTypeColor()
    {
        return ConsoleColor.Green;
    }
}
