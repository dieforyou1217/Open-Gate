using System;
using System.Collections.Generic;

using OpenGate.Display;
using OpenGate.Menu;

try
{
    Console.Title = "Open-Gate";
}
catch (Exception)
{
    // Console title may be unavailable in some environments.
}

List<Option> MainMenuOptions =
[
    new Option("1", "Connect to ChatGPT"),
    new Option("2", "Exit")
];

List<Option> ReturnMenuOptions =
[
    new Option("1", "Return to Menu"),
    new Option("2", "Exit")
];

bool ApplicationRunning = true;

Console.CancelKeyPress += (_, CancelEvent) =>
{
    CancelEvent.Cancel = true;
    ApplicationRunning = false;
    try
    {
        Console.ResetColor();
        Console.Clear();
        Painter.SetCursorVisible(true);
    }
    catch (Exception)
    {
        // Ignore cleanup failures.
    }

    Environment.Exit(0);
};

while (ApplicationRunning)
{
    Option SelectedOption = Runner.ShowMenu(string.Empty, MainMenuOptions, ShowBanner: true);

    switch (SelectedOption.OptionKey)
    {
        case "1":
            ShowConnectionNotice();
            break;
        case "2":
            ApplicationRunning = false;
            break;
    }
}

Painter.ClearScreen();
Console.ResetColor();
Painter.SetCursorVisible(true);

void ShowConnectionNotice()
{
    Option SelectedOption = Runner.ShowMenu(
        "ChatGPT connection is not yet configured.",
        ReturnMenuOptions,
        ShowBanner: false);

    if (SelectedOption.OptionKey == "2")
    {
        ApplicationRunning = false;
    }
}
