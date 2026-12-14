namespace OpenGate.Menu

{
    internal sealed record Option(
        string OptionKey,
        string OptionLabel,
        ConsoleColor? Color = null,
        bool Selectable = true,
        bool Error = false
    );
}
