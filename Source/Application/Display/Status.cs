namespace OpenGate.Display

{
    internal sealed record Status(
        string Label,
        ConsoleColor Color,
        string? Detail = null,
        string? DetailLabel = null
    )

    {
        internal static Status Disconnected { get; } = new("Disconnected", ConsoleColor.Red);
    }

}
