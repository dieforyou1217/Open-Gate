namespace OpenGate.Activity

{
    internal readonly record struct Entry(DateTime TimestampUTC, Severity Severity, string Message)

    {
        internal string TimeText =>
        TimestampUTC.ToLocalTime().ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);

        internal string SeverityText => Severity.ToString().ToUpperInvariant();
    }

}
