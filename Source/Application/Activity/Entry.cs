using System.Globalization;

namespace OpenGate.Activity
{
    internal readonly record struct Entry(DateTime TimestampUtc, Severity Severity, string Message)
    {
        internal string TimeText =>
            TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        internal string SeverityText => Severity.ToString().ToUpperInvariant();
    }
}
