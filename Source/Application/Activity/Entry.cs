using System.Globalization;

namespace OpenGate.Activity
{
    internal readonly record struct Entry(DateTime TimestampUTC, Severity Severity, string Message)
    {
        internal string TimeText =>
            TimestampUTC.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        internal string SeverityText => Severity.ToString().ToUpperInvariant();
    }
}
