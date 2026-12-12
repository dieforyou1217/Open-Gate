using System.Security.Cryptography;

using Microsoft.Extensions.Logging;

namespace OpenGate.Activity

{
    internal sealed class Logger : ILoggerProvider, IDisposable

    {
        public ILogger CreateLogger(string CategoryName)

        {
            return new ActivityLogger();

        }

        public void Dispose()

        {
        }

        private sealed class ActivityLogger : ILogger

        {
            public IDisposable? BeginScope<TState>(TState State)

                where TState : notnull

            {
                return null;
            }

            public bool IsEnabled(LogLevel LogLevel)

            {
                return LogLevel is not LogLevel.None
                    and >= LogLevel.Information;

            }

            public void Log<TState>(
                LogLevel LogLevel,
                EventId EventID,
                TState State,

                Exception? ExceptionObject,
                Func<TState, Exception?, string> Formatter
            )

            {
                if (!IsEnabled(LogLevel) || string.Equals(EventID.Name, "HostingEnvironment", StringComparison.Ordinal))

                {
                    return;

                }

                string Message = Formatter(State, ExceptionObject);

                if (Message.Contains("Hosting environment", StringComparison.OrdinalIgnoreCase))

                {
                    return;

                }

                if (ExceptionObject != null)

                {
                    Message = Message + " " + ExceptionObject.Message;

                }

                string FlattenedMessage = Message

                    .Replace("\r\n", " ", StringComparison.Ordinal)
                    .Replace('\r', ' ')
                    .Replace('\n', ' ');

                Severity Entry = LogLevel switch

                {
                    LogLevel.Error or LogLevel.Critical => Severity.Error,
                    LogLevel.Warning => Severity.Warning,
                    LogLevel.Trace => Severity.Information,
                    LogLevel.Debug => Severity.Information,
                    LogLevel.Information => Severity.Information,
                    LogLevel.None => Severity.Information,
                    _ => Severity.Information,
                };

                App.Write(Entry, "Server: " + FlattenedMessage);
            }

        }

    }

    internal static class Diagnostics

    {
        private static readonly Lock SyncRoot = new();

        private static DateTime? LastSuccessUTC;
        private static DateTime? LastFailureUTC;

        private static string? LastSuccessSummary;

        private static string? LastFailureSummary;
        private static string? LastFailureCategory;
        private static string? LastFailureReference;

        internal static void RecordSuccess(string Summary)

        {
            lock (SyncRoot)

            {
                LastSuccessUTC = DateTime.UtcNow;
                LastSuccessSummary = Truncate(Summary, 120);

            }

        }

        internal static string RecordFailure(string Category, string Summary)

        {
            string Reference = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));

            lock (SyncRoot)

            {
                LastFailureSummary = Truncate(Summary, 120);

                LastFailureUTC = DateTime.UtcNow;
                LastFailureReference = Reference;
                LastFailureCategory = Category;

            }

            return Reference;

        }

        internal static string? StatusLine()

        {
            lock (SyncRoot)

            {
                return LastFailureUTC.HasValue
                    && (!LastSuccessUTC.HasValue || LastFailureUTC.Value >= LastSuccessUTC.Value)

                    ? "Last failure "
                        + LastFailureUTC.Value.ToLocalTime()
                            .ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)
                        + " — "
                        + LastFailureCategory
                        + ": "
                        + LastFailureSummary
                        + " (ref "
                        + LastFailureReference
                        + ")"
                    : LastSuccessUTC.HasValue

                    ? "Last success "
                        + LastSuccessUTC.Value.ToLocalTime()
                            .ToString("HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)
                        + " — "
                        + LastSuccessSummary
                    : null;

            }

        }

        private static string Truncate(string Text, int MaxLength)

        {
            string SingleLine = App.SanitizeTerminalText(
                Text.ReplaceLineEndings(" ").Trim()
            );

            return SingleLine.Length <= MaxLength

                ? SingleLine
                : SingleLine[..MaxLength] + '…';

        }

    }

}
