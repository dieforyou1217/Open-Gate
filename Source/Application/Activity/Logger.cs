using System.Globalization;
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
            // Nothing to release.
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
                // LogLevel.None (6) is numerically above Critical, so a
                // plain >= check would wrongly report it enabled.
                return LogLevel is not LogLevel.None
                    && LogLevel >= LogLevel.Information;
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

                Severity EntrySeverity = LogLevel switch
                {
                    LogLevel.Error or LogLevel.Critical => Severity.Error,
                    LogLevel.Warning => Severity.Warning,
                    LogLevel.Trace => Severity.Info,
                    LogLevel.Debug => Severity.Info,
                    LogLevel.Information => Severity.Info,
                    LogLevel.None => Severity.Info,
                    _ => Severity.Info,
                };

                App.Write(EntrySeverity, "Server: " + FlattenedMessage);
            }
        }
    }

    // In-memory connection diagnostics: the last successful MCP request
    // and the last failure, with a short correlation reference that ties
    // a client-visible internal error to the matching activity entry.
    // Nothing is persisted; entries carry error summaries only, never
    // file contents, tokens, or secrets.
    internal static class Diagnostics
    {
        private static readonly Lock SyncRoot = new();

        private static DateTime? LastSuccessUtc;

        private static string? LastSuccessSummary;

        private static DateTime? LastFailureUtc;

        private static string? LastFailureCategory;

        private static string? LastFailureSummary;

        private static string? LastFailureReference;

        internal static void RecordSuccess(string Summary)
        {
            lock (SyncRoot)
            {
                LastSuccessUtc = DateTime.UtcNow;
                LastSuccessSummary = Truncate(Summary, 120);
            }
        }

        internal static string RecordFailure(string Category, string Summary)
        {
            string Reference = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4));
            lock (SyncRoot)
            {
                LastFailureUtc = DateTime.UtcNow;
                LastFailureCategory = Category;
                LastFailureSummary = Truncate(Summary, 120);
                LastFailureReference = Reference;
            }
            return Reference;
        }

        internal static string? StatusLine()
        {
            lock (SyncRoot)
            {
                if (
                    LastFailureUtc.HasValue
                    && (!LastSuccessUtc.HasValue || LastFailureUtc.Value >= LastSuccessUtc.Value)
                )
                {
                    return
                        "Last failure "
                        + LastFailureUtc.Value.ToLocalTime()
                            .ToString("HH:mm:ss", CultureInfo.InvariantCulture)
                        + " — "
                        + LastFailureCategory
                        + ": "
                        + LastFailureSummary
                        + " (ref "
                        + LastFailureReference
                        + ")";
                }
                if (LastSuccessUtc.HasValue)
                {
                    return
                        "Last success "
                        + LastSuccessUtc.Value.ToLocalTime()
                            .ToString("HH:mm:ss", CultureInfo.InvariantCulture)
                        + " — "
                        + LastSuccessSummary;
                }
                return null;
            }
        }

        private static string Truncate(string Text, int MaxLength)
        {
            string SingleLine = App.SanitizeTerminalText(
                Text.ReplaceLineEndings(" ").Trim()
            );
            return SingleLine.Length <= MaxLength
                ? SingleLine
                : SingleLine[..MaxLength] + "…";
        }
    }
}
