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
                return LogLevel >= LogLevel.Information;
            }

            public void Log<TState>(
                LogLevel LogLevel,
                EventId EventId,
                TState State,
                Exception? ExceptionObject,
                Func<TState, Exception?, string> Formatter
            )
            {
                if (!IsEnabled(LogLevel) || string.Equals(EventId.Name, "HostingEnvironment", StringComparison.Ordinal))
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
}
