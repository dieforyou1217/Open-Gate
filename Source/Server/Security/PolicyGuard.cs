using System.Text.RegularExpressions;

namespace OpenGate.Server.Security
{
    internal static class PolicyGuard
    {
        internal static void EnsureFileAllowed(string FullPath, IReadOnlyList<string> BlockedPatterns)
        {
            string FileName = Path.GetFileName(FullPath);
            foreach (string Pattern in BlockedPatterns)
            {
                if (string.IsNullOrWhiteSpace(Pattern))
                {
                    continue;
                }
                if (MatchesPattern(FileName, Pattern) || MatchesPattern(FullPath, Pattern))
                {
                    throw new InvalidOperationException(
                        "Access to this file is blocked by local policy."
                    );
                }
            }
        }

        private static bool MatchesPattern(string Value, string Pattern)
        {
            string RegexPattern =
                "^" + Regex.Escape(Pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(
                Value,
                RegexPattern,
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant
            );
        }
    }
}
