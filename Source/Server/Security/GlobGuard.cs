using System.Text;
using System.Text.RegularExpressions;

namespace OpenGate.Server.Security

{

    internal static class GlobGuard

    {

        internal const int AbsoluteMaxPatterns = 256;
        internal const int AbsoluteMaxPatternLength = 1024;
        private const int RegexCacheLimit = 1024;
        private static readonly Dictionary<string, Regex> RegexCache = new(
            StringComparer.OrdinalIgnoreCase
        );
        private static readonly Lock RegexCacheLock = new();

        internal static void ValidatePatterns(IEnumerable<string> Patterns)

        {

            int Count = 0;

            foreach (string Pattern in Patterns)

            {

                Count++;

                if (Count > AbsoluteMaxPatterns)

                {

                    throw new InvalidOperationException(
                        $"At most {AbsoluteMaxPatterns} pattern entries are allowed."
                    );

                }

                if (string.IsNullOrWhiteSpace(Pattern))

                {

                    throw new InvalidOperationException(
                        "Pattern entries must be non-empty glob expressions."
                    );

                }

                if (Pattern.Length > AbsoluteMaxPatternLength)

                {

                    throw new InvalidOperationException(
                        $"Pattern entries must be at most {AbsoluteMaxPatternLength} characters."
                    );

                }

            }

        }

        internal static bool Matches(string RelativePath, string Pattern)

        {

            string NormalizedPath = Normalize(RelativePath);
            string NormalizedPattern = Normalize(Pattern);

            if (NormalizedPattern.Length == 0)

            {

                return false;

            }

            try
            {

                return GetRegex(NormalizedPattern).IsMatch(NormalizedPath);

            }
            catch (RegexMatchTimeoutException)
            {

                return false;

            }

        }

        internal static bool MatchesAny(string RelativePath, IEnumerable<string> Patterns)

        {

            foreach (string Pattern in Patterns)

            {

                if (Matches(RelativePath, Pattern))

                {

                    return true;

                }

            }

            return false;

        }

        private static string Normalize(string Value)

        {

            string Normalized = Value.Replace('\\', '/').TrimStart('/');

            while (Normalized.StartsWith("./", StringComparison.Ordinal))

            {

                Normalized = Normalized[2..];

            }

            return Normalized;

        }

        private static Regex GetRegex(string NormalizedPattern)

        {

            using (RegexCacheLock.EnterScope())

            {

                if (RegexCache.TryGetValue(NormalizedPattern, out Regex? Cached))

                {

                    return Cached;

                }

                if (RegexCache.Count >= RegexCacheLimit)

                {

                    RegexCache.Clear();

                }

                Regex Created = new(
                    BuildRegex(NormalizedPattern),
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                    TimeSpan.FromSeconds(1)
                );
                RegexCache[NormalizedPattern] = Created;

                return Created;

            }

        }

        private static string BuildRegex(string Pattern)

        {

            StringBuilder Builder = new("^");
            string[] Segments = Pattern.Split('/');

            for (int Index = 0; Index < Segments.Length; Index++)

            {

                string Segment = Segments[Index];
                bool IsLast = Index == Segments.Length - 1;

                if (Segment == "**")

                {

                    _ = Builder.Append(IsLast ? ".*" : "(?:[^/]+/)*");

                    continue;

                }

                foreach (char Character in Segment)

                {

                    _ = Builder.Append(
                        Character == '*'
                            ? "[^/]*"
                            : Character == '?'
                            ? "[^/]"
                            : Regex.Escape(Character.ToString())
                    );

                }

                if (!IsLast)

                {

                    _ = Builder.Append('/');

                }

            }

            _ = Builder.Append('$');

            return Builder.ToString();

        }

    }

}
