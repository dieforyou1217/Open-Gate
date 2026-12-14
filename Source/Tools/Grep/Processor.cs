using System.Text;
using System.Text.RegularExpressions;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.Grep

{
    internal static class Processor

    {
        private const long AbsoluteMaxFileBytes = 64L * 1024 * 1024;
        private const long AbsoluteMaxScanBytes = 536_870_912L;
        private const int AbsoluteMaxMatches = 100_000;
        private const int AbsoluteMaxFiles = 100_000;
        private const int AbsoluteMaxContextLines = 1000;
        private const int AbsoluteMaxDepth = 128;
        private const int AbsoluteMaxLineLength = 1_048_576;
        private const int AbsoluteMaxOutputCharacters = 8_000_000;

        internal static Result Execute(Request Request, ServerSettings Settings)
        {
            GrepPermissionSettings Permissions =
                Settings.Grep
                ?? throw new InvalidOperationException("Local configuration is invalid.");
            LimitSettings Limits = Settings.Limits ?? new LimitSettings();

            if (string.IsNullOrWhiteSpace(Request.Path))
            {

                throw new InvalidOperationException("Path is required.");

            }

            if (string.IsNullOrEmpty(Request.Query))
            {

                throw new InvalidOperationException("Query is required.");

            }

            string? SearchMode = NormalizeEnumValue(
                Request.SearchMode,
                "Literal",
                ["Literal", "WholeWord", "Regex", "RegexMultiline"]
            );

            if (SearchMode is not ("Literal" or "WholeWord" or "Regex" or "RegexMultiline"))
            {

                throw new InvalidOperationException(
                    "SearchMode must be one of: Literal, WholeWord, Regex, RegexMultiline."
                );

            }

            if (SearchMode is "Regex" or "RegexMultiline" && !Permissions.AllowRegex)
            {

                throw new InvalidOperationException(
                    "Regex search is disabled by local permissions."
                );

            }

            if (SearchMode == "RegexMultiline" && !Permissions.AllowMultiline)
            {

                throw new InvalidOperationException(
                    "Multiline search is disabled by local permissions."
                );

            }

            bool QueryHasLineBreak = Request.Query.Contains('\n') || Request.Query.Contains('\r');

            if (QueryHasLineBreak && SearchMode != "RegexMultiline")
            {

                throw new InvalidOperationException(
                    "Query must not contain line breaks unless SearchMode is RegexMultiline."
                );

            }

            if (
                (Request.ContextBeforeLines > 0 || Request.ContextAfterLines > 0)
                && !Permissions.AllowContext
            )
            {

                throw new InvalidOperationException(
                    "Context lines are disabled by local permissions."
                );

            }

            if (
                Request.ContextBeforeLines is < 0 or > AbsoluteMaxContextLines
                || Request.ContextAfterLines is < 0 or > AbsoluteMaxContextLines
            )
            {

                throw new InvalidOperationException(
                    $"Context lines must be between 0 and {AbsoluteMaxContextLines}."
                );

            }

            if (SearchMode == "RegexMultiline" && Request.ContextAfterLines + Request.ContextBeforeLines > 0)
            {

                throw new InvalidOperationException(
                    "Context lines are not supported with RegexMultiline; matches already span lines."
                );

            }

            if (Request.IncludeHidden && !Permissions.AllowHiddenOrSystemFiles)
            {

                throw new InvalidOperationException(
                    "Hidden or system files are blocked by local permissions."
                );

            }

            if (Request.MatchOffset < 0)
            {

                throw new InvalidOperationException("MatchOffset must be greater than or equal to 0.");

            }

            if (Request.StartByte < 0)
            {

                throw new InvalidOperationException("StartByte must be greater than or equal to 0.");

            }

            if (Request.StartByte > 0 && string.IsNullOrWhiteSpace(Request.StartFile))
            {

                throw new InvalidOperationException("StartByte requires StartFile.");

            }

            if (Request.MaxDepth is < 0 or > AbsoluteMaxDepth)
            {

                throw new InvalidOperationException(
                    $"MaxDepth must be between 0 and {AbsoluteMaxDepth}."
                );

            }

            int MaxMatches = Request.MaxMatches ?? Limits.DefaultGrepMatches;

            if (MaxMatches is <= 0 or > AbsoluteMaxMatches)
            {

                throw new InvalidOperationException(
                    $"MaxMatches must be between 1 and {AbsoluteMaxMatches}."
                );

            }

            int MaxFiles = Request.MaxFiles ?? Limits.DefaultGrepFiles;

            if (MaxFiles is <= 0 or > AbsoluteMaxFiles)
            {

                throw new InvalidOperationException(
                    $"MaxFiles must be between 1 and {AbsoluteMaxFiles}."
                );

            }

            long MaxScanBytes = Request.MaxScanBytes ?? Limits.DefaultGrepMaxScanBytes;

            if (MaxScanBytes is <= 0 or > AbsoluteMaxScanBytes)
            {

                throw new InvalidOperationException(
                    $"MaxScanBytes must be between 1 and {AbsoluteMaxScanBytes}."
                );

            }

            int MaxOutputCharacters = Request.MaxOutputCharacters ?? Limits.DefaultMaxOutputCharacters;

            if (MaxOutputCharacters is <= 0 or > AbsoluteMaxOutputCharacters)
            {

                throw new InvalidOperationException(
                    $"MaxOutputCharacters must be between 1 and {AbsoluteMaxOutputCharacters}."
                );

            }

            string? OutputMode = NormalizeEnumValue(
                Request.OutputMode,
                "Content",
                ["Content", "FilesWithMatches", "Count"]
            );

            if (OutputMode is not ("Content" or "FilesWithMatches" or "Count"))
            {

                throw new InvalidOperationException(
                    "OutputMode must be one of: Content, FilesWithMatches, Count."
                );

            }

            string? DecodingErrors = NormalizeEnumValue(
                Request.DecodingErrors,
                "Replace",
                ["Strict", "Replace"]
            );

            if (DecodingErrors is not ("Strict" or "Replace"))
            {

                throw new InvalidOperationException(
                    "DecodingErrors must be one of: Strict, Replace."
                );

            }

            string? BinaryPolicy = NormalizeEnumValue(
                Request.BinaryPolicy,
                "Skip",
                ["Skip", "Error"]
            );

            if (BinaryPolicy is not ("Skip" or "Error"))
            {

                throw new InvalidOperationException(
                    "BinaryPolicy must be one of: Skip, Error."
                );

            }

            GlobGuard.ValidatePatterns(Request.IncludePattern);
            GlobGuard.ValidatePatterns(Request.ExcludePattern);

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            Regex? LinePattern = BuildLinePattern(Request.Query, SearchMode, Request.CaseSensitive);

            Regex? MultilinePattern =
                SearchMode == "RegexMultiline"
                    ? new Regex(
                        Request.Query,
                        (
                            Request.CaseSensitive
                                ? RegexOptions.None
                                : RegexOptions.IgnoreCase | RegexOptions.CultureInvariant
                        )
                        | RegexOptions.Multiline,
                        TimeSpan.FromSeconds(2L)
                    )
                    : null;
            List<string> Files = [];
            List<string> SkippedFiles = [];
            List<string> CollectionSkippedFiles = [];
            bool FilesCapped = false;
            string RelativeRoot;

            if (File.Exists(ResolvedPath))
            {

                string SingleName = Path.GetFileName(ResolvedPath);
                bool SingleHidden =
                    (File.GetAttributes(ResolvedPath) & (FileAttributes.Hidden | FileAttributes.System))
                    != 0;
                bool SingleIncluded =
                    (!SingleHidden || Request.IncludeHidden)
                    && (
                        Request.IncludePattern.Count == 0
                        || GlobGuard.MatchesAny(SingleName, Request.IncludePattern)
                    )
                    && (
                        Request.ExcludePattern.Count == 0
                        || !GlobGuard.MatchesAny(SingleName, Request.ExcludePattern)
                    );

                if (SingleIncluded)
                {

                    Files.Add(ResolvedPath);

                }

                RelativeRoot = Path.GetDirectoryName(ResolvedPath) ?? ResolvedPath;

            }
            else if (Directory.Exists(ResolvedPath))
            {

                RelativeRoot = ResolvedPath;

                FilesCapped = CollectFiles(
                    ResolvedPath,
                    Request,
                    Permissions,
                    Files,
                    AbsoluteMaxFiles,
                    CollectionSkippedFiles
                );

            }
            else
            {

                throw new FileNotFoundException("Requested path was not found.");

            }

            Files.Sort(StringComparer.OrdinalIgnoreCase);

            List<MatchInfo> Entries = [];
            int FilesSearched = 0;
            int FilesWithMatches = 0;
            int MatchesDelivered = 0;
            int SummariesSeen = 0;
            long MatchesSeen = 0;
            long BytesRead = 0;
            bool Truncated = false;
            string? NextScanFile = null;
            long? NextScanByte = null;
            int? NextMatchOffset = null;
            string StartFileKey = (Request.StartFile ?? string.Empty)
                .Replace('\\', '/')
                .TrimStart('/');

            while (StartFileKey.StartsWith("./", StringComparison.Ordinal))
            {

                StartFileKey = StartFileKey[2..];

            }

            bool ReachedStartFile = StartFileKey.Length == 0;
            int EffectiveMatchOffset = StartFileKey.Length == 0 ? Request.MatchOffset : 0;
            bool StopAll = false;

            foreach (string FilePath in Files)
            {

                if (StopAll)

                {

                    break;

                }

                string RelativePath = Path
                    .GetRelativePath(RelativeRoot, FilePath)
                    .Replace('\\', '/');

                if (!ReachedStartFile)
                {

                    if (
                        string.Equals(
                            RelativePath,
                            StartFileKey,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {

                        ReachedStartFile = true;

                    }
                    else
                    {

                        continue;

                    }

                }

                if (FilesSearched >= MaxFiles)
                {

                    Truncated = true;
                    NextScanFile = RelativePath;
                    NextScanByte = 0;

                    break;

                }

                long FileStartByte =
                    string.Equals(RelativePath, StartFileKey, StringComparison.OrdinalIgnoreCase)
                        ? Request.StartByte
                        : 0;

                try
                {

                    using FileStream StreamObject = PathGuard.OpenReadStream(
                        FilePath,
                        Permissions.FollowLinks
                    );
                    string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                        StreamObject,
                        Permissions.AllowNetworkPaths,
                        Permissions.AllowHiddenOrSystemFiles
                    );

                    if (!Permissions.FollowLinks)
                    {

                        PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, FilePath);

                    }

                    if (Permissions.BlockSensitiveFiles)
                    {

                        if (PolicyGuard.IsSensitiveFileName(FinalPath))
                        {

                            throw new InvalidOperationException(
                                "Access to this file is blocked by local permissions."
                            );

                        }

                        PolicyGuard.EnsureFileAllowed(FinalPath);

                    }

                    if (
                        !PolicyGuard.TryGetHandleMetadata(
                            "initial",
                            StreamObject,
                            out long HandleSize,
                            out _,
                            out _,
                            out _,
                            out _,
                            out int MetadataNativeError,
                            out string? MetadataFailureDetail
                        )
                    )
                    {

                        throw new InvalidOperationException(
                            MetadataFailureDetail
                                ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                        );

                    }

                    if (HandleSize > AbsoluteMaxFileBytes)
                    {

                        SkippedFiles.Add(RelativePath + " (file exceeds 64 MiB)");

                        continue;

                    }

                    if (FileStartByte > HandleSize)
                    {

                        throw new InvalidOperationException(
                            $"StartByte ({FileStartByte}) is beyond the end of {RelativePath} ({HandleSize} bytes)."
                        );

                    }

                    long RemainingBudget = MaxScanBytes - BytesRead;
                    long BytesAvailable = HandleSize - FileStartByte;
                    long BytesToRead = Math.Min(BytesAvailable, RemainingBudget);

                    if (BytesToRead <= 0)

                    {

                        if (FileStartByte >= HandleSize)

                        {

                            continue;

                        }

                        Truncated = true;
                        NextScanFile = RelativePath;
                        NextScanByte = FileStartByte;

                        break;

                    }

                    bool BudgetLimited = BytesToRead < BytesAvailable;
                    bool AtFileStart = FileStartByte == 0;
                    bool Strict = DecodingErrors == "Strict";
                    Encoding? HeadDecoder = null;
                    string? HeadEncodingName = null;

                    if (!AtFileStart)
                    {

                        _ = StreamObject.Seek(0, SeekOrigin.Begin);
                        byte[] HeadBuffer = ReadExactly(
                            StreamObject,
                            Math.Min(HandleSize, 1024)
                        );
                        (HeadDecoder, HeadEncodingName, _) = ResolveEncoding(HeadBuffer, Strict);

                    }

                    _ = StreamObject.Seek(FileStartByte, SeekOrigin.Begin);
                    byte[] Buffer = ReadExactly(StreamObject, BytesToRead);
                    BytesRead += Buffer.Length;
                    Encoding Decoder;
                    string EncodingName;
                    int PreambleLength;

                    if (AtFileStart)
                    {

                        (Decoder, EncodingName, PreambleLength) = ResolveEncoding(Buffer, Strict);

                    }
                    else
                    {

                        Decoder = HeadDecoder!;
                        EncodingName = HeadEncodingName!;
                        PreambleLength = 0;

                    }

                    int DecodeOffset = AtFileStart ? PreambleLength : 0;
                    string Text;

                    int DecodeLength = Buffer.Length - DecodeOffset;

                    if (Strict && BudgetLimited)
                    {

                        DecodeLength = Math.Max(0, DecodeLength - 3);

                    }

                    try
                    {

                        int TrimAttempts = 0;

                        while (true)
                        {

                            try
                            {

                                Text = Decoder.GetString(Buffer, DecodeOffset, DecodeLength);

                                break;

                            }
                            catch (DecoderFallbackException)
                                when (Strict && BudgetLimited && TrimAttempts < 4)
                            {

                                TrimAttempts++;
                                DecodeLength = Math.Max(0, DecodeLength - 1);

                            }

                        }

                    }
                    catch (DecoderFallbackException)
                    {

                        SkippedFiles.Add(RelativePath + " (invalid " + EncodingName + ")");

                        continue;

                    }

                    if (Text.Contains('\0'))
                    {

                        if (BinaryPolicy == "Error")
                        {

                            throw new InvalidOperationException(
                                $"Binary file refused: {RelativePath}."
                            );

                        }

                        SkippedFiles.Add(RelativePath + " (binary)");

                        continue;

                    }

                    FilesSearched++;
                    int FileMatches = 0;
                    bool ScanCut = false;
                    long RunningBytes = FileStartByte + DecodeOffset;
                    Queue<(int LineNumber, string Text)> BeforeQueue = new();
                    int LineNumber =
                        FileStartByte > 0
                            ? CountLinesBefore(
                                StreamObject,
                                FileStartByte,
                                Request.ContextBeforeLines,
                                BeforeQueue
                            )
                            : 0;
                    int LineStart = 0;
                    int CharIndex = 0;
                    int ContextAfterRemaining = 0;
                    int SegmentLineOrdinal = 0;
                    int MultilineLastSeenEnd = -1;
                    System.Diagnostics.Stopwatch RegexStopwatch = new();
                    List<long> LineBoundaries = ComputeLineBoundaryBytes(
                        Buffer,
                        DecodeOffset,
                        EncodingName
                    );
                    int LastEmittedLine = 0;

                    if (MultilinePattern != null)
                    {

                        try
                        {

                            int MultilineCutIndex = 0;

                            if (BudgetLimited)
                            {

                                int BoundaryIndex = 0;

                                while (BoundaryIndex < Text.Length)
                                {

                                    if (Text[BoundaryIndex] is not ('\r' or '\n'))
                                    {

                                        BoundaryIndex++;

                                        continue;

                                    }

                                    int TerminatorEnd =
                                        Text[BoundaryIndex] == '\r'
                                        && BoundaryIndex + 1 < Text.Length
                                        && Text[BoundaryIndex + 1] == '\n'
                                            ? BoundaryIndex + 2
                                            : BoundaryIndex + 1;
                                    MultilineCutIndex = TerminatorEnd;
                                    BoundaryIndex = TerminatorEnd;

                                }

                            }

                            int SearchPosition = 0;
                            int CountedUpTo = 0;
                            int CountedLines = LineNumber;

                            RegexStopwatch.Start();

                            while (SearchPosition <= Text.Length)
                            {

                                Match MultilineMatch = MultilinePattern.Match(
                                    Text,
                                    SearchPosition
                                );

                                if (!MultilineMatch.Success)
                                {

                                    break;

                                }

                                SearchPosition =
                                    MultilineMatch.Index + Math.Max(MultilineMatch.Length, 1);

                                while (CountedUpTo < MultilineMatch.Index)
                                {

                                    char CountedCharacter = Text[CountedUpTo];

                                    if (CountedCharacter == '\n')
                                    {

                                        if (
                                            CountedUpTo == 0
                                            || Text[CountedUpTo - 1] != '\r'
                                        )
                                        {

                                            CountedLines++;

                                        }

                                    }
                                    else if (CountedCharacter == '\r')
                                    {

                                        CountedLines++;

                                    }

                                    CountedUpTo++;

                                }

                                int MatchLineNumber = CountedLines + 1;

                                if (RegexStopwatch.Elapsed > TimeSpan.FromSeconds(10))
                                {

                                    throw new InvalidOperationException(
                                        "The regular expression took too long to evaluate."
                                    );

                                }

                                FileMatches++;
                                MatchesSeen++;
                                MultilineLastSeenEnd =
                                    MultilineMatch.Index + MultilineMatch.Length;

                                if (MatchesSeen <= EffectiveMatchOffset)

                                {

                                    continue;

                                }

                                if (OutputMode == "Content")
                                {

                                    string MatchedLine =
                                        MultilineMatch.Value.ReplaceLineEndings(" ");

                                    Entries.Add(
                                        new MatchInfo
                                        {
                                            Path = FinalPath,
                                            LineNumber = MatchLineNumber,
                                            Line = BoundLine(MatchedLine),
                                            IsMatch = true,
                                        }
                                    );
                                    MatchesDelivered++;

                                    if (MatchesDelivered >= MaxMatches)
                                    {

                                        NextMatchOffset =
                                            EffectiveMatchOffset + MatchesDelivered;
                                        Truncated = true;
                                        StopAll = true;

                                        break;

                                    }

                                }

                            }

                            if (BudgetLimited)
                            {

                                int ResumeIndex =
                                    MultilineLastSeenEnd >= 0
                                        ? MultilineLastSeenEnd
                                        : MultilineCutIndex;
                                RunningBytes =
                                    FileStartByte
                                    + CharOffsetToByteOffset(
                                        Buffer,
                                        DecodeOffset,
                                        EncodingName,
                                        Decoder,
                                        ResumeIndex
                                    );

                            }

                        }
                        catch (RegexMatchTimeoutException)

                        {

                            throw new InvalidOperationException(
                                "The regular expression took too long to evaluate."
                            );

                        }

                    }
                    else
                    {

                        while (CharIndex <= Text.Length)

                        {

                            bool AtEnd = CharIndex == Text.Length;

                            if (AtEnd && LineStart == Text.Length)
                            {

                                break;

                            }

                            if (AtEnd && BudgetLimited)
                            {

                                ScanCut = true;

                                break;

                            }

                            if (!AtEnd && Text[CharIndex] is not ('\r' or '\n'))

                            {

                                CharIndex++;

                                continue;

                            }

                            int TerminatorLength = 0;

                            if (!AtEnd)

                            {

                                TerminatorLength =
                                    Text[CharIndex] == '\r'
                                    && CharIndex + 1 < Text.Length
                                    && Text[CharIndex + 1] == '\n'
                                        ? 2
                                        : 1;

                            }

                            string LineText = Text[LineStart..CharIndex];
                            LineNumber++;
                            bool IsMatch;

                            RegexStopwatch.Start();

                            try
                            {

                                IsMatch = LinePattern == null
                                    ? LineText.Contains(
                                        Request.Query,
                                        Request.CaseSensitive
                                            ? StringComparison.Ordinal
                                            : StringComparison.OrdinalIgnoreCase
                                    )
                                    : LinePattern.IsMatch(LineText);

                            }
                            catch (RegexMatchTimeoutException)
                            {

                                throw new InvalidOperationException(
                                    "The regular expression took too long to evaluate."
                                );

                            }
                            finally
                            {

                                RegexStopwatch.Stop();

                            }

                            if (RegexStopwatch.Elapsed > TimeSpan.FromSeconds(10))
                            {

                                throw new InvalidOperationException(
                                    "The regular expression took too long to evaluate."
                                );

                            }

                            if (IsMatch)

                            {

                                FileMatches++;
                                MatchesSeen++;

                                if (MatchesSeen > EffectiveMatchOffset)

                                {

                                    if (OutputMode == "Content")
                                    {

                                        if (MatchesDelivered >= MaxMatches)
                                        {

                                            NextMatchOffset =
                                                EffectiveMatchOffset + MatchesDelivered;
                                            Truncated = true;
                                            StopAll = true;

                                            break;

                                        }

                                        foreach ((int ContextLine, string ContextText) in BeforeQueue)

                                        {

                                            if (ContextLine <= LastEmittedLine)

                                            {

                                                continue;

                                            }

                                            Entries.Add(
                                                new MatchInfo
                                                {
                                                    Path = FinalPath,
                                                    LineNumber = ContextLine,
                                                    Line = BoundLine(ContextText),
                                                    IsMatch = false,
                                                }
                                            );
                                            LastEmittedLine = ContextLine;

                                        }

                                        Entries.Add(
                                            new MatchInfo
                                            {
                                                Path = FinalPath,
                                                LineNumber = LineNumber,
                                                Line = BoundLine(LineText),
                                                IsMatch = true,
                                            }
                                        );
                                        LastEmittedLine = LineNumber;
                                        MatchesDelivered++;
                                    }

                                    ContextAfterRemaining = Request.ContextAfterLines;
                                    BeforeQueue.Clear();

                                }
                                else
                                {

                                    if (
                                        MatchesSeen == EffectiveMatchOffset
                                        && EffectiveMatchOffset > 0
                                    )
                                    {

                                        ContextAfterRemaining = Request.ContextAfterLines;

                                    }

                                    BeforeQueue.Clear();

                                    if (Request.ContextBeforeLines > 0)
                                    {

                                        BeforeQueue.Enqueue((LineNumber, LineText));

                                        while (BeforeQueue.Count > Request.ContextBeforeLines)
                                        {

                                            _ = BeforeQueue.Dequeue();

                                        }

                                    }

                                }

                            }
                            else if (ContextAfterRemaining > 0 && OutputMode == "Content")

                            {

                                if (LineNumber > LastEmittedLine)

                                {

                                    Entries.Add(
                                        new MatchInfo
                                        {
                                            Path = FinalPath,
                                            LineNumber = LineNumber,
                                            Line = BoundLine(LineText),
                                            IsMatch = false,
                                        }
                                    );
                                    LastEmittedLine = LineNumber;

                                }

                                ContextAfterRemaining--;

                            }
                            else if (Request.ContextBeforeLines > 0)

                            {

                                BeforeQueue.Enqueue((LineNumber, LineText));

                                while (BeforeQueue.Count > Request.ContextBeforeLines)

                                {

                                    _ = BeforeQueue.Dequeue();

                                }

                            }

                            RunningBytes =
                                FileStartByte
                                + (
                                    SegmentLineOrdinal < LineBoundaries.Count
                                        ? LineBoundaries[SegmentLineOrdinal]
                                        : Buffer.Length
                                );
                            SegmentLineOrdinal++;
                            LineStart = CharIndex + TerminatorLength;
                            CharIndex = LineStart;

                            if (
                                BytesRead - Buffer.Length
                                    + (RunningBytes - FileStartByte)
                                    > MaxScanBytes
                                && !AtEnd
                            )

                            {

                                ScanCut = true;

                                break;

                            }

                            if (AtEnd)

                            {

                                break;

                            }

                            if (MatchesDelivered >= MaxMatches)

                            {

                                NextMatchOffset = EffectiveMatchOffset + MatchesDelivered;
                                Truncated = true;
                                StopAll = true;

                                break;

                            }

                        }

                    }

                    if (
                        OutputMode != "Content"
                        && FileStartByte > 0
                        && !ScanCut
                        && !BudgetLimited
                    )
                    {

                        FileMatches += CountPrefixMatches(
                            StreamObject,
                            FileStartByte,
                            Request.Query,
                            Request.CaseSensitive,
                            LinePattern,
                            MultilinePattern
                        );

                    }

                    if (FileMatches > 0)

                    {

                        FilesWithMatches++;
                    }

                    if (
                        OutputMode != "Content"
                        && FileMatches > 0
                        && !ScanCut
                        && !BudgetLimited
                    )

                    {

                        SummariesSeen++;

                        if (SummariesSeen > EffectiveMatchOffset)
                        {

                            if (OutputMode == "FilesWithMatches")
                            {

                                Entries.Add(
                                    new MatchInfo
                                    {
                                        Path = FinalPath,
                                        LineNumber = 0,
                                        Line = RelativePath,
                                        IsMatch = true,
                                        Count = FileMatches,
                                    }
                                );

                            }
                            else
                            {

                                Entries.Add(
                                    new MatchInfo
                                    {
                                        Path = FinalPath,
                                        LineNumber = 0,
                                        Line = RelativePath + ": " + FileMatches,
                                        IsMatch = true,
                                        Count = FileMatches,
                                    }
                                );

                            }

                            MatchesDelivered++;

                            if (MatchesDelivered >= MaxMatches)
                            {

                                NextMatchOffset = EffectiveMatchOffset + MatchesDelivered;
                                Truncated = true;
                                StopAll = true;

                            }

                        }

                    }

                    if (ScanCut)

                    {

                        if (RunningBytes <= FileStartByte)
                        {

                            throw new InvalidOperationException(
                                $"MaxScanBytes ({MaxScanBytes}) is too small to scan the next complete line in {RelativePath}; raise MaxScanBytes and retry."
                            );

                        }

                        Truncated = true;
                        NextScanFile = RelativePath;
                        NextScanByte = RunningBytes;

                        break;

                    }

                    if (BudgetLimited)

                    {

                        if (RunningBytes <= FileStartByte)

                        {

                            throw new InvalidOperationException(
                                $"MaxScanBytes ({MaxScanBytes}) is too small to scan the next complete line in {RelativePath}; raise MaxScanBytes and retry."
                            );

                        }

                        Truncated = true;
                        NextScanFile = RelativePath;
                        NextScanByte = RunningBytes;

                        break;

                    }

                }
                catch (Exception Ex)
                    when (Ex
                        is InvalidOperationException
                            or IOException
                            or UnauthorizedAccessException
                            or NotSupportedException)

                {

                    if (Ex is InvalidOperationException && IsFatalGrepError(Ex))
                    {

                        throw;

                    }

                    SkippedFiles.Add(RelativePath + " (" + Ex.Message + ")");

                }

            }

            if (!ReachedStartFile)
            {

                throw new InvalidOperationException(
                    $"StartFile '{Request.StartFile}' was not found in the current listing; restart without StartFile."
                );

            }

            if (CollectionSkippedFiles.Count > 0)
            {

                SkippedFiles.AddRange(CollectionSkippedFiles);
                Truncated = true;

            }

            if (FilesCapped)
            {

                Truncated = true;

            }

            if (OutputMode != "Content")
            {

                ApplySummaryPaging(EffectiveMatchOffset, Entries, MaxOutputCharacters, ref Truncated, ref NextMatchOffset, ref MatchesDelivered);

            }
            else
            {

                ApplyOutputLimit(
                    Entries,
                    MaxOutputCharacters,
                    EffectiveMatchOffset,
                    ref Truncated,
                    ref NextMatchOffset
                );

            }

            int MatchLineCount = Entries.Count(Entry => Entry.IsMatch);
            string Content =
                $"Searched {FilesSearched} file(s): {FilesWithMatches} with matches, {MatchLineCount} result line(s) delivered"
                + (Truncated ? "; truncated" : string.Empty)
                + ".";

            return new Result
            {
                Path = ResolvedPath,
                SearchMode = SearchMode,
                Query = Request.Query,
                Matches = Entries,
                MatchesFound = MatchLineCount,
                FilesSearched = FilesSearched,
                FilesWithMatches = FilesWithMatches,
                Truncated = Truncated,
                NextMatchOffset = NextMatchOffset,
                NextScanFile = NextScanFile,
                NextScanByte = NextScanByte,
                SkippedFiles = SkippedFiles,
                Content = Content,
            };
        }

        private static bool IsFatalGrepError(Exception Ex)

        {
            return Ex.Message.StartsWith("The regular expression took too long", StringComparison.Ordinal)
                || Ex.Message.StartsWith("Binary file refused", StringComparison.Ordinal)
                || Ex.Message.StartsWith("StartByte (", StringComparison.Ordinal);
        }

        private static void ApplySummaryPaging(
            int MatchOffset,
            List<MatchInfo> Entries,
            int MaxOutputCharacters,
            ref bool Truncated,
            ref int? NextMatchOffset,
            ref int MatchesDelivered
        )

        {
            int TotalCharacters = Entries.Sum(Entry => Entry.Line.Length + 1);
            int Delivered = Entries.Count;

            while (Entries.Count > 1 && TotalCharacters > MaxOutputCharacters)

            {
                TotalCharacters -= Entries[^1].Line.Length + 1;
                Entries.RemoveAt(Entries.Count - 1);
                Delivered--;
            }

            if (Delivered < MatchesDelivered)

            {
                Truncated = true;
                NextMatchOffset = MatchOffset + Delivered;
                MatchesDelivered = Delivered;
            }

        }

        private static void ApplyOutputLimit(
            List<MatchInfo> Entries,
            int MaxOutputCharacters,
            int MatchOffset,
            ref bool Truncated,
            ref int? NextMatchOffset
        )

        {
            int TotalCharacters = Entries.Sum(Entry => Entry.Line.Length + 1);
            int RemainingMatches = Entries.Count(Entry => Entry.IsMatch);
            bool Trimmed = false;

            while (Entries.Count > 0 && TotalCharacters > MaxOutputCharacters)

            {

                int AfterRemovalMatches = RemainingMatches - (Entries[^1].IsMatch ? 1 : 0);

                if (AfterRemovalMatches == 0)
                {

                    break;

                }

                TotalCharacters -= Entries[^1].Line.Length + 1;

                if (Entries[^1].IsMatch)
                {

                    RemainingMatches--;

                }

                Entries.RemoveAt(Entries.Count - 1);
                Trimmed = true;

            }

            if (!Trimmed)
            {

                return;

            }

            Truncated = true;
            NextMatchOffset = MatchOffset + RemainingMatches;

        }

        private static byte[] ReadExactly(FileStream StreamObject, long Length)

        {
            byte[] Bytes = new byte[Length];
            int Total = 0;

            while (Total < Bytes.Length)

            {
                int ReadNow = StreamObject.Read(Bytes, Total, Bytes.Length - Total);

                if (ReadNow == 0)

                {

                    throw new IOException("The file ended before the requested length.");

                }

                Total += ReadNow;

            }

            return Bytes;

        }

        private static (Encoding Decoder, string Name, int PreambleLength) ResolveEncoding(
            byte[] Buffer,
            bool Strict
        )

        {
            if (
                Buffer.Length >= 4
                && Buffer[0] == 0xFF
                && Buffer[1] == 0xFE
                && Buffer[2] == 0x00
                && Buffer[3] == 0x00
            )
            {

                return (new UTF32Encoding(false, true, Strict), "UTF32LE", 4);

            }

            if (
                Buffer.Length >= 4
                && Buffer[0] == 0x00
                && Buffer[1] == 0x00
                && Buffer[2] == 0xFE
                && Buffer[3] == 0xFF
            )
            {

                return (new UTF32Encoding(true, true, Strict), "UTF32BE", 4);

            }

            if (Buffer.Length >= 3 && Buffer[0] == 0xEF && Buffer[1] == 0xBB && Buffer[2] == 0xBF)
            {

                return (new UTF8Encoding(false, Strict), "UTF8", 3);

            }

            if (Buffer.Length >= 2 && Buffer[0] == 0xFF && Buffer[1] == 0xFE)
            {

                return (new UnicodeEncoding(false, true, Strict), "UTF16LE", 2);

            }

            if (Buffer.Length >= 2 && Buffer[0] == 0xFE && Buffer[1] == 0xFF)
            {

                return (new UnicodeEncoding(true, true, Strict), "UTF16BE", 2);

            }

            return PolicyGuard.DetectBOMlessEncoding(Buffer) switch
            {
                "UTF16LE" => (new UnicodeEncoding(false, false, Strict), "UTF16LE", 0),
                "UTF16BE" => (new UnicodeEncoding(true, false, Strict), "UTF16BE", 0),
                "UTF32LE" => (new UTF32Encoding(false, false, Strict), "UTF32LE", 0),
                "UTF32BE" => (new UTF32Encoding(true, false, Strict), "UTF32BE", 0),
                _ => (new UTF8Encoding(false, Strict), "UTF8", 0),
            };

        }

        private static Regex? BuildLinePattern(
            string Query,
            string SearchMode,
            bool CaseSensitive
        )

        {
            RegexOptions Options = CaseSensitive
                ? RegexOptions.None
                : RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

            return SearchMode switch
            {
                "WholeWord" => new Regex(
                    "(?<!\\w)" + Regex.Escape(Query) + "(?!\\w)",
                    Options,
                    TimeSpan.FromSeconds(2L)
                ),
                "Regex" => new Regex(Query, Options, TimeSpan.FromSeconds(2L)),
                _ => null,
            };

        }

        private static bool CollectFiles(
            string RootPath,
            Request Request,
            GrepPermissionSettings Permissions,
            List<string> Files,
            int FileCap,
            List<string> CollectionSkippedFiles
        )

        {
            HashSet<string> RootAncestors = new(StringComparer.OrdinalIgnoreCase)
            {
                CanonicalDirectoryKey(RootPath),
            };
            Queue<(string DirectoryPath, int Depth, HashSet<string> AncestorKeys)> Pending =
                new();
            Pending.Enqueue((RootPath, 0, RootAncestors));

            while (Pending.Count > 0 && Files.Count < FileCap)

            {
                (string DirectoryPath, int Depth, HashSet<string> AncestorKeys) =
                    Pending.Dequeue();

                try
                {
                    foreach (string EntryPath in Directory.EnumerateFileSystemEntries(DirectoryPath))
                    {

                        FileAttributes Attributes;

                        try
                        {
                            Attributes = File.GetAttributes(EntryPath);
                        }
                        catch (Exception Ex)
                            when (Ex is IOException or UnauthorizedAccessException)
                        {

                            CollectionSkippedFiles.Add(
                                Path.GetRelativePath(RootPath, EntryPath).Replace('\\', '/')
                                + " ("
                                + Ex.GetType().Name
                                + ")"
                            );

                            continue;
                        }

                        bool IsDirectory = (Attributes & FileAttributes.Directory) != 0;
                        bool IsReparsePoint = (Attributes & FileAttributes.ReparsePoint) != 0;
                        bool IsHiddenOrSystem =
                            (Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                        string RelativePath = Path
                            .GetRelativePath(RootPath, EntryPath)
                            .Replace('\\', '/');

                        if (IsHiddenOrSystem && !Request.IncludeHidden)
                        {

                            continue;
                        }

                        if (
                            IsReparsePoint
                            && !Request.IncludeHidden
                            && PathGuard.LinkTargetIsHiddenOrSystem(EntryPath)
                        )
                        {

                            continue;
                        }

                        if (
                            Permissions.BlockSensitiveFiles
                            && PolicyGuard.IsSensitiveFileName(EntryPath)
                        )
                        {

                            continue;
                        }

                        string? LinkTarget = IsReparsePoint
                            ? PathGuard.ResolveFinalLinkTarget(EntryPath)
                            : null;

                        if (
                            Permissions.BlockSensitiveFiles
                            && LinkTarget != null
                            && !string.Equals(
                                LinkTarget,
                                EntryPath,
                                StringComparison.OrdinalIgnoreCase
                            )
                            && PolicyGuard.IsSensitiveFileName(LinkTarget)
                        )
                        {

                            continue;
                        }

                        if (
                            Request.ExcludePattern.Count > 0
                            && (
                                GlobGuard.MatchesAny(RelativePath, Request.ExcludePattern)
                                || (
                                    IsDirectory
                                    && GlobGuard.MatchesAny(
                                        RelativePath + "/",
                                        Request.ExcludePattern
                                    )
                                )
                            )
                        )
                        {

                            continue;
                        }

                        if (IsDirectory)
                        {

                            bool LinkBlocked =
                                IsReparsePoint
                                && (
                                    !Permissions.FollowLinks
                                    || (
                                        !Permissions.AllowNetworkPaths
                                        && LinkTarget != null
                                        && PathGuard.IsNetworkPath(LinkTarget)
                                    )
                                );

                            if (
                                !LinkBlocked
                                && (
                                    !Request.MaxDepth.HasValue
                                    || Depth + 1 < Request.MaxDepth.Value
                                )
                            )
                            {

                                string ChildKey = CanonicalDirectoryKey(EntryPath);

                                if (!AncestorKeys.Contains(ChildKey))
                                {

                                    HashSet<string> ChildAncestors = new(
                                        AncestorKeys,
                                        StringComparer.OrdinalIgnoreCase
                                    )
                                    {
                                        ChildKey,
                                    };
                                    Pending.Enqueue((EntryPath, Depth + 1, ChildAncestors));

                                }

                            }

                        }
                        else if (
                            (
                                Request.IncludePattern.Count == 0
                                || GlobGuard.MatchesAny(RelativePath, Request.IncludePattern)
                            )
                            && (!Request.MaxDepth.HasValue || Depth + 1 <= Request.MaxDepth.Value)
                        )
                        {

                            Files.Add(EntryPath);

                            if (Files.Count >= FileCap)

                            {

                                return true;

                            }

                        }

                    }

                }
                catch (Exception Ex)
                    when (Ex
                        is UnauthorizedAccessException
                            or IOException
                            or System.Security.SecurityException)
                {

                    CollectionSkippedFiles.Add(
                        Path.GetRelativePath(RootPath, DirectoryPath).Replace('\\', '/')
                        + " ("
                        + Ex.GetType().Name
                        + ")"
                    );

                }

            }

            return false;

        }

        private static string CanonicalDirectoryKey(string DirectoryPath)

        {
            try
            {

                string Target =
                    new DirectoryInfo(DirectoryPath).ResolveLinkTarget(returnFinalTarget: true)
                        ?.FullName
                    ?? DirectoryPath;

                return Path.GetFullPath(Target).TrimEnd('\\', '/');

            }
            catch (Exception)
            {

                return Path.GetFullPath(DirectoryPath).TrimEnd('\\', '/');

            }

        }

        private static string BoundLine(string Line)

        {
            return Line.Length <= AbsoluteMaxLineLength
                ? Line
                : Line[..AbsoluteMaxLineLength] + '…';

        }

        private static string? NormalizeEnumValue(
            string? Value,
            string DefaultValue,
            string[] AllowedValues
        )
        {
            string Normalized = string.IsNullOrWhiteSpace(Value) ? DefaultValue : Value.Trim();

            foreach (string AllowedValue in AllowedValues)
            {

                if (
                    string.Equals(Normalized, AllowedValue, StringComparison.OrdinalIgnoreCase)
                )
                {

                    return AllowedValue;

                }

            }

            return null;
        }

        private static int CountPrefixMatches(
            FileStream StreamObject,
            long ByteCount,
            string Query,
            bool CaseSensitive,
            Regex? LinePattern,
            Regex? MultilinePattern
        )
        {
            _ = StreamObject.Seek(0, SeekOrigin.Begin);
            byte[] Prefix = ReadExactly(StreamObject, ByteCount);
            (Encoding Decoder, _, int PreambleLength) = ResolveEncoding(Prefix, false);
            string PrefixText = Decoder.GetString(
                Prefix,
                PreambleLength,
                Prefix.Length - PreambleLength
            );

            if (MultilinePattern != null)
            {

                try
                {

                    return MultilinePattern.Matches(PrefixText).Count;

                }
                catch (RegexMatchTimeoutException)
                {

                    throw new InvalidOperationException(
                        "The regular expression took too long to evaluate."
                    );

                }

            }

            int Count = 0;
            int LineStartIndex = 0;
            int Index = 0;

            while (Index < PrefixText.Length)
            {

                if (PrefixText[Index] is not ('\r' or '\n'))
                {

                    Index++;

                    continue;

                }

                int TerminatorEnd =
                    PrefixText[Index] == '\r'
                    && Index + 1 < PrefixText.Length
                    && PrefixText[Index + 1] == '\n'
                        ? Index + 2
                        : Index + 1;
                string LineText = PrefixText[LineStartIndex..Index];
                bool IsMatch;

                try
                {

                    IsMatch = LinePattern == null
                        ? LineText.Contains(
                            Query,
                            CaseSensitive
                                ? StringComparison.Ordinal
                                : StringComparison.OrdinalIgnoreCase
                        )
                        : LinePattern.IsMatch(LineText);

                }
                catch (RegexMatchTimeoutException)
                {

                    throw new InvalidOperationException(
                        "The regular expression took too long to evaluate."
                    );

                }

                if (IsMatch)
                {

                    Count++;

                }

                LineStartIndex = TerminatorEnd;
                Index = TerminatorEnd;

            }

            return Count;
        }

        private static long CharOffsetToByteOffset(
            byte[] Buffer,
            int DecodeOffset,
            string EncodingName,
            Encoding DecoderEncoding,
            int CharIndex
        )
        {
            if (CharIndex <= 0)
            {

                return DecodeOffset;

            }

            int UnitSize = EncodingName.StartsWith("UTF32", StringComparison.Ordinal)
                ? 4
                : EncodingName.StartsWith("UTF16", StringComparison.Ordinal)
                ? 2
                : 1;
            Decoder DecoderInstance = DecoderEncoding.GetDecoder();
            char[] CharBuffer = new char[4];
            int CharsProduced = 0;
            int BytesFed = 0;

            while (DecodeOffset + BytesFed < Buffer.Length && CharsProduced < CharIndex)
            {

                int Chunk = Math.Min(UnitSize, Buffer.Length - (DecodeOffset + BytesFed));
                DecoderInstance.Convert(
                    Buffer.AsSpan(DecodeOffset + BytesFed, Chunk),
                    CharBuffer,
                    flush: false,
                    out int BytesUsed,
                    out int CharsUsed,
                    out bool Completed
                );
                _ = Completed;
                BytesFed += BytesUsed == 0 ? Chunk : BytesUsed;
                CharsProduced += CharsUsed;

            }

            return DecodeOffset + BytesFed;
        }

        private static int CountLinesBefore(
            FileStream StreamObject,
            long ByteCount,
            int ContextLines,
            Queue<(int LineNumber, string Text)> BeforeQueue
        )
        {
            _ = StreamObject.Seek(0, SeekOrigin.Begin);
            byte[] Prefix = ReadExactly(StreamObject, ByteCount);
            (Encoding Decoder, _, int PreambleLength) = ResolveEncoding(Prefix, false);
            string PrefixText = Decoder.GetString(
                Prefix,
                PreambleLength,
                Prefix.Length - PreambleLength
            );
            int Count = 0;
            int LineStartIndex = 0;
            int Index = 0;

            while (Index < PrefixText.Length)
            {

                if (PrefixText[Index] is not ('\r' or '\n'))
                {

                    Index++;

                    continue;

                }

                int TerminatorEnd =
                    PrefixText[Index] == '\r'
                    && Index + 1 < PrefixText.Length
                    && PrefixText[Index + 1] == '\n'
                        ? Index + 2
                        : Index + 1;
                Count++;

                if (ContextLines > 0)
                {

                    BeforeQueue.Enqueue((Count, PrefixText[LineStartIndex..Index]));

                    while (BeforeQueue.Count > ContextLines)
                    {

                        _ = BeforeQueue.Dequeue();

                    }

                }

                LineStartIndex = TerminatorEnd;
                Index = TerminatorEnd;

            }

            return Count;
        }

        private static List<long> ComputeLineBoundaryBytes(
            byte[] Buffer,
            int DecodeOffset,
            string EncodingName
        )
        {
            int UnitSize = EncodingName.StartsWith("UTF32", StringComparison.Ordinal)
                ? 4
                : EncodingName.StartsWith("UTF16", StringComparison.Ordinal)
                ? 2
                : 1;
            bool BigEndian = EncodingName.EndsWith("BE", StringComparison.Ordinal);
            List<long> Boundaries = [];
            int Position = DecodeOffset;

            while (Position + UnitSize <= Buffer.Length)
            {

                uint UnitValue = 0;

                for (int ByteIndex = 0; ByteIndex < UnitSize; ByteIndex++)
                {

                    int Shift = BigEndian ? (UnitSize - 1 - ByteIndex) * 8 : ByteIndex * 8;
                    UnitValue |= (uint)Buffer[Position + ByteIndex] << Shift;

                }

                if (UnitValue is 0x0A or 0x0D)
                {

                    long End = Position + UnitSize;

                    if (UnitValue == 0x0D && Position + (2 * UnitSize) <= Buffer.Length)
                    {

                        uint NextValue = 0;

                        for (int ByteIndex = 0; ByteIndex < UnitSize; ByteIndex++)
                        {

                            int Shift = BigEndian
                                ? (UnitSize - 1 - ByteIndex) * 8
                                : ByteIndex * 8;
                            NextValue |= (uint)Buffer[Position + UnitSize + ByteIndex] << Shift;

                        }

                        if (NextValue == 0x0A)
                        {

                            End += UnitSize;

                        }

                    }

                    Boundaries.Add(End);
                    Position = (int)End;

                    continue;

                }

                Position += UnitSize;

            }

            return Boundaries;
        }

    }

}
