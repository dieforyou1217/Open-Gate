using System.Text;
using System.Xml;
using System.Xml.Linq;

using System.Text.Json;
using System.Text.Json.Nodes;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

using YamlDotNet.RepresentationModel;

namespace OpenGate.Tools.ReadStructured

{
    internal static class Processor

    {
        private const long AbsoluteMaxStructuredBytes = 16L * 1024 * 1024;
        private const int AbsoluteMaxMemberPaths = 200;
        private const long AbsoluteMaxYamlConvertedNodes = 100_000;
        internal sealed class StructuredException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
        }

        private sealed record PathToken(string Name, int? Index, bool IsAttribute);

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            ReadStructuredPermissionSettings Permissions =
                Settings.ReadStructured
                ?? throw new InvalidOperationException("Local configuration is invalid.");

            if (Request.IncludeMetadata && !Permissions.AllowMetadata)

            {

                throw new StructuredException(
                    "AccessDenied",
                    "Metadata is disabled by local permissions."
                );

            }

            if (
                !string.IsNullOrWhiteSpace(Request.PathExpression)
                && !Permissions.AllowPathExpressions
            )

            {

                throw new StructuredException(
                    "AccessDenied",
                    "Path expressions are disabled by local permissions."
                );

            }

            if (
                string.IsNullOrWhiteSpace(Request.PathExpression)
                && !Permissions.AllowFullDocument
            )

            {

                throw new StructuredException(
                    "AccessDenied",
                    "Full-document reads are disabled by local permissions."
                );

            }

            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Request.Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))
            {

                throw new InvalidOperationException(
                    "Requested path is a directory, not a file."
                );

            }

            if (!File.Exists(ResolvedPath))
            {

                throw new FileNotFoundException("Requested file was not found.");

            }

            if (Permissions.BlockSensitiveFiles)
            {

                PolicyGuard.EnsureFileAllowed(ResolvedPath);

            }

            using FileStream StreamObject = PathGuard.OpenReadStream(
                ResolvedPath,
                Permissions.FollowLinks
            );
            string FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
                StreamObject,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (!Permissions.FollowLinks)
            {

                PathGuard.EnsureOpenedStreamDidNotFollowLinks(StreamObject, ResolvedPath);

            }

            if (Permissions.BlockSensitiveFiles)
            {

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
                throw new StructuredException(
                    "FileSizeUnavailable",
                    MetadataFailureDetail
                        ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                );

            }

            if (HandleSize > AbsoluteMaxStructuredBytes)
            {

                throw new StructuredException(
                    "InvalidParameters",
                    $"Structured file size {HandleSize} bytes exceeds the maximum readable size of {AbsoluteMaxStructuredBytes} bytes."
                );

            }

            byte[] Bytes = ReadAllBytes(StreamObject, HandleSize);
            string Text = DecodeText(Bytes);
            string Format = DetectFormat(Request.Format, FinalPath, Text);
            List<PathToken> Tokens = ParsePathTokens(Request.PathExpression, Format);

            Result Result = Format switch
            {
                "XML" => ReadXml(Text, FinalPath, HandleSize, Tokens, Request.PathExpression),
                "YAML" => ReadYaml(
                    Text,
                    FinalPath,
                    HandleSize,
                    Tokens,
                    Request.PathExpression
                ),
                _ => ReadJSON(Text, FinalPath, HandleSize, Tokens, Request.PathExpression),
            };

            if (!Request.IncludeMetadata)

            {

                Result.FileSizeBytes = null;

            }

            return Result;
        }

        private static void EnsureNoDuplicateJSONProperties(JsonElement Element)

        {
            if (Element.ValueKind == JsonValueKind.Object)
            {

                HashSet<string> Names = new(StringComparer.Ordinal);

                foreach (JsonProperty Property in Element.EnumerateObject())
                {

                    if (!Names.Add(Property.Name))
                    {

                        throw new StructuredException(
                            "InvalidStructuredData",
                            $"JSON object contains duplicate property '{Property.Name}'."
                        );

                    }

                    EnsureNoDuplicateJSONProperties(Property.Value);

                }

            }
            else if (Element.ValueKind == JsonValueKind.Array)
            {

                foreach (JsonElement Child in Element.EnumerateArray())
                {

                    EnsureNoDuplicateJSONProperties(Child);

                }

            }

        }

        private static Result ReadJSON(
            string Text,
            string Path,
            long FileSize,
            List<PathToken> Tokens,
            string? PathExpression
        )

        {
            JsonDocument Document;

            try
            {

                Document = JsonDocument.Parse(
                    Text,
                    new JsonDocumentOptions
                    {
                        AllowTrailingCommas = false,
                        CommentHandling = JsonCommentHandling.Disallow,
                    }
                );

            }
            catch (JsonException Ex)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "JSON is malformed: " + Ex.Message
                );

            }

            using (Document)
            {
                EnsureNoDuplicateJSONProperties(Document.RootElement);
                JsonElement Current = Document.RootElement;
                string CurrentPath = "$";

                foreach (PathToken Token in Tokens)
                {

                    if (Token.Index.HasValue)
                    {

                        if (Current.ValueKind != JsonValueKind.Array)
                        {

                            throw PathNotFound(
                                $"Path segment [{Token.Index.Value}] does not apply to a non-array value at {CurrentPath}."
                            );

                        }

                        if (Token.Index.Value < 0 || Token.Index.Value >= Current.GetArrayLength())
                        {

                            throw PathNotFound(
                                $"Index {Token.Index.Value} is out of range at {CurrentPath} (length {Current.GetArrayLength()})."
                            );

                        }

                        Current = Current[Token.Index.Value];
                        CurrentPath += $"[{Token.Index.Value}]";
                    }
                    else
                    {

                        if (Current.ValueKind != JsonValueKind.Object)
                        {

                            throw PathNotFound(
                                $"Path segment '{Token.Name}' does not apply to a non-object value at {CurrentPath}."
                            );

                        }

                        if (!Current.TryGetProperty(Token.Name, out JsonElement Next))
                        {

                            throw PathNotFound(
                                $"Property '{Token.Name}' was not found at {CurrentPath}. Available: {JoinAvailable(ObjectKeys(Current))}."
                            );

                        }

                        Current = Next;
                        CurrentPath += ChildPathSuffix(Token.Name);
                    }

                }

                List<string> Members = [];
                bool Truncated = false;

                if (Current.ValueKind == JsonValueKind.Object)
                {

                    foreach (JsonProperty Property in Current.EnumerateObject())
                    {

                        if (Members.Count >= AbsoluteMaxMemberPaths)
                        {
                            Truncated = true;

                            break;
                        }

                        Members.Add(CurrentPath + ChildPathSuffix(Property.Name));
                    }

                }
                else if (Current.ValueKind == JsonValueKind.Array)
                {
                    int ArrayIndex = 0;

                    foreach (JsonElement _ in Current.EnumerateArray())
                    {

                        if (Members.Count >= AbsoluteMaxMemberPaths)
                        {
                            Truncated = true;

                            break;
                        }

                        Members.Add(CurrentPath + $"[{ArrayIndex}]");
                        ArrayIndex++;
                    }

                }

                return new Result
                {
                    Path = Path,
                    Format = "JSON",
                    SelectedPath = string.IsNullOrWhiteSpace(PathExpression)
                        ? "$"
                        : PathExpression.Trim(),
                    ValueText = RenderJSONElement(Current),
                    MemberPaths = Members,
                    Truncated = Truncated,
                    FileSizeBytes = FileSize,
                };
            }

        }

        private static bool XmlNameMatches(System.Xml.Linq.XName Name, string TokenName)

        {
            if (TryParseQualifiedXmlName(TokenName, out string NamespaceURI, out string LocalName))
            {

                return string.Equals(Name.NamespaceName, NamespaceURI, StringComparison.Ordinal)
                    && string.Equals(Name.LocalName, LocalName, StringComparison.Ordinal);

            }

            return string.Equals(Name.LocalName, TokenName, StringComparison.Ordinal);

        }

        private static bool TryParseQualifiedXmlName(
            string TokenName,
            out string NamespaceURI,
            out string LocalName
        )

        {
            NamespaceURI = string.Empty;
            LocalName = string.Empty;

            if (!TokenName.StartsWith('{'))
            {

                return false;

            }

            int Close = TokenName.IndexOf('}');

            if (Close <= 1)
            {

                return false;

            }

            NamespaceURI = TokenName.Substring(1, Close - 1);
            LocalName = TokenName.Substring(Close + 1);

            return LocalName.Length > 0;

        }

        private static string XmlDisplayName(System.Xml.Linq.XName Name)

        {
            return Name.NamespaceName.Length == 0
                ? Name.LocalName
                : "{" + Name.NamespaceName + "}" + Name.LocalName;

        }

        private static Result ReadXml(
            string Text,
            string Path,
            long FileSize,
            List<PathToken> Tokens,
            string? PathExpression
        )

        {
            XDocument Document;

            try
            {

                using StringReader StringReader = new(Text);
                using XmlReader Reader = XmlReader.Create(
                    StringReader,
                    new XmlReaderSettings
                    {
                        DtdProcessing = DtdProcessing.Prohibit,
                        XmlResolver = null,
                    }
                );

                Document = XDocument.Load(Reader);
            }
            catch (Exception Ex) when (Ex is XmlException or InvalidOperationException)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "XML is malformed: " + Ex.Message
                );

            }

            XElement? Root = Document.Root;

            if (Root == null)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "XML document has no root element."
                );

            }

            XElement Current = Root;
            string CurrentPath = "/" + XmlDisplayName(Root.Name);
            string? AttributeValue = null;
            int StartToken = 0;

            if (
                Tokens.Count > 0
                && !Tokens[0].IsAttribute
                && XmlNameMatches(Root.Name, Tokens[0].Name)
                && (Tokens[0].Index == null || Tokens[0].Index == 0)
            )
            {
                StartToken = 1;
            }

            for (int TokenIndex = StartToken; TokenIndex < Tokens.Count; TokenIndex++)
            {
                PathToken Token = Tokens[TokenIndex];

                if (Token.IsAttribute)
                {

                    if (TokenIndex != Tokens.Count - 1)
                    {

                        throw new StructuredException(
                            "InvalidParameters",
                            "An attribute segment must be the final path segment."
                        );

                    }

                    XAttribute? Attribute =
                        TryParseQualifiedXmlName(
                            Token.Name,
                            out string AttributeNamespace,
                            out string AttributeLocalName
                        )
                            ? Current.Attribute(
                                System.Xml.Linq.XName.Get(
                                    AttributeLocalName,
                                    AttributeNamespace
                                )
                            )
                            : Current.Attribute(Token.Name);

                    if (Attribute == null)
                    {

                        throw PathNotFound(
                            $"Attribute '{Token.Name}' was not found at {CurrentPath}."
                        );

                    }

                    AttributeValue = Attribute.Value;

                    break;
                }

                List<XElement> Matches = Current
                    .Elements()
                    .Where(Element => XmlNameMatches(Element.Name, Token.Name))
                    .ToList();
                int Wanted = Token.Index ?? 0;

                if (Matches.Count == 0)
                {

                    throw PathNotFound(
                        $"Element '{Token.Name}' was not found at {CurrentPath}. Available: {JoinAvailable(Current.Elements().Select(Element => XmlDisplayName(Element.Name)).Distinct())}."
                    );

                }

                if (Wanted < 0 || Wanted >= Matches.Count)
                {

                    throw PathNotFound(
                        $"Element '{Token.Name}' occurrence {Wanted + 1} is out of range at {CurrentPath} ({Matches.Count} present)."
                    );

                }

                Current = Matches[Wanted];
                CurrentPath += "/" + Token.Name + (Matches.Count > 1 ? $"[{Wanted + 1}]" : "");
            }

            if (AttributeValue != null)
            {

                return new Result
                {
                    Path = Path,
                    Format = "XML",
                    SelectedPath = string.IsNullOrWhiteSpace(PathExpression)
                        ? CurrentPath
                        : PathExpression.Trim(),
                    ValueText = AttributeValue,
                    MemberPaths = [],
                    Truncated = false,
                    FileSizeBytes = FileSize,
                };
            }

            List<string> Members = [];
            bool Truncated = false;
            Dictionary<string, int> NameCounts = Current
                .Elements()
                .GroupBy(Element => XmlDisplayName(Element.Name))
                .ToDictionary(Group => Group.Key, Group => Group.Count());
            Dictionary<string, int> NameSeen = new(StringComparer.Ordinal);

            foreach (XElement Child in Current.Elements())
            {

                if (Members.Count >= AbsoluteMaxMemberPaths)
                {
                    Truncated = true;

                    break;
                }

                string LocalName = XmlDisplayName(Child.Name);

                if (NameCounts[LocalName] > 1)
                {
                    NameSeen[LocalName] = NameSeen.GetValueOrDefault(LocalName) + 1;
                    Members.Add(CurrentPath + "/" + LocalName + $"[{NameSeen[LocalName]}]");
                }
                else
                {
                    Members.Add(CurrentPath + "/" + LocalName);
                }

            }

            return new Result
            {
                Path = Path,
                Format = "XML",
                SelectedPath = string.IsNullOrWhiteSpace(PathExpression)
                    ? CurrentPath
                    : PathExpression.Trim(),
                ValueText = Current.ToString(),
                MemberPaths = Members,
                Truncated = Truncated,
                FileSizeBytes = FileSize,
            };
        }

        private static Result ReadYaml(
            string Text,
            string Path,
            long FileSize,
            List<PathToken> Tokens,
            string? PathExpression
        )

        {
            YamlStream Stream = new();

            try
            {

                Stream.Load(new StringReader(Text));

            }
            catch (Exception Ex)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "YAML is malformed: " + Ex.Message
                );

            }

            if (Stream.Documents.Count != 1)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    $"YAML must contain exactly one document; found {Stream.Documents.Count}."
                );

            }

            Dictionary<string, YamlNode> Anchors = new(StringComparer.Ordinal);
            Dictionary<YamlNode, YamlNode> AliasBindings = new(
                ReferenceEqualityComparer.Instance
            );
            CollectAnchors(Stream.Documents[0].RootNode, Anchors, AliasBindings);
            YamlNode Current = Stream.Documents[0].RootNode;
            string CurrentPath = "$";

            foreach (PathToken Token in Tokens)
            {

                Current = ResolveYamlAliasChain(Current, Anchors, AliasBindings);

                if (Token.Index.HasValue)
                {

                    if (Current is not YamlSequenceNode Sequence)
                    {

                        throw PathNotFound(
                            $"Path segment [{Token.Index.Value}] does not apply to a non-sequence value at {CurrentPath}."
                        );

                    }

                    if (Token.Index.Value < 0 || Token.Index.Value >= Sequence.Children.Count)
                    {

                        throw PathNotFound(
                            $"Index {Token.Index.Value} is out of range at {CurrentPath} (length {Sequence.Children.Count})."
                        );

                    }

                    Current = Sequence.Children[Token.Index.Value];
                    CurrentPath += $"[{Token.Index.Value}]";
                }
                else
                {

                    if (Current is not YamlMappingNode Mapping)
                    {

                        throw PathNotFound(
                            $"Path segment '{Token.Name}' does not apply to a non-mapping value at {CurrentPath}."
                        );

                    }

                    YamlNode? FoundValue = TryFindYamlValue(
                        Mapping,
                        Token.Name,
                        Anchors,
                        AliasBindings,
                        new HashSet<YamlNode>(ReferenceEqualityComparer.Instance)
                    );

                    if (FoundValue == null)
                    {

                        throw PathNotFound(
                            $"Key '{Token.Name}' was not found at {CurrentPath}. Available: {JoinAvailable(ExpandedMappingKeys(Mapping, Anchors, AliasBindings))}."
                        );

                    }

                    Current = FoundValue;

                    CurrentPath += ChildPathSuffix(Token.Name);
                }

            }

            List<string> Members = [];
            bool Truncated = false;

            YamlNode ResolvedCurrent = ResolveYamlAliasChain(Current, Anchors, AliasBindings);

            if (ResolvedCurrent is YamlMappingNode SelectedMapping)
            {

                foreach (string Key in ExpandedMappingKeys(SelectedMapping, Anchors, AliasBindings))
                {

                    if (Members.Count >= AbsoluteMaxMemberPaths)
                    {
                        Truncated = true;

                        break;
                    }

                    Members.Add(CurrentPath + ChildPathSuffix(Key));
                }

            }
            else if (ResolvedCurrent is YamlSequenceNode SelectedSequence)
            {

                for (int Index = 0; Index < SelectedSequence.Children.Count; Index++)
                {

                    if (Members.Count >= AbsoluteMaxMemberPaths)
                    {
                        Truncated = true;

                        break;
                    }

                    Members.Add(CurrentPath + $"[{Index}]");
                }

            }

            long RemainingYamlNodes = AbsoluteMaxYamlConvertedNodes;
            JsonNode? Converted = ConvertYamlNode(
                Current,
                Anchors,
                AliasBindings,
                0,
                ref RemainingYamlNodes
            );
            string ValueText = Converted == null
                ? "null"
                : Converted.ToJsonString(
                    new JsonSerializerOptions { WriteIndented = true }
                );

            return new Result
            {
                Path = Path,
                Format = "YAML",
                SelectedPath = string.IsNullOrWhiteSpace(PathExpression)
                    ? "$"
                    : PathExpression.Trim(),
                ValueText = ValueText,
                MemberPaths = Members,
                Truncated = Truncated,
                FileSizeBytes = FileSize,
            };
        }

        private static void CollectAnchors(
            YamlNode Node,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings
        )

        {
            HashSet<YamlNode> Visited = new(ReferenceEqualityComparer.Instance);
            Stack<YamlNode> Pending = new();
            Pending.Push(Node);

            while (Pending.Count > 0)

            {
                YamlNode Current = Pending.Pop();

                if (!Visited.Add(Current))
                {
                    continue;
                }

                if (!Current.Anchor.IsEmpty)
                {
                    Anchors[Current.Anchor.Value] = Current;
                }

                if (Current.GetType().Name == "YamlAliasNode")
                {

                    string AliasName =
                        Current.GetType().GetProperty("Value")?.GetValue(Current) as string
                        ?? string.Empty;

                    if (Anchors.TryGetValue(AliasName, out YamlNode? AliasTarget))
                    {

                        AliasBindings[Current] = AliasTarget;

                    }

                }

                if (Current is YamlMappingNode Mapping)
                {

                    List<YamlNode> Children = [];

                    foreach (KeyValuePair<YamlNode, YamlNode> Pair in Mapping.Children)
                    {
                        Children.Add(Pair.Key);
                        Children.Add(Pair.Value);
                    }

                    for (int Index = Children.Count - 1; Index >= 0; Index--)
                    {
                        Pending.Push(Children[Index]);
                    }

                }
                else if (Current is YamlSequenceNode Sequence)
                {

                    for (int Index = Sequence.Children.Count - 1; Index >= 0; Index--)
                    {
                        Pending.Push(Sequence.Children[Index]);
                    }

                }

            }

        }

        private static JsonNode? ConvertYamlNode(
            YamlNode? Node,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings,
            int Depth,
            ref long RemainingNodes
        )

        {
            if (Node == null)
            {
                return null;
            }

            if (Depth > 100)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "YAML nesting is too deep to convert."
                );

            }

            if (--RemainingNodes < 0)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    $"YAML expansion exceeds the maximum converted node count of {AbsoluteMaxYamlConvertedNodes}."
                );

            }

            if (Node.GetType().Name == "YamlAliasNode")
            {
                return ConvertYamlNode(
                    ResolveYamlAliasChain(Node, Anchors, AliasBindings),
                    Anchors,
                    AliasBindings,
                    Depth + 1,
                    ref RemainingNodes
                );
            }

            if (Node is YamlMappingNode Mapping)
            {
                JsonObject Object = new();
                List<YamlNode> MergeSources = [];

                foreach (KeyValuePair<YamlNode, YamlNode> Pair in Mapping.Children)
                {

                    YamlNode ResolvedKey = ResolveYamlAliasChain(
                        Pair.Key,
                        Anchors,
                        AliasBindings
                    );

                    if (ResolvedKey is not YamlScalarNode Scalar)
                    {

                        throw new StructuredException(
                            "InvalidStructuredData",
                            "YAML mapping key is not a scalar."
                        );

                    }

                    string Key = ScalarText(Scalar);

                    if (Key == "<<" && Scalar.Style == YamlDotNet.Core.ScalarStyle.Plain)
                    {

                        MergeSources.Add(Pair.Value);

                        continue;

                    }

                    if (Object.ContainsKey(Key))
                    {

                        throw new StructuredException(
                            "InvalidStructuredData",
                            $"YAML mapping contains duplicate key '{Key}'."
                        );

                    }

                    Object[Key] = ConvertYamlNode(
                        Pair.Value,
                        Anchors,
                        AliasBindings,
                        Depth + 1,
                        ref RemainingNodes
                    );
                }

                foreach (YamlNode MergeSource in MergeSources)
                {

                    MergeIntoObject(
                        Object,
                        MergeSource,
                        Anchors,
                        AliasBindings,
                        Depth,
                        ref RemainingNodes
                    );

                }

                return Object;
            }

            if (Node is YamlSequenceNode Sequence)
            {
                JsonArray Array = new();

                foreach (YamlNode Child in Sequence.Children)
                {
                    Array.Add(
                        ConvertYamlNode(Child, Anchors, AliasBindings, Depth + 1, ref RemainingNodes)
                    );
                }

                return Array;
            }

            if (Node is YamlScalarNode ScalarNode)
            {
                return ConvertYamlScalar(ScalarNode);
            }

            throw new StructuredException(
                "InvalidStructuredData",
                "YAML node kind is not supported."
            );
        }

        private static YamlNode ResolveYamlAlias(
            YamlNode Node,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings
        )

        {
            if (Node.GetType().Name != "YamlAliasNode")
            {

                return Node;

            }

            if (AliasBindings.TryGetValue(Node, out YamlNode? BoundTarget))
            {

                return BoundTarget;

            }

            string AliasName =
                Node.GetType().GetProperty("Value")?.GetValue(Node) as string
                ?? string.Empty;

            if (!Anchors.TryGetValue(AliasName, out YamlNode? Target))
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    $"YAML alias '*{AliasName}' has no anchor definition."
                );

            }

            return Target;

        }

        private static YamlNode ResolveYamlAliasChain(
            YamlNode Node,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings
        )

        {
            HashSet<YamlNode> Seen = new(ReferenceEqualityComparer.Instance);
            YamlNode Current = Node;

            while (Current.GetType().Name == "YamlAliasNode")
            {

                if (!Seen.Add(Current))
                {

                    throw new StructuredException(
                        "InvalidStructuredData",
                        "YAML alias cycle detected."
                    );

                }

                Current = ResolveYamlAlias(Current, Anchors, AliasBindings);

            }

            return Current;

        }

        private static void MergeIntoObject(
            JsonObject Object,
            YamlNode Source,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings,
            int Depth,
            ref long RemainingNodes
        )

        {
            if (Depth > 100)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "YAML nesting is too deep to convert."
                );

            }

            if (--RemainingNodes < 0)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    $"YAML expansion exceeds the maximum converted node count of {AbsoluteMaxYamlConvertedNodes}."
                );

            }

            YamlNode Resolved = ResolveYamlAliasChain(Source, Anchors, AliasBindings);

            if (Resolved is YamlSequenceNode Sequence)
            {

                foreach (YamlNode Child in Sequence.Children)
                {

                    MergeIntoObject(
                        Object,
                        Child,
                        Anchors,
                        AliasBindings,
                        Depth + 1,
                        ref RemainingNodes
                    );

                }

                return;

            }

            if (
                ConvertYamlNode(Resolved, Anchors, AliasBindings, Depth + 1, ref RemainingNodes)
                is not JsonObject Merged
            )
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "YAML merge key value must be a mapping or a sequence of mappings."
                );

            }

            foreach (KeyValuePair<string, JsonNode?> Pair in Merged)
            {

                if (!Object.ContainsKey(Pair.Key))
                {

                    Object[Pair.Key] = Pair.Value?.DeepClone();

                }

            }

        }

        private static string ScalarText(YamlScalarNode Scalar)

        {
            try
            {
                return Scalar.Value ?? string.Empty;
            }
            catch (InvalidOperationException)
            {
                return Scalar.ToString() ?? string.Empty;
            }

        }

        private static string ScalarTagText(YamlScalarNode Scalar)

        {
            try
            {
                return Scalar.Tag.Value ?? string.Empty;
            }
            catch (InvalidOperationException)
            {
                return string.Empty;
            }

        }

        private static JsonNode? ConvertYamlScalar(YamlScalarNode Scalar)

        {
            string Tag = ScalarTagText(Scalar);
            string Value = ScalarText(Scalar);

            if (
                Tag.EndsWith(":null", StringComparison.Ordinal)
                || (
                    Scalar.Style == YamlDotNet.Core.ScalarStyle.Plain
                    && Value is "~" or "null" or "Null" or "NULL" or ""
                )
            )
            {
                return null;
            }

            if (Tag.EndsWith(":bool", StringComparison.Ordinal))
            {
                return JsonValue.Create(
                    string.Equals(Value, "true", StringComparison.OrdinalIgnoreCase)
                );
            }

            if (Tag.EndsWith(":int", StringComparison.Ordinal))
            {

                if (TryParseYamlInt(Value, out long IntValue))
                {
                    return JsonValue.Create(IntValue);
                }

                return JsonValue.Create(Value);
            }

            if (Tag.EndsWith(":float", StringComparison.Ordinal))
            {

                if (
                    double.TryParse(
                        Value,
                        System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out double FloatValue
                    )
                    && double.IsFinite(FloatValue)
                )
                {
                    return JsonValue.Create(FloatValue);
                }

                return JsonValue.Create(Value);
            }

            return JsonValue.Create(Value);
        }

        private static bool TryParseYamlInt(string Value, out long Result)

        {
            string Cleaned = Value.Replace("_", string.Empty);

            if (Cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {

                return long.TryParse(
                    Cleaned.AsSpan(2),
                    System.Globalization.NumberStyles.HexNumber,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out Result
                );

            }

            if (Cleaned.StartsWith("0o", StringComparison.OrdinalIgnoreCase))
            {

                try
                {
                    Result = Convert.ToInt64(Cleaned.Substring(2), 8);

                    return true;
                }
                catch (Exception)
                {
                    Result = 0;

                    return false;
                }

            }

            return long.TryParse(
                Cleaned,
                System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture,
                out Result
            );
        }

        private static bool IsYamlMergeKey(
            YamlNode KeyNode,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings
        )

        {
            YamlNode Resolved = ResolveYamlAliasChain(KeyNode, Anchors, AliasBindings);

            return Resolved is YamlScalarNode Scalar
                && string.Equals(ScalarText(Scalar), "<<", StringComparison.Ordinal)
                && Scalar.Style == YamlDotNet.Core.ScalarStyle.Plain;

        }

        private static IEnumerable<YamlMappingNode> ExpandMergeSources(
            YamlNode Source,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings,
            HashSet<YamlNode> VisitedMappings,
            HashSet<YamlNode> SeenSequences
        )

        {
            YamlNode Resolved = ResolveYamlAliasChain(Source, Anchors, AliasBindings);

            if (Resolved is YamlSequenceNode Sequence)
            {

                if (!SeenSequences.Add(Resolved))
                {

                    yield break;

                }

                foreach (YamlNode Child in Sequence.Children)
                {

                    foreach (
                        YamlMappingNode Nested in ExpandMergeSources(
                            Child,
                            Anchors,
                            AliasBindings,
                            VisitedMappings,
                            SeenSequences
                        )
                    )
                    {

                        yield return Nested;

                    }

                }

            }
            else if (Resolved is YamlMappingNode Mapping && !VisitedMappings.Contains(Mapping))
            {

                yield return Mapping;

            }

        }

        private static YamlNode? TryFindYamlValue(
            YamlMappingNode Mapping,
            string Name,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings,
            HashSet<YamlNode> VisitedMappings
        )

        {
            if (!VisitedMappings.Add(Mapping))
            {

                return null;

            }

            foreach (KeyValuePair<YamlNode, YamlNode> Pair in Mapping.Children)
            {

                if (IsYamlMergeKey(Pair.Key, Anchors, AliasBindings))
                {

                    continue;

                }

                YamlNode ResolvedKey = ResolveYamlAliasChain(
                    Pair.Key,
                    Anchors,
                    AliasBindings
                );

                if (
                    ResolvedKey is YamlScalarNode KeyScalar
                    && string.Equals(ScalarText(KeyScalar), Name, StringComparison.Ordinal)
                )
                {

                    return Pair.Value;

                }

            }

            foreach (KeyValuePair<YamlNode, YamlNode> Pair in Mapping.Children)
            {

                if (!IsYamlMergeKey(Pair.Key, Anchors, AliasBindings))
                {

                    continue;

                }

                foreach (
                    YamlMappingNode Source in ExpandMergeSources(
                        Pair.Value,
                        Anchors,
                        AliasBindings,
                        VisitedMappings,
                        new HashSet<YamlNode>(ReferenceEqualityComparer.Instance)
                    )
                )
                {

                    YamlNode? Found = TryFindYamlValue(
                        Source,
                        Name,
                        Anchors,
                        AliasBindings,
                        VisitedMappings
                    );

                    if (Found != null)
                    {

                        return Found;

                    }

                }

            }

            return null;

        }

        private static List<string> ExpandedMappingKeys(
            YamlMappingNode Mapping,
            Dictionary<string, YamlNode> Anchors,
            Dictionary<YamlNode, YamlNode> AliasBindings
        )

        {
            List<string> Keys = [];
            HashSet<string> Seen = new(StringComparer.Ordinal);
            HashSet<YamlNode> Visited = new(ReferenceEqualityComparer.Instance);

            void AddKeys(YamlMappingNode CurrentMapping)
            {

                if (!Visited.Add(CurrentMapping))
                {

                    return;

                }

                foreach (KeyValuePair<YamlNode, YamlNode> Pair in CurrentMapping.Children)
                {

                    if (IsYamlMergeKey(Pair.Key, Anchors, AliasBindings))
                    {

                        continue;

                    }

                    YamlNode ResolvedKey = ResolveYamlAliasChain(
                        Pair.Key,
                        Anchors,
                        AliasBindings
                    );

                    if (
                        ResolvedKey is YamlScalarNode KeyScalar
                        && Seen.Add(ScalarText(KeyScalar))
                    )
                    {

                        Keys.Add(ScalarText(KeyScalar));

                    }

                }

                foreach (KeyValuePair<YamlNode, YamlNode> Pair in CurrentMapping.Children)
                {

                    if (!IsYamlMergeKey(Pair.Key, Anchors, AliasBindings))
                    {

                        continue;

                    }

                    foreach (
                        YamlMappingNode Source in ExpandMergeSources(
                            Pair.Value,
                            Anchors,
                            AliasBindings,
                            Visited,
                            new HashSet<YamlNode>(ReferenceEqualityComparer.Instance)
                        )
                    )
                    {

                        AddKeys(Source);

                    }

                }

            }

            AddKeys(Mapping);

            return Keys;

        }

        private static IEnumerable<string> ObjectKeys(JsonElement Object)

        {
            foreach (JsonProperty Property in Object.EnumerateObject())
            {
                yield return Property.Name;
            }

        }

        private static string JoinAvailable(IEnumerable<string> Names)

        {
            List<string> Taken = Names.Take(20).ToList();

            return Taken.Count == 0 ? "(none)" : string.Join(", ", Taken);
        }

        private static string ChildPathSuffix(string Name)

        {
            bool Simple = Name.Length > 0
                && Name.All(Character =>
                    char.IsLetterOrDigit(Character) || Character == '_'
                );

            return Simple
                ? "." + Name
                : $"[\"{Name.Replace("\\", "\\\\").Replace("\"", "\\\"")}\"]";
        }

        private static string RenderJSONElement(JsonElement Element)

        {
            using MemoryStream Stream = new();

            using (Utf8JsonWriter Writer = new(
                Stream,
                new JsonWriterOptions
                {
                    Indented = true,
                    Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
                }
            ))
            {
                Element.WriteTo(Writer);
            }

            return Encoding.UTF8.GetString(Stream.ToArray());
        }

        private static int FindBracketClose(string Text, int BracketStart)

        {
            bool InQuotes = false;

            for (int Index = BracketStart + 1; Index < Text.Length; Index++)
            {

                char Current = Text[Index];

                if (InQuotes)
                {

                    if (Current == '\\')
                    {

                        Index++;

                    }
                    else if (Current == '"')
                    {

                        InQuotes = false;

                    }

                }
                else if (Current == '"')
                {

                    InQuotes = true;

                }
                else if (Current == ']')
                {

                    return Index;

                }

            }

            return -1;

        }

        private static List<PathToken> ParsePathTokens(string? PathExpression, string Format)

        {
            string Text = PathExpression?.Trim() ?? string.Empty;

            if (Text.Length == 0 || Text is "$" or "/")
            {
                return [];
            }

            List<PathToken> Tokens = [];

            if (Format == "XML" && Text.Contains('/'))
            {
                foreach (string RawSegment in Text.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {

                    if (RawSegment == "$")
                    {
                        continue;
                    }

                    if (RawSegment.StartsWith('@'))
                    {
                        Tokens.Add(new PathToken(RawSegment.Substring(1), null, true));

                        continue;
                    }

                    (string Name, int? Index) = ParseSegment(RawSegment, Format == "XML");

                    Tokens.Add(new PathToken(Name, Index, false));
                }

                return Tokens;
            }

            int Position = 0;

            if (Text.StartsWith('$'))
            {
                Position = 1;
            }

            while (Position < Text.Length)
            {
                if (Text[Position] == '.')
                {
                    Position++;

                    continue;
                }

                if (Text[Position] == '[')
                {
                    int Close = FindBracketClose(Text, Position);

                    if (Close < 0)
                    {

                        throw new StructuredException(
                            "InvalidParameters",
                            $"Path expression '{PathExpression}' has an unterminated '[' segment."
                        );

                    }

                    string Inner = Text.Substring(Position + 1, Close - Position - 1).Trim();

                    if (
                        Inner.Length >= 2
                        && Inner[0] == '"'
                        && Inner[Inner.Length - 1] == '"'
                    )
                    {

                        string UnescapedName;

                        try
                        {

                            UnescapedName =
                                JsonSerializer.Deserialize<string>(Inner) ?? string.Empty;

                        }
                        catch (JsonException)
                        {

                            throw new StructuredException(
                                "InvalidParameters",
                                $"Path expression '{PathExpression}' has an invalid '[' segment."
                            );

                        }

                        Tokens.Add(new PathToken(UnescapedName, null, false));

                    }
                    else if (
                        int.TryParse(
                            Inner,
                            System.Globalization.NumberStyles.Integer,
                            System.Globalization.CultureInfo.InvariantCulture,
                            out int ParsedIndex
                        )
                    )
                    {
                        Tokens.Add(new PathToken(string.Empty, ParsedIndex, false));
                    }
                    else
                    {

                        throw new StructuredException(
                            "InvalidParameters",
                            $"Path expression '{PathExpression}' has an invalid '[' segment."
                        );

                    }

                    Position = Close + 1;

                    continue;
                }

                int Start = Position;

                while (
                    Position < Text.Length
                    && Text[Position] != '.'
                    && Text[Position] != '['
                )
                {
                    Position++;
                }

                string Name = Text.Substring(Start, Position - Start).Trim();

                if (Name.Length > 0)
                {
                    Tokens.Add(new PathToken(Name, null, Name.StartsWith('@')));
                }

            }

            return Tokens;
        }

        private static (string Name, int? Index) ParseSegment(string Segment, bool XmlOneBased)

        {
            int Bracket = Segment.IndexOf('[');

            if (Bracket < 0)
            {
                return (Segment, null);
            }

            if (
                !Segment.EndsWith(']')
                || !int.TryParse(
                    Segment.Substring(Bracket + 1, Segment.Length - Bracket - 2),
                    System.Globalization.NumberStyles.Integer,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out int Parsed
                )
            )
            {

                throw new StructuredException(
                    "InvalidParameters",
                    $"Path segment '{Segment}' is malformed."
                );

            }

            return (Segment.Substring(0, Bracket), XmlOneBased ? Parsed - 1 : Parsed);
        }

        private static StructuredException PathNotFound(string Message)

        {
            return new StructuredException("PathNotFound", Message);
        }

        private static string DetectFormat(string Requested, string Path, string Text)

        {
            string Normalized = Requested.Trim().ToUpperInvariant();

            if (Normalized is "JSON" or "XML" or "YAML")
            {
                return Normalized;
            }

            if (Normalized != "AUTO" && Normalized.Length > 0)
            {

                throw new StructuredException(
                    "InvalidParameters",
                    $"Format '{Requested}' is not supported. Supported values: Auto, JSON, XML, YAML."
                );

            }

            string Extension = System.IO.Path.GetExtension(Path).ToUpperInvariant();

            if (Extension == ".JSON")
            {
                return "JSON";
            }

            if (Extension == ".XML")
            {
                return "XML";
            }

            if (Extension is ".YAML" or ".YML")
            {
                return "YAML";
            }

            string Sniff = Text.TrimStart();

            if (Sniff.StartsWith('{') || Sniff.StartsWith('['))
            {
                return "JSON";
            }

            if (Sniff.StartsWith('<'))
            {
                return "XML";
            }

            return "YAML";
        }

        private static string DecodeText(byte[] Bytes)

        {
            try
            {

                if (
                    Bytes.Length >= 3
                    && Bytes[0] == 0xEF
                    && Bytes[1] == 0xBB
                    && Bytes[2] == 0xBF
                )
                {
                    return new UTF8Encoding(false, true).GetString(Bytes, 3, Bytes.Length - 3);
                }

                if (
                    Bytes.Length >= 4
                    && Bytes[0] == 0xFF
                    && Bytes[1] == 0xFE
                    && Bytes[2] == 0x00
                    && Bytes[3] == 0x00
                )
                {
                    return new UTF32Encoding(false, true).GetString(
                        Bytes,
                        4,
                        Bytes.Length - 4
                    );
                }

                if (
                    Bytes.Length >= 4
                    && Bytes[0] == 0x00
                    && Bytes[1] == 0x00
                    && Bytes[2] == 0xFE
                    && Bytes[3] == 0xFF
                )
                {
                    return new UTF32Encoding(true, true).GetString(Bytes, 4, Bytes.Length - 4);
                }

                if (Bytes.Length >= 2 && Bytes[0] == 0xFF && Bytes[1] == 0xFE)
                {
                    return new UnicodeEncoding(
                        bigEndian: false,
                        byteOrderMark: true,
                        throwOnInvalidBytes: true
                    ).GetString(Bytes, 2, Bytes.Length - 2);
                }

                if (Bytes.Length >= 2 && Bytes[0] == 0xFE && Bytes[1] == 0xFF)
                {
                    return new UnicodeEncoding(
                        bigEndian: true,
                        byteOrderMark: true,
                        throwOnInvalidBytes: true
                    ).GetString(Bytes, 2, Bytes.Length - 2);
                }

                return new UTF8Encoding(false, true).GetString(Bytes);
            }
            catch (DecoderFallbackException)
            {

                throw new StructuredException(
                    "InvalidStructuredData",
                    "File content is not valid text in a supported encoding."
                );

            }

        }

        private static byte[] ReadAllBytes(FileStream StreamObject, long Size)

        {
            _ = StreamObject.Seek(0, SeekOrigin.Begin);
            byte[] Bytes = new byte[(int)Size];
            int Total = 0;

            while (Total < Bytes.Length)
            {
                int ReadNow = StreamObject.Read(Bytes, Total, Bytes.Length - Total);

                if (ReadNow == 0)
                {

                    throw new StructuredException(
                        "InvalidStructuredData",
                        "The file ended before the declared size; it may be truncated."
                    );

                }

                Total += ReadNow;
            }

            return Bytes;
        }

    }

}
