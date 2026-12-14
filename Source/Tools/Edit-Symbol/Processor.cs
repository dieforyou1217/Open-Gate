using System.Security.Cryptography;
using System.Text;

using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

using OpenGate.Server.Configuration;
using OpenGate.Server.Security;

namespace OpenGate.Tools.EditSymbol

{
    internal static class Processor

    {
        private const long AbsoluteMaxSymbolFileBytes = 16L * 1024 * 1024;
        private const int AbsoluteMaxSymbolFiles = 1000;
        internal sealed class SymbolException(string Category, string Message)
            : InvalidOperationException(Message)

        {
            internal string Category { get; } = Category;
            internal string[] CommittedUndoTokens { get; set; } = [];
            internal string[] CommittedFiles { get; set; } = [];
        }

        private sealed record DeclarationCandidate(
            SyntaxNode Node,
            string DisplayKind,
            string Name,
            string? ContainingType
        );

        private sealed record CapturedFile(
            string ResolvedPath,
            string FinalPath,
            string Identity,
            DateTime Mtime,
            long Size,
            byte[] Bytes,
            string SHA256,
            string Text,
            bool HadBOM,
            bool IsReadOnly
        );

        private sealed record RenameProposal(
            string Path,
            string FinalPath,
            string Identity,
            byte[] ProposedBytes,
            string SHA256Before,
            string SHA256After,
            int ChangeCount
        );

        internal static Result Execute(Request Request, ServerSettings Settings)

        {
            EditSymbolPermissionSettings Permissions =
                Settings.EditSymbol
                ?? throw new SymbolException(
                    "AccessDenied",
                    "Local configuration is invalid. Edit-Symbol refused the request."
                );
            string Operation = NormalizeOperation(Request.Operation);

            EnsureOperationAllowed(Operation, Permissions);

            if (!Permissions.AllowMetadata)

            {

                Request.IncludeMetadata = false;

            }

            if (Operation == "Rename")
            {
                return ExecuteRename(Request, Permissions, Operation);
            }

            CapturedFile Captured = CaptureFile(Request.Path, Permissions);
            SyntaxTree Tree = CSharpSyntaxTree.ParseText(
                Captured.Text,
                new CSharpParseOptions(),
                Captured.FinalPath
            );
            List<DeclarationCandidate> Matches = FindDeclarations(
                Tree,
                Request.SymbolName,
                Request.ContainingType,
                Request.SymbolKind
            );

            if (Matches.Count == 0)
            {

                throw new SymbolException(
                    "SymbolNotFound",
                    $"No {(string.IsNullOrWhiteSpace(Request.SymbolKind) ? "" : Request.SymbolKind + " ")}symbol '{Request.SymbolName}' was found in {Captured.FinalPath}."
                );

            }

            string AncestorChainKey(SyntaxNode Node)
            {

                return string.Join(
                    ">",
                    Node.Ancestors()
                        .Select(Ancestor => Ancestor switch
                        {
                            BaseTypeDeclarationSyntax Outer => Outer.Identifier.Text,
                            NamespaceDeclarationSyntax Ns => Ns.Name.ToString(),
                            FileScopedNamespaceDeclarationSyntax FileNs => FileNs.Name.ToString(),
                            _ => string.Empty,
                        })
                        .Where(Part => Part.Length > 0)
                );

            }

            if (
                Operation == "Locate"
                && Matches.Count > 1
                && Matches.All(Candidate => Candidate.Node is BaseTypeDeclarationSyntax)
                && Matches.All(Candidate =>
                    string.Equals(Candidate.Name, Matches[0].Name, StringComparison.Ordinal)
                    && Candidate.Node is BaseTypeDeclarationSyntax PartialType
                    && PartialType.Modifiers.Any(Modifier =>
                        Modifier.IsKind(SyntaxKind.PartialKeyword)
                    )
                    && string.Equals(
                        AncestorChainKey(Candidate.Node),
                        AncestorChainKey(Matches[0].Node),
                        StringComparison.Ordinal
                    )
                )
            )
            {

                Matches = [Matches[0]];

            }

            if (Matches.Count > 1)
            {

                throw new SymbolException(
                    "AmbiguousSymbol",
                    $"Symbol '{Request.SymbolName}' is ambiguous in {Captured.FinalPath}: "
                        + string.Join(
                            "; ",
                            Matches.Select(Candidate =>
                                Candidate.DisplayKind
                                + " "
                                + Candidate.Name
                                + " at line "
                                + (
                                    Tree.GetLineSpan(Candidate.Node.Span)
                                        .StartLinePosition
                                        .Line
                                    + 1
                                )
                            )
                        )
                        + ". Disambiguate with ContainingType or SymbolKind."
                );

            }

            DeclarationCandidate Match = Matches[0];
            FileLinePositionSpan LineSpan = Tree.GetLineSpan(Match.Node.Span);
            string DeclarationText = Match.Node.ToString();

            if (Operation == "Locate")
            {

                return new Result
                {
                    Path = Captured.FinalPath,
                    Operation = Operation,
                    Status = "Preview",
                    Committed = false,
                    DryRun = true,
                    SymbolName = Match.Name,
                    SymbolKind = Match.DisplayKind,
                    ContainingType = Match.ContainingType,
                    SpanStart = Match.Node.Span.Start,
                    SpanLength = Match.Node.Span.Length,
                    StartLine = LineSpan.StartLinePosition.Line + 1,
                    EndLine = LineSpan.EndLinePosition.Line + 1,
                    SignatureText = DeclarationText,
                    FileSizeBefore = Captured.Size,
                    FileSizeAfter = Captured.Size,
                    SHA256Before = Captured.SHA256,
                    SHA256After = Captured.SHA256,
                    Preview = Request.IncludePreview ? DeclarationText : null,
                    Warnings = [],
                };

            }

            if (string.IsNullOrEmpty(Request.NewText))
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Replace requires NewText with the complete replacement declaration."
                );

            }

            string ProposedText = Captured.Text
                .Remove(Match.Node.Span.Start, Match.Node.Span.Length)
                .Insert(Match.Node.Span.Start, Request.NewText);
            SyntaxTree ProposedTree = CSharpSyntaxTree.ParseText(
                ProposedText,
                new CSharpParseOptions(),
                Captured.FinalPath
            );

            if (IntroducesParseErrors(Tree, ProposedTree))
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Replacement declaration does not parse as valid C#; nothing was previewed."
                );

            }

            byte[] ProposedBytes = EncodePreservingBOM(ProposedText, Captured.HadBOM);

            if (ProposedBytes.Length > AbsoluteMaxSymbolFileBytes)
            {

                throw new SymbolException(
                    "InvalidParameters",
                    $"The edited declaration would produce a file of {ProposedBytes.Length} bytes, exceeding the maximum symbol-editable size of {AbsoluteMaxSymbolFileBytes} bytes; nothing was modified."
                );

            }

            string SHA256After = Convert.ToHexStringLower(SHA256.HashData(ProposedBytes));
            List<string> Warnings = [];

            VerifyExpected(
                Request.ExpectedOriginalSHA256,
                Captured.SHA256,
                Request.DryRun,
                Warnings
            );
            VerifyReadSnapshotToken(Request, Captured);
            VerifyPreviewToken(
                Request,
                Captured,
                SHA256After,
                "EditSymbol:Replace",
                ComputeParamsHash(Request, Operation, null),
                Request.DryRun
            );
            Result Result = new()
            {
                Path = Captured.FinalPath,
                Operation = Operation,
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                SymbolName = Match.Name,
                SymbolKind = Match.DisplayKind,
                ContainingType = Match.ContainingType,
                SpanStart = Match.Node.Span.Start,
                SpanLength = Match.Node.Span.Length,
                StartLine = LineSpan.StartLinePosition.Line + 1,
                EndLine = LineSpan.EndLinePosition.Line + 1,
                SignatureText = DeclarationText,
                FileSizeBefore = Captured.Size,
                FileSizeAfter = ProposedBytes.Length,
                SHA256Before = Captured.SHA256,
                SHA256After = SHA256After,
                Preview = Request.IncludePreview
                    ? "--- before ---\n"
                        + TruncatePreview(DeclarationText)
                        + "\n--- after ---\n"
                        + TruncatePreview(Request.NewText)
                    : null,
                Warnings = Warnings,
            };

            if (Request.DryRun)
            {

                try
                {
                    Result.PreviewToken = TokenGuard.MintPreview(
                        Captured.FinalPath,
                        Captured.Identity,
                        Captured.SHA256,
                        SHA256After,
                        "EditSymbol:Replace",
                        ComputeParamsHash(Request, Operation, null)
                    );
                }
                catch (Exception)
                {
                    Result.PreviewToken = null;
                }

                return Result;

            }

            OpenGate.Tools.EditFile.Processor.CommitResult Commit =
                OpenGate.Tools.EditFile.Processor.CommitAtomic(
                    Captured.ResolvedPath,
                    Captured.FinalPath,
                    true,
                    ProposedBytes,
                    SHA256After,
                    Captured.SHA256,
                    Captured.Identity,
                    Permissions
                );

            Result.AtomicReplaceUsed = Commit.AtomicReplaceUsed;
            Result.MetadataPreserved = Commit.MetadataPreserved;
            Warnings.AddRange(Commit.Warnings);
            Result.UndoToken = MintUndoForCommittedFile(
                Captured,
                SHA256After,
                "UTF8",
                DetectNewlineKind(Captured.Text),
                Captured.HadBOM,
                Permissions,
                Warnings
            );

            if (Request.IncludeMetadata)
            {

                Result.CreatedUTC = Commit.CreatedUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastModifiedUTC = Commit.LastWriteUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.LastAccessUTC = Commit.LastAccessUTC?.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture
                );
                Result.IsReadOnly = Commit.IsReadOnly;

            }

            return Result;
        }

        private static Result ExecuteRename(
            Request Request,
            EditSymbolPermissionSettings Permissions,
            string Operation
        )

        {
            if (string.IsNullOrWhiteSpace(Request.SymbolName))
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Rename requires SymbolName with the current symbol name."
                );

            }

            if (string.IsNullOrWhiteSpace(Request.NewName))
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Rename requires NewName with the replacement identifier."
                );

            }

            string NewName = Request.NewName.Trim();
            SyntaxToken Probe = SyntaxFactory.ParseToken(NewName);

            if (!Probe.IsKind(SyntaxKind.IdentifierToken) || Probe.Text != NewName)
            {

                throw new SymbolException(
                    "InvalidParameters",
                    $"NewName '{NewName}' is not a valid C# identifier."
                );

            }

            CapturedFile Primary = CaptureFile(Request.Path, Permissions);
            string WorkspaceDirectory =
                Path.GetDirectoryName(Primary.FinalPath) ?? ".";
            List<string> Warnings = [];
            (List<RenameProposal> Proposals, int SkippedFiles, bool WorkspaceTruncated) =
                ComputeRenameProposals(
                    Primary,
                    Request,
                    WorkspaceDirectory,
                    NewName,
                    Permissions
                );
            RenameProposal PrimaryProposal = Proposals.First(Proposal =>
                string.Equals(
                    Proposal.Path,
                    Primary.ResolvedPath,
                    StringComparison.OrdinalIgnoreCase
                )
            );

            if (SkippedFiles > 0)
            {
                Warnings.Add(
                    $"{SkippedFiles} C# file(s) in the workspace subtree were skipped (unreadable or non-UTF-8); references there are not renamed."
                );
            }

            if (WorkspaceTruncated)
            {
                Warnings.Add(
                    $"Workspace contains more than {AbsoluteMaxSymbolFiles} C# files; only the first {AbsoluteMaxSymbolFiles} were considered, so references beyond that cap are not renamed."
                );
            }

            VerifyExpected(
                Request.ExpectedOriginalSHA256,
                Primary.SHA256,
                Request.DryRun,
                Warnings
            );
            VerifyReadSnapshotToken(Request, Primary);
            string ParamsHash = ComputeRenameParamsHash(Request, Operation, Proposals);
            VerifyPreviewToken(
                Request,
                Primary,
                PrimaryProposal.SHA256After,
                "EditSymbol:Rename",
                ParamsHash,
                Request.DryRun
            );
            string PreviewText =
                $"Rename {Request.SymbolName} -> {NewName}: {Proposals.Sum(Proposal => Proposal.ChangeCount)} replacements in {Proposals.Count} file(s):\n"
                + string.Join(
                    "\n",
                    Proposals.Select(Proposal =>
                        Proposal.Path + ": " + Proposal.ChangeCount + " replacement(s)"
                    )
                );
            SyntaxTree PrimaryTree = CSharpSyntaxTree.ParseText(
                Primary.Text,
                new CSharpParseOptions(),
                Primary.FinalPath
            );
            DeclarationCandidate? PrimaryMatch = FindDeclarations(
                    PrimaryTree,
                    Request.SymbolName,
                    Request.ContainingType,
                    Request.SymbolKind
                )
                .FirstOrDefault();
            int PrimaryEndLine = 0;
            string? PrimarySignature = null;
            int PrimarySpanStart = 0;
            int PrimaryStartLine = 0;
            int PrimarySpanLength = 0;

            if (PrimaryMatch != null)

            {

                FileLinePositionSpan PrimarySpan = PrimaryTree.GetLineSpan(
                    PrimaryMatch.Node.Span
                );
                PrimaryEndLine = PrimarySpan.EndLinePosition.Line + 1;
                PrimarySignature = PrimaryMatch.Node.ToString();
                PrimarySpanStart = PrimaryMatch.Node.Span.Start;
                PrimaryStartLine = PrimarySpan.StartLinePosition.Line + 1;
                PrimarySpanLength = PrimaryMatch.Node.Span.Length;

            }

            Result Result = new()
            {
                Path = Primary.FinalPath,
                Operation = Operation,
                Status = Request.DryRun ? "Preview" : "Committed",
                Committed = !Request.DryRun,
                DryRun = Request.DryRun,
                SymbolName = Request.SymbolName,
                SymbolKind = Request.SymbolKind ?? string.Empty,
                ContainingType = Request.ContainingType,
                SpanStart = PrimarySpanStart,
                SpanLength = PrimarySpanLength,
                StartLine = PrimaryStartLine,
                EndLine = PrimaryEndLine,
                SignatureText = PrimarySignature,
                AffectedFiles = Proposals.Select(Proposal => Proposal.Path).ToList(),
                ReferencesUpdated = Proposals.Sum(Proposal => Proposal.ChangeCount),
                FileSizeBefore = Primary.Size,
                FileSizeAfter = PrimaryProposal.ProposedBytes.Length,
                SHA256Before = Primary.SHA256,
                SHA256After = PrimaryProposal.SHA256After,
                Preview = Request.IncludePreview ? PreviewText : null,
                Warnings = Warnings,
            };

            if (Request.DryRun)
            {

                try
                {
                    Result.PreviewToken = TokenGuard.MintPreview(
                        Primary.FinalPath,
                        Primary.Identity,
                        Primary.SHA256,
                        PrimaryProposal.SHA256After,
                        "EditSymbol:Rename",
                        ParamsHash
                    );
                }
                catch (Exception)
                {
                    Result.PreviewToken = null;
                }

                return Result;

            }

            List<string> CommittedFiles = [];

            try
            {

                foreach (RenameProposal Proposal in Proposals)
                {
                    CapturedFile Current = CaptureFile(Proposal.Path, Permissions);

                    if (
                        !string.Equals(
                            Current.SHA256,
                            Proposal.SHA256Before,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )
                    {

                        throw new SymbolException(
                            "StaleFingerprint",
                            $"File {Proposal.Path} changed during the rename commit; already-committed files can be rolled back with their UndoTokens ({Result.UndoTokens.Count} issued)."
                        );

                    }

                    OpenGate.Tools.EditFile.Processor.CommitResult Commit =
                        OpenGate.Tools.EditFile.Processor.CommitAtomic(
                            Current.ResolvedPath,
                            Current.FinalPath,
                            true,
                            Proposal.ProposedBytes,
                            Proposal.SHA256After,
                            Proposal.SHA256Before,
                            Current.Identity,
                            Permissions
                        );

                    CommittedFiles.Add(Proposal.Path);

                    if (
                        string.Equals(
                            Proposal.Path,
                            PrimaryProposal.Path,
                            StringComparison.OrdinalIgnoreCase
                        )
                    )

                    {

                        Result.AtomicReplaceUsed = Commit.AtomicReplaceUsed;
                        Result.MetadataPreserved = Commit.MetadataPreserved;

                    }

                    Result.UndoTokens.Add(
                        MintUndoForCommittedFile(
                            Current,
                            Proposal.SHA256After,
                            "UTF8",
                            DetectNewlineKind(Current.Text),
                            Current.HadBOM,
                            Permissions,
                            Warnings
                        ) ?? string.Empty
                    );
                }

            }
            catch (SymbolException SymbolError)
            {
                SymbolError.CommittedUndoTokens =
                [
                    .. Result.UndoTokens.Where(Token => Token.Length > 0),
                ];
                SymbolError.CommittedFiles = [.. CommittedFiles];

                throw;

            }
            catch (Exception Ex)
            {

                throw new SymbolException(
                    "CommitFailed",
                    $"Rename commit failed ({Ex.GetType().Name}: {Ex.Message}); already-committed files can be rolled back with their UndoTokens ({Result.UndoTokens.Count(Token => Token.Length > 0)} issued). Nothing further was modified."
                )

                {

                    CommittedUndoTokens =
                    [
                        .. Result.UndoTokens.Where(Token => Token.Length > 0),
                    ],
                    CommittedFiles = [.. CommittedFiles],

                };

            }

            if (Request.IncludeMetadata)
            {
                try
                {
                    CapturedFile FinalPrimary = CaptureFile(Request.Path, Permissions);

                    Result.LastModifiedUTC = FinalPrimary.Mtime.ToString(
                        "O",
                        System.Globalization.CultureInfo.InvariantCulture
                    );
                    Result.IsReadOnly = FinalPrimary.IsReadOnly;
                }
                catch (Exception) { }
            }

            return Result;
        }

        private static (List<RenameProposal> Proposals, int SkippedFiles, bool WorkspaceTruncated)
            ComputeRenameProposals(
                CapturedFile Primary,
                Request Request,
                string WorkspaceDirectory,
                string NewName,
                EditSymbolPermissionSettings Permissions
            )

        {
            List<string> SourceFiles = Directory
                .EnumerateFiles(WorkspaceDirectory, "*.cs", SearchOption.AllDirectories)
                .Where(FilePath =>
                    !PathContainsSegment(
                        Path.GetRelativePath(WorkspaceDirectory, FilePath),
                        "obj",
                        "bin"
                    )
                )
                .Take(AbsoluteMaxSymbolFiles + 1)
                .ToList();
            bool WorkspaceTruncated = SourceFiles.Count > AbsoluteMaxSymbolFiles;

            if (WorkspaceTruncated)

            {

                SourceFiles.RemoveAt(SourceFiles.Count - 1);

            }
            List<CapturedFile> CapturedFiles = [Primary];
            Dictionary<string, CapturedFile> CapturedByPath = new(StringComparer.OrdinalIgnoreCase)
            {
                [Primary.ResolvedPath] = Primary,
                [Primary.FinalPath] = Primary,
            };
            int Skipped = 0;

            foreach (string SourcePath in SourceFiles)
            {

                if (CapturedByPath.ContainsKey(SourcePath))
                {
                    continue;
                }

                try
                {

                    CapturedFile Captured = CaptureFile(SourcePath, Permissions);

                    if (
                        CapturedFiles.Any(Existing =>
                            string.Equals(
                                Existing.FinalPath,
                                Captured.FinalPath,
                                StringComparison.OrdinalIgnoreCase
                            )
                        )
                    )

                    {

                        continue;

                    }

                    CapturedFiles.Add(Captured);
                    CapturedByPath[Captured.ResolvedPath] = Captured;
                    CapturedByPath[Captured.FinalPath] = Captured;

                }
                catch (Exception)
                {
                    Skipped++;
                }

            }

            List<MetadataReference> References = LoadMetadataReferences();
            Dictionary<string, SyntaxTree> TreesByPath = new(StringComparer.OrdinalIgnoreCase);
            List<SyntaxTree> SyntaxTrees = [];

            foreach (CapturedFile Captured in CapturedFiles)
            {
                SyntaxTree CapturedTree = CSharpSyntaxTree.ParseText(
                    Captured.Text,
                    new CSharpParseOptions(),
                    Captured.FinalPath
                );

                TreesByPath[Captured.FinalPath] = CapturedTree;
                SyntaxTrees.Add(CapturedTree);
            }

            CSharpCompilation Compilation = CSharpCompilation.Create(
                "SymbolEdit",
                SyntaxTrees,
                References,
                new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary)
            );
            SyntaxTree PrimaryTree = TreesByPath[Primary.FinalPath];
            SemanticModel PrimaryModel = Compilation.GetSemanticModel(PrimaryTree);
            List<DeclarationCandidate> Matches = FindDeclarations(
                PrimaryTree,
                Request.SymbolName,
                Request.ContainingType,
                Request.SymbolKind
            );

            if (Matches.Count == 0)
            {

                throw new SymbolException(
                    "SymbolNotFound",
                    $"No symbol '{Request.SymbolName}' was found in {Primary.FinalPath}."
                );

            }

            List<ISymbol> BoundSymbols = [];

            foreach (DeclarationCandidate Candidate in Matches)
            {

                ISymbol? Bound;

                if (Candidate.Node is BaseFieldDeclarationSyntax FieldDeclaration)
                {

                    VariableDeclaratorSyntax? Declarator =
                        FieldDeclaration.Declaration.Variables.FirstOrDefault();

                    Bound =
                        Declarator == null
                            ? null
                            : PrimaryModel.GetDeclaredSymbol(Declarator);

                }
                else
                {

                    Bound = PrimaryModel.GetDeclaredSymbol(Candidate.Node);

                    if (
                        Bound == null
                        && Candidate.Node is ParameterListSyntax PrimaryList
                        && PrimaryList.Parent is BaseTypeDeclarationSyntax PrimaryDecl
                    )
                    {

                        Bound = PrimaryModel.GetDeclaredSymbol(PrimaryDecl);

                    }

                }

                if (Bound is IParameterSymbol ParameterSymbol)
                {

                    foreach (SyntaxReference Reference in ParameterSymbol.DeclaringSyntaxReferences)
                    {

                        if (
                            Reference.GetSyntax() is ParameterSyntax ParameterSyntaxNode
                            && ParameterSymbol.ContainingType is { } ParameterContainingType
                        )
                        {

                            IPropertySymbol? PropertySymbol = ParameterContainingType.GetMembers()
                                .OfType<IPropertySymbol>()
                                .FirstOrDefault(Property =>
                                    Property.DeclaringSyntaxReferences.Any(PropReference =>
                                        PropReference.GetSyntax() == ParameterSyntaxNode
                                    )
                                );

                            if (PropertySymbol != null)
                            {

                                Bound = PropertySymbol;

                                break;

                            }

                        }

                    }

                }

                if (
                    Bound
                        is IMethodSymbol
                        {
                            MethodKind: MethodKind.Constructor,
                        } PrimaryCtor
                    && PrimaryCtor.DeclaringSyntaxReferences.Any(Reference =>
                        Reference.GetSyntax() is ParameterListSyntax
                    )
                    && PrimaryCtor.ContainingType is { } PrimaryCtorContainingType
                )
                {

                    Bound = PrimaryCtorContainingType;

                }

                if (
                    Bound != null
                    && !BoundSymbols.Any(Existing =>
                        SymbolEqualityComparer.Default.Equals(
                            Existing.OriginalDefinition,
                            Bound.OriginalDefinition
                        )
                    )
                )

                {

                    BoundSymbols.Add(Bound);

                }

            }

            if (BoundSymbols.Count == 0)
            {

                throw new SymbolException(
                    "SymbolNotFound",
                    $"Symbol '{Request.SymbolName}' could not be bound semantically in {Primary.FinalPath}."
                );

            }

            if (BoundSymbols.Count > 1)
            {

                throw new SymbolException(
                    "AmbiguousSymbol",
                    $"Symbol '{Request.SymbolName}' is ambiguous in {Primary.FinalPath} ({Matches.Count} declarations). Disambiguate with ContainingType or SymbolKind."
                );

            }

            ISymbol Symbol = BoundSymbols[0];

            if (
                Symbol
                    is IMethodSymbol
                    {
                        MethodKind: MethodKind.Constructor or MethodKind.Destructor,
                    }
                && !string.Equals(
                    NewName,
                    Symbol.ContainingType?.Name,
                    StringComparison.Ordinal
                )
            )
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Constructors and destructors keep the containing type's name; rename the containing type instead."
                );

            }

            HashSet<ISymbol> RelatedSymbols = CollectRelatedSymbols(Symbol, Compilation);
            Dictionary<string, List<TextSpan>> ChangesByPath = new(StringComparer.OrdinalIgnoreCase);

            void AddChange(string Path, TextSpan Span)

            {

                if (!ChangesByPath.TryGetValue(Path, out List<TextSpan>? Spans))
                {
                    Spans = [];
                    ChangesByPath[Path] = Spans;
                }

                Spans.Add(Span);
            }

            foreach (ISymbol RelatedSymbol in RelatedSymbols)
            {
                foreach (
                    Location Location in RelatedSymbol.Locations.Where(
                        Location => Location.IsInSource
                    )
                )
                {

                    if (
                        Location.SourceTree != null
                        && TreesByPath.ContainsKey(Location.SourceTree.FilePath)
                    )
                    {
                        AddChange(Location.SourceTree.FilePath, Location.SourceSpan);
                    }

                }

            }

            foreach (CapturedFile Captured in CapturedFiles)
            {
                SemanticModel Model = Compilation.GetSemanticModel(
                    TreesByPath[Captured.FinalPath]
                );

                foreach (
                    SyntaxNode Node in TreesByPath[Captured.FinalPath].GetRoot().DescendantNodes()
                )
                {

                    if (Node is IdentifierNameSyntax IdentifierName)
                    {
                        ISymbol? Referenced = Model.GetSymbolInfo(IdentifierName).Symbol;

                        if (
                            Referenced != null
                            && RelatedSymbols.Contains(Referenced.OriginalDefinition)
                        )
                        {
                            AddChange(Captured.FinalPath, IdentifierName.Span);
                        }

                    }
                    else if (Node is GenericNameSyntax GenericName)
                    {
                        ISymbol? Referenced = Model.GetSymbolInfo(GenericName).Symbol;

                        if (
                            Referenced != null
                            && RelatedSymbols.Contains(Referenced.OriginalDefinition)
                        )
                        {
                            AddChange(Captured.FinalPath, GenericName.Identifier.Span);
                        }

                    }

                }

            }

            if (Symbol is INamedTypeSymbol)
            {

                foreach (CapturedFile Captured in CapturedFiles)
                {
                    SemanticModel Model = Compilation.GetSemanticModel(
                        TreesByPath[Captured.FinalPath]
                    );

                    foreach (
                        SyntaxNode Node in TreesByPath[Captured.FinalPath].GetRoot().DescendantNodes()
                    )
                    {

                        if (
                            Node is ConstructorDeclarationSyntax Constructor
                            && Model.GetDeclaredSymbol(Constructor) is IMethodSymbol ConstructorSymbol
                            && SymbolEqualityComparer.Default.Equals(
                                ConstructorSymbol.ContainingType?.OriginalDefinition,
                                Symbol.OriginalDefinition
                            )
                        )
                        {
                            AddChange(Captured.FinalPath, Constructor.Identifier.Span);
                        }
                        else if (
                            Node is DestructorDeclarationSyntax Destructor
                            && Model.GetDeclaredSymbol(Destructor) is IMethodSymbol DestructorSymbol
                            && SymbolEqualityComparer.Default.Equals(
                                DestructorSymbol.ContainingType?.OriginalDefinition,
                                Symbol.OriginalDefinition
                            )
                        )
                        {
                            AddChange(Captured.FinalPath, Destructor.Identifier.Span);
                        }

                    }

                }

            }

            List<RenameProposal> Proposals = [];

            foreach (
                (string FilePath, List<TextSpan> Spans) in ChangesByPath.OrderBy(
                    Pair => Pair.Key,
                    StringComparer.OrdinalIgnoreCase
                )
            )
            {
                CapturedFile Captured = CapturedByPath[FilePath];
                List<TextSpan> UniqueSpans = Spans.Distinct().ToList();
                SourceText ProposedSource = CapturedSourceText(Captured)
                    .WithChanges(
                        UniqueSpans.Select(Span => new TextChange(Span, NewName))
                    );
                string ProposedText = ProposedSource.ToString();
                SyntaxTree ProposedTree = CSharpSyntaxTree.ParseText(
                    ProposedText,
                    new CSharpParseOptions(),
                    Captured.FinalPath
                );

                if (IntroducesParseErrors(TreesByPath[Captured.FinalPath], ProposedTree))
                {

                    throw new SymbolException(
                        "InvalidParameters",
                        $"Rename would produce unparseable C# in {FilePath}; nothing was modified."
                    );

                }

                byte[] ProposedBytes = EncodePreservingBOM(ProposedText, Captured.HadBOM);

                if (ProposedBytes.Length > AbsoluteMaxSymbolFileBytes)

                {

                    throw new SymbolException(
                        "InvalidParameters",
                        $"Renaming in {FilePath} would produce a file of {ProposedBytes.Length} bytes, exceeding the maximum symbol-editable size of {AbsoluteMaxSymbolFileBytes} bytes; nothing was modified."
                    );

                }

                Proposals.Add(
                    new RenameProposal(
                        Captured.ResolvedPath,
                        Captured.FinalPath,
                        Captured.Identity,
                        ProposedBytes,
                        Captured.SHA256,
                        Convert.ToHexStringLower(SHA256.HashData(ProposedBytes)),
                        UniqueSpans.Count
                    )
                );
            }

            if (Proposals.Count == 0)
            {

                throw new SymbolException(
                    "SymbolNotFound",
                    $"Symbol '{Request.SymbolName}' has no renameable declaration or references."
                );

            }

            return (Proposals, Skipped, WorkspaceTruncated);
        }

        private static SourceText CapturedSourceText(CapturedFile Captured)

        {
            return SourceText.From(Captured.Text);
        }

        private static bool PathContainsSegment(string Path, params string[] Segments)

        {
            string Normalized = Path.Replace('/', '\\');

            foreach (string Part in Normalized.Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {

                foreach (string Segment in Segments)
                {

                    if (string.Equals(Part, Segment, StringComparison.OrdinalIgnoreCase))
                    {

                        return true;

                    }

                }

            }

            return false;
        }

        private static List<MetadataReference> LoadMetadataReferences()

        {
            string TrustedAssemblies =
                AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string ?? string.Empty;
            List<MetadataReference> References = [];

            foreach (string Candidate in TrustedAssemblies.Split(Path.PathSeparator))
            {

                if (Candidate.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && File.Exists(Candidate))
                {
                    References.Add(MetadataReference.CreateFromFile(Candidate));
                }

            }

            return References;
        }

        private static HashSet<ISymbol> CollectRelatedSymbols(
            ISymbol Symbol,
            CSharpCompilation Compilation
        )

        {
            HashSet<ISymbol> Related = new(SymbolEqualityComparer.Default);

            void AddSymbol(ISymbol Candidate)
            {
                _ = Related.Add(Candidate.OriginalDefinition);
            }

            ISymbol? NextInChain(ISymbol Current)
            {
                return Current switch
                {
                    IMethodSymbol Method => Method.OverriddenMethod,
                    IPropertySymbol Property => Property.OverriddenProperty,
                    IEventSymbol Event => Event.OverriddenEvent,
                    _ => null,
                };
            }

            void AddOverriddenChain(ISymbol Candidate)
            {
                ISymbol? Current = Candidate;

                while (Current != null)
                {
                    AddSymbol(Current);
                    Current = NextInChain(Current);
                }
            }

            void AddChainIfRelated(ISymbol Candidate)
            {
                ISymbol? Current = Candidate;
                bool ChainContainsRelated = false;
                List<ISymbol> Chain = [];

                while (Current != null)
                {
                    Chain.Add(Current);

                    if (Related.Contains(Current.OriginalDefinition))
                    {
                        ChainContainsRelated = true;
                    }

                    Current = NextInChain(Current);
                }

                if (ChainContainsRelated)
                {
                    foreach (ISymbol ChainSymbol in Chain)
                    {
                        AddSymbol(ChainSymbol);
                    }
                }
            }

            void AddExplicitImplementations(ISymbol Candidate)
            {
                IEnumerable<ISymbol> Implementations = Candidate switch
                {
                    IMethodSymbol Method => Method.ExplicitInterfaceImplementations,
                    IPropertySymbol Property => Property.ExplicitInterfaceImplementations,
                    IEventSymbol Event => Event.ExplicitInterfaceImplementations,
                    _ => [],
                };

                foreach (ISymbol Implementation in Implementations)
                {
                    AddSymbol(Implementation);
                }
            }

            List<INamedTypeSymbol> CompilationTypes = [];

            void CollectTypes(INamespaceOrTypeSymbol Container)
            {
                foreach (ISymbol Member in Container.GetMembers())
                {
                    if (Member is INamedTypeSymbol NamedType)
                    {
                        CompilationTypes.Add(NamedType);
                        CollectTypes(NamedType);
                    }
                    else if (Member is INamespaceSymbol ChildNamespace)
                    {
                        CollectTypes(ChildNamespace);
                    }
                }
            }

            CollectTypes(Compilation.GlobalNamespace);
            AddOverriddenChain(Symbol);

            while (true)
            {

                int CountBefore = Related.Count;

                foreach (ISymbol RelatedSymbol in Related.ToList())
                {

                    AddOverriddenChain(RelatedSymbol);
                    AddExplicitImplementations(RelatedSymbol);

                    if (RelatedSymbol.ContainingType is { } ContainingType)
                    {

                        foreach (INamedTypeSymbol InterfaceType in ContainingType.AllInterfaces)
                        {

                            foreach (ISymbol InterfaceMember in InterfaceType.GetMembers())
                            {

                                ISymbol? Implementation =
                                    ContainingType.FindImplementationForInterfaceMember(
                                        InterfaceMember.OriginalDefinition
                                    );

                                if (
                                    Implementation != null
                                    && SymbolEqualityComparer.Default.Equals(
                                        Implementation.OriginalDefinition,
                                        RelatedSymbol.OriginalDefinition
                                    )
                                )
                                {

                                    AddSymbol(InterfaceMember);

                                }

                            }

                        }

                    }

                }

                foreach (INamedTypeSymbol CandidateType in CompilationTypes)
                {

                    foreach (ISymbol RelatedSymbol in Related.ToList())
                    {

                        if (RelatedSymbol is IMethodSymbol or IPropertySymbol or IEventSymbol)
                        {

                            ISymbol? Implementation =
                                CandidateType.FindImplementationForInterfaceMember(
                                    RelatedSymbol.OriginalDefinition
                                );

                            if (Implementation != null)
                            {

                                AddSymbol(Implementation);

                            }

                        }

                    }

                    foreach (ISymbol Member in CandidateType.GetMembers())
                    {

                        AddChainIfRelated(Member);

                    }

                }

                if (Related.Count == CountBefore)
                {

                    break;

                }

            }

            return Related;

        }


        private static CapturedFile CaptureFile(
            string Path,
            EditSymbolPermissionSettings Permissions
        )

        {
            string ResolvedPath = PathGuard.ResolveAndValidatePath(
                Path,
                Permissions.FollowLinks,
                Permissions.AllowNetworkPaths,
                Permissions.AllowHiddenOrSystemFiles
            );

            if (Directory.Exists(ResolvedPath))
            {

                throw new SymbolException(
                    "InvalidParameters",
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

            string FinalPath;
            string Identity;
            DateTime Mtime;
            long Size;
            byte[] Bytes;
            bool IsReadOnly;

            {
                using FileStream StreamObject = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );
                FinalPath = PathGuard.EnsureOpenedStreamTargetAllowed(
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
                    !PolicyGuard.TryGetHandleIdentity(
                        "initial",
                        StreamObject,
                        out Identity,
                        out Mtime,
                        out int IdentityNativeError
                    )
                )
                {

                    throw new SymbolException(
                        "InvalidParameters",
                        $"A verified file identity could not be established (Win32 error {IdentityNativeError})."
                    );

                }

                if (
                    !PolicyGuard.TryGetHandleMetadata(
                        "initial",
                        StreamObject,
                        out Size,
                        out _,
                        out _,
                        out _,
                        out bool? HandleIsReadOnly,
                        out int MetadataNativeError,
                        out string? MetadataFailureDetail
                    )
                )
                {

                    throw new SymbolException(
                        "FileSizeUnavailable",
                        MetadataFailureDetail
                            ?? $"The file size could not be established (Win32 error {MetadataNativeError})."
                    );

                }

                IsReadOnly = HandleIsReadOnly == true;

                if (Size > AbsoluteMaxSymbolFileBytes)
                {

                    throw new SymbolException(
                        "InvalidParameters",
                        $"File size {Size} bytes exceeds the maximum symbol-editable size of {AbsoluteMaxSymbolFileBytes} bytes."
                    );

                }

                Bytes = ReadAllBytes(StreamObject, Size);
            }

            string Hash = Convert.ToHexStringLower(SHA256.HashData(Bytes));
            (string Text, bool HadBOM) = DecodeUTF8(Bytes);

            return new CapturedFile(
                ResolvedPath,
                FinalPath,
                Identity,
                Mtime,
                Size,
                Bytes,
                Hash,
                Text,
                HadBOM,
                IsReadOnly
            );
        }

        private static (string Text, bool HadBOM) DecodeUTF8(byte[] Bytes)

        {
            int Offset = 0;
            bool HadBOM = Bytes.Length >= 3
                && Bytes[0] == 0xEF
                && Bytes[1] == 0xBB
                && Bytes[2] == 0xBF;

            if (HadBOM)
            {
                Offset = 3;
            }

            try
            {

                string Text = new UTF8Encoding(false, true).GetString(
                    Bytes,
                    Offset,
                    Bytes.Length - Offset
                );

                return (Text, HadBOM);

            }
            catch (DecoderFallbackException)
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "Symbol editing supports UTF-8 C# sources in this version."
                );

            }

        }

        private static byte[] EncodePreservingBOM(string Text, bool HadBOM)

        {
            byte[] Body = new UTF8Encoding(false).GetBytes(Text);

            if (!HadBOM)
            {
                return Body;
            }

            byte[] Result = new byte[Body.Length + 3];
            Result[0] = 0xEF;
            Result[1] = 0xBB;
            Result[2] = 0xBF;
            Body.CopyTo(Result, 3);

            return Result;
        }

        private static bool IntroducesParseErrors(SyntaxTree BaselineTree, SyntaxTree ProposedTree)

        {
            Dictionary<string, int> BaselineCounts = [];

            foreach (Diagnostic Diagnostic in BaselineTree.GetDiagnostics()
                .Where(Diagnostic => Diagnostic.Severity == DiagnosticSeverity.Error))
            {

                string Key = Diagnostic.Id + "|" + Diagnostic.GetMessage();

                BaselineCounts[Key] = BaselineCounts.GetValueOrDefault(Key) + 1;

            }

            foreach (Diagnostic Diagnostic in ProposedTree.GetDiagnostics()
                .Where(Diagnostic => Diagnostic.Severity == DiagnosticSeverity.Error))
            {

                string Key = Diagnostic.Id + "|" + Diagnostic.GetMessage();

                if (!BaselineCounts.TryGetValue(Key, out int Remaining) || Remaining == 0)
                {

                    return true;

                }

                BaselineCounts[Key] = Remaining - 1;

            }

            return false;

        }

        private static List<DeclarationCandidate> FindDeclarations(
            SyntaxTree Tree,
            string? SymbolName,
            string? ContainingType,
            string? SymbolKind
        )

        {
            string? WantedKind = string.IsNullOrWhiteSpace(SymbolKind)
                ? null
                : SymbolKind.Trim();
            List<DeclarationCandidate> Matches = [];
            SyntaxNode Root = Tree.GetRoot();

            foreach (SyntaxNode Node in Root.DescendantNodes())
            {

                if (Node is MethodDeclarationSyntax Method)
                {

                    if (
                        (WantedKind == null || WantedKind == "Method")
                        && IdentifierMatches(Method.Identifier.Text, SymbolName)
                        && ContainingMatches(Node, ContainingType)
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(
                                Node,
                                "Method",
                                Method.Identifier.Text,
                                ContainingTypeNameOf(Node)
                            )
                        );
                    }

                }
                else if (Node is ConstructorDeclarationSyntax)
                {

                    string? OwnerName = ContainingTypeNameOf(Node);

                    if (
                        (WantedKind == null || WantedKind == "Constructor")
                        && OwnerName != null
                        && (ContainingType == null || ContainingType == OwnerName)
                        && (
                            string.IsNullOrWhiteSpace(SymbolName)
                            || string.Equals(SymbolName, OwnerName, StringComparison.Ordinal)
                        )
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(Node, "Constructor", OwnerName, OwnerName)
                        );
                    }

                }
                else if (Node is PropertyDeclarationSyntax Property)
                {

                    if (
                        (WantedKind == null || WantedKind == "Property")
                        && IdentifierMatches(Property.Identifier.Text, SymbolName)
                        && ContainingMatches(Node, ContainingType)
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(
                                Node,
                                "Property",
                                Property.Identifier.Text,
                                ContainingTypeNameOf(Node)
                            )
                        );
                    }

                }
                else if (Node is EventDeclarationSyntax EventDeclaration)
                {

                    if (
                        (WantedKind == null || WantedKind == "Event")
                        && IdentifierMatches(EventDeclaration.Identifier.Text, SymbolName)
                        && ContainingMatches(Node, ContainingType)
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(
                                Node,
                                "Event",
                                EventDeclaration.Identifier.Text,
                                ContainingTypeNameOf(Node)
                            )
                        );
                    }

                }
                else if (Node is EnumMemberDeclarationSyntax EnumMember)
                {

                    if (
                        (WantedKind == null || WantedKind == "Field")
                        && IdentifierMatches(EnumMember.Identifier.Text, SymbolName)
                        && ContainingMatches(Node, ContainingType)
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(
                                Node,
                                "Field",
                                EnumMember.Identifier.Text,
                                ContainingTypeNameOf(Node)
                            )
                        );
                    }

                }
                else if (Node is ParameterSyntax Parameter)
                {

                    if (Parameter.Parent is ParameterListSyntax ParameterList)
                    {

                        if (ParameterList.Parent is RecordDeclarationSyntax RecordType)
                        {

                            if (
                                (WantedKind == null || WantedKind == "Property")
                                && IdentifierMatches(Parameter.Identifier.Text, SymbolName)
                                && ContainingMatches(Node, ContainingType)
                            )
                            {

                                Matches.Add(
                                    new DeclarationCandidate(
                                        Node,
                                        "Property",
                                        Parameter.Identifier.Text,
                                        ContainingTypeNameOf(Node)
                                    )
                                );

                            }

                            if (
                                (WantedKind == null || WantedKind == "Constructor")
                                && ParameterList.Parameters.Count > 0
                                && ParameterList.Parameters[0] == Parameter
                                && (
                                    string.IsNullOrWhiteSpace(SymbolName)
                                    || string.Equals(
                                        SymbolName,
                                        RecordType.Identifier.Text,
                                        StringComparison.Ordinal
                                    )
                                )
                                && ContainingTypeMatchesPrimaryCtor(RecordType, ContainingType)
                                && RecordType.ParameterList is { } RecordParameterList
                            )
                            {

                                Matches.Add(
                                    new DeclarationCandidate(
                                        RecordParameterList,
                                        "Constructor",
                                        RecordType.Identifier.Text,
                                        ContainingTypeNameOf(Node)
                                    )
                                );

                            }

                        }
                        else if (
                            ParameterList.Parent is TypeDeclarationSyntax TypedPrimary
                            && (WantedKind == null || WantedKind == "Constructor")
                            && ParameterList.Parameters.Count > 0
                            && ParameterList.Parameters[0] == Parameter
                            && (
                                string.IsNullOrWhiteSpace(SymbolName)
                                || string.Equals(
                                    SymbolName,
                                    TypedPrimary.Identifier.Text,
                                    StringComparison.Ordinal
                                )
                            )
                            && ContainingTypeMatchesPrimaryCtor(TypedPrimary, ContainingType)
                            && TypedPrimary.ParameterList is { } TypedParameterList
                        )
                        {

                            Matches.Add(
                                new DeclarationCandidate(
                                    TypedParameterList,
                                    "Constructor",
                                    TypedPrimary.Identifier.Text,
                                    ContainingTypeNameOf(Node)
                                )
                            );

                        }

                    }

                }
                else if (Node is VariableDeclaratorSyntax Variable)
                {

                    SyntaxNode? DeclarationParent = Variable.Parent?.Parent;

                    if (DeclarationParent is FieldDeclarationSyntax or EventFieldDeclarationSyntax)

                    {

                        if (
                            (WantedKind == null || WantedKind == "Field")
                            && IdentifierMatches(Variable.Identifier.Text, SymbolName)
                            && ContainingMatches(Node, ContainingType)
                        )
                        {
                            SyntaxNode CandidateNode = Node;

                            if (
                                Variable.Parent is VariableDeclarationSyntax VariableDeclaration
                                && VariableDeclaration.Variables.Count == 1
                            )
                            {
                                CandidateNode = DeclarationParent;
                            }

                            Matches.Add(
                                new DeclarationCandidate(
                                    CandidateNode,
                                    "Field",
                                    Variable.Identifier.Text,
                                    ContainingTypeNameOf(Node)
                                )
                            );
                        }

                    }

                }
                else if (Node is BaseTypeDeclarationSyntax TypeDeclaration)
                {

                    if (
                        (WantedKind == null || WantedKind == "Type")
                        && IdentifierMatches(TypeDeclaration.Identifier.Text, SymbolName)
                        && ContainingMatches(Node, ContainingType)
                    )
                    {
                        Matches.Add(
                            new DeclarationCandidate(
                                Node,
                                "Type",
                                TypeDeclaration.Identifier.Text,
                                ContainingTypeNameOf(Node)
                            )
                        );
                    }

                }

            }

            if (
                WantedKind == null
                && Matches.Any(Match => Match.DisplayKind == "Type")
            )

            {

                Matches.RemoveAll(Match => Match.DisplayKind == "Constructor");

            }

            return Matches;
        }

        private static bool IdentifierMatches(string Candidate, string? SymbolName)

        {
            return string.IsNullOrWhiteSpace(SymbolName)
                ? false
                : string.Equals(Candidate, SymbolName, StringComparison.Ordinal);
        }

        private static bool ContainingTypeMatchesPrimaryCtor(
            BaseTypeDeclarationSyntax TypeDeclaration,
            string? ContainingType
        )

        {
            return ContainingType == null
                || string.Equals(
                    ContainingType,
                    TypeDeclaration.Identifier.Text,
                    StringComparison.Ordinal
                )
                || string.Equals(
                    ContainingType,
                    ContainingTypeNameOf(TypeDeclaration),
                    StringComparison.Ordinal
                );

        }

        private static bool ContainingMatches(SyntaxNode Node, string? ContainingType)

        {
            return string.IsNullOrWhiteSpace(ContainingType)
                || string.Equals(
                    ContainingTypeNameOf(Node),
                    ContainingType,
                    StringComparison.Ordinal
                );
        }

        private static string? ContainingTypeNameOf(SyntaxNode Node)

        {
            foreach (SyntaxNode Ancestor in Node.Ancestors())
            {

                if (Ancestor is BaseTypeDeclarationSyntax TypeDeclaration)
                {
                    return TypeDeclaration.Identifier.Text;
                }

            }

            return null;
        }

        private static void VerifyExpected(
            string? Expected,
            string SHA256Before,
            bool DryRun,
            List<string> Warnings
        )

        {
            string? Trimmed = Expected?.Trim().ToLowerInvariant();

            if (Trimmed != null && Trimmed.Length > 0)
            {

                if (Trimmed.Length != 64 || !Trimmed.All(Uri.IsHexDigit))
                {

                    throw new SymbolException(
                        "InvalidParameters",
                        "ExpectedOriginalSHA256 must be a 64-character hexadecimal SHA-256."
                    );

                }

                if (!string.Equals(Trimmed, SHA256Before, StringComparison.Ordinal))
                {

                    if (!DryRun)
                    {

                        throw new SymbolException(
                            "StaleFingerprint",
                            "The file changed since ExpectedOriginalSHA256 was taken (expected "
                                + Trimmed
                                + ", actual "
                                + SHA256Before
                                + "). Re-read the file and retry; nothing was modified."
                        );

                    }

                    Warnings.Add(
                        "ExpectedOriginalSHA256 does not match the current file; a commit with this fingerprint would be refused as stale."
                    );
                }

            }
            else if (!DryRun)
            {

                throw new SymbolException(
                    "InvalidParameters",
                    "ExpectedOriginalSHA256 is required to commit an edit. Read the file first and pass its SHA-256 back."
                );

            }

        }

        private static void VerifyReadSnapshotToken(Request Request, CapturedFile Captured)

        {
            if (string.IsNullOrEmpty(Request.ReadSnapshotToken))
            {
                return;
            }

            (string Category, string Message)? Error = TokenGuard.VerifyReadSnapshot(
                Request.ReadSnapshotToken,
                Captured.FinalPath,
                Captured.Identity,
                Captured.Size,
                Captured.Mtime.Ticks,
                Captured.SHA256.Substring(0, 16),
                Captured.SHA256
            );

            if (Error != null)
            {

                throw new SymbolException(Error.Value.Category, Error.Value.Message);

            }

        }

        private static void VerifyPreviewToken(
            Request Request,
            CapturedFile Captured,
            string SHA256After,
            string TokenMode,
            string ParamsHash,
            bool DryRun
        )

        {
            if (DryRun || string.IsNullOrEmpty(Request.PreviewToken))
            {
                return;
            }

            (string Category, string Message)? Error = TokenGuard.VerifyPreview(
                Request.PreviewToken,
                Captured.FinalPath,
                Captured.Identity,
                Captured.SHA256,
                SHA256After,
                TokenMode,
                ParamsHash,
                Consume: true
            );

            if (Error != null)
            {

                throw new SymbolException(Error.Value.Category, Error.Value.Message);

            }

        }

        private static string? MintUndoForCommittedFile(
            CapturedFile Captured,
            string SHA256After,
            string EncodingName,
            string NewlineKind,
            bool HadBOM,
            EditSymbolPermissionSettings Permissions,
            List<string> Warnings
        )

        {
            string ResultingIdentity = CaptureResultingIdentity(
                Captured.ResolvedPath,
                Permissions
            );

            if (ResultingIdentity.Length == 0)
            {
                Warnings.Add("Undo token could not be issued (resulting identity unavailable).");

                return null;
            }

            string UndoID = Guid.NewGuid().ToString("N");
            TokenGuard.UndoMaterialMetadata Metadata = new()
            {
                Path = Captured.FinalPath,
                ResultingIdentity = ResultingIdentity,
                PreviousSHA256 = Captured.SHA256,
                ResultSHA256 = SHA256After,
                PreviousSize = Captured.Size,
                PreviousMtimeTicks = Captured.Mtime.Ticks,
                PreviousIsReadOnly = Captured.IsReadOnly,
                Encoding = EncodingName,
                NewlineMode = NewlineKind,
                HadBOM = HadBOM,
                CreatedUnixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            };

            if (!TokenGuard.TrySaveUndoMaterial(UndoID, Captured.Bytes, Metadata))
            {
                Warnings.Add("Undo recovery material could not be stored; no undo token was issued.");

                return null;
            }

            try
            {

                return TokenGuard.MintUndo(
                    UndoID,
                    Captured.FinalPath,
                    ResultingIdentity,
                    Captured.SHA256,
                    SHA256After
                );

            }
            catch (Exception)
            {
                Warnings.Add("Undo token could not be issued.");

                return null;
            }

        }

        private static string CaptureResultingIdentity(
            string ResolvedPath,
            EditSymbolPermissionSettings Permissions
        )

        {
            try
            {

                using FileStream Stream = PathGuard.OpenReadStream(
                    ResolvedPath,
                    Permissions.FollowLinks
                );

                return PolicyGuard.TryGetHandleIdentity(
                    "postcommit",
                    Stream,
                    out string Identity,
                    out _,
                    out _
                )
                    ? Identity
                    : string.Empty;

            }
            catch (Exception)
            {
                return string.Empty;
            }

        }

        private static string ComputeParamsHash(
            Request Request,
            string Operation,
            string? EffectiveNewCellID
        )

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(
                    Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                );
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(Operation);
            AppendField(Request.SymbolName);
            AppendField(Request.ContainingType);
            AppendField(Request.SymbolKind);
            AppendField(Request.NewText);
            AppendField(Request.NewName);
            AppendField(EffectiveNewCellID);

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        private static string ComputeRenameParamsHash(
            Request Request,
            string Operation,
            List<RenameProposal> Proposals
        )

        {
            StringBuilder Builder = new();

            void AppendField(string? Value)

            {
                string Text = Value ?? string.Empty;

                _ = Builder.Append(
                    Text.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                );
                _ = Builder.Append(':');
                _ = Builder.Append(Text);
                _ = Builder.Append('\u001f');
            }

            AppendField(Operation);
            AppendField(Request.SymbolName);
            AppendField(Request.NewName);
            AppendField(Request.ContainingType);
            AppendField(Request.SymbolKind);

            foreach (RenameProposal Proposal in Proposals.OrderBy(Proposal => Proposal.Path, StringComparer.OrdinalIgnoreCase))
            {
                AppendField(Proposal.Path + "=" + Proposal.SHA256Before);
                AppendField(Proposal.SHA256After);
                AppendField(
                    Proposal.ChangeCount.ToString(
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                );
            }

            return Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(Builder.ToString()))
            );
        }

        private static string NormalizeOperation(string? Operation)

        {
            string Text = Operation?.Trim() ?? string.Empty;

            if (string.Equals(Text, "Locate", StringComparison.OrdinalIgnoreCase))
            {
                return "Locate";
            }

            if (string.Equals(Text, "Replace", StringComparison.OrdinalIgnoreCase))
            {
                return "Replace";
            }

            if (string.Equals(Text, "Rename", StringComparison.OrdinalIgnoreCase))
            {
                return "Rename";
            }

            throw new SymbolException(
                "InvalidParameters",
                $"Operation '{Operation}' is not supported. Supported values: Locate, Replace, Rename."
            );
        }

        private static void EnsureOperationAllowed(
            string Operation,
            EditSymbolPermissionSettings Permissions
        )

        {
            bool Allowed = Operation switch

            {
                "Locate" => Permissions.AllowLocate,
                "Replace" => Permissions.AllowReplace,
                "Rename" => Permissions.AllowRename,
                _ => false,
            };

            if (!Allowed)

            {

                throw new SymbolException(
                    "AccessDenied",
                    Operation
                        + " is disabled by local permissions in Configure Permissions."
                );

            }

        }

        private static string DetectNewlineKind(string Text)

        {
            if (Text.Contains("\r\n"))
            {
                return "CRLF";
            }

            return Text.Contains('\n') ? "LF" : "None";
        }

        private static string TruncatePreview(string Text)

        {
            const int MaxPreviewCharacters = 4000;

            return Text.Length <= MaxPreviewCharacters
                ? Text
                : Text.Substring(0, MaxPreviewCharacters) + '…';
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

                    throw new SymbolException(
                        "InvalidParameters",
                        "The file ended before the declared size; it may be truncated."
                    );

                }

                Total += ReadNow;
            }

            return Bytes;
        }

    }

}
