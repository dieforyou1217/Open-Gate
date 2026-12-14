namespace OpenGate.Tools.EditFile

{
    internal sealed class Request

    {
        public string Path { get; set; } = string.Empty;
        public string Mode { get; set; } = "ReplaceText";
        public bool DryRun { get; set; } = true;
        public string? Text { get; set; }
        public string? ReplacementText { get; set; }
        public string? SearchText { get; set; }
        public string Occurrence { get; set; } = "Single";
        public string InsertPosition { get; set; } = "After";
        public int? OccurrenceIndex { get; set; }
        public bool CaseSensitive { get; set; }
        public bool WholeWord { get; set; }
        public int? LineNumber { get; set; }
        public long? StartCharacter { get; set; }
        public long? CharacterLength { get; set; }
        public long? StartByte { get; set; }
        public long? ByteLength { get; set; }
        public string? NewBytesHex { get; set; }
        public string? NewBytesBase64 { get; set; }
        public string? LineEditsJSON { get; set; }
        public string? OperationsJSON { get; set; }
        public string? PatchText { get; set; }
        public int? MaxReplacements { get; set; }
        public string? ExpectedOriginalSHA256 { get; set; }
        public string? ReadSnapshotToken { get; set; }
        public string? PreviewToken { get; set; }
        public string Encoding { get; set; } = "Auto";
        public string DecodingErrors { get; set; } = "Strict";
        public string NewlineMode { get; set; } = "Preserve";
        public bool IncludeMetadata { get; set; } = true;
        public bool IncludePreview { get; set; } = true;
        public int? MaxOutputCharacters { get; set; }
    }

}
