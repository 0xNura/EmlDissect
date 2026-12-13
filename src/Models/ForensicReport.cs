namespace EmlDissect.Models;

public sealed class ForensicReport
{
    public string ToolName { get; set; } = "EmlDissect";
    public string ToolVersion { get; set; } = "1.1.0";
    public DateTimeOffset AnalyzedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public string SourceFile { get; set; } = string.Empty;
    public string FileSha256 { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public bool OfflineMode { get; set; }

    public EmailHeaderInfo Headers { get; set; } = new();
    public NetworkIocCollection NetworkIocs { get; set; } = new();
    public List<AttachmentInfo> Attachments { get; set; } = new();
    public List<SecurityWarning> SecurityWarnings { get; set; } = new();
}

public sealed class SecurityWarning
{
    public WarningSeverity Severity { get; set; } = WarningSeverity.Info;
    public string Category { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public enum WarningSeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical
}
