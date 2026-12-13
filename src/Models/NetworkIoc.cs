namespace EmlDissect.Models;

public sealed class NetworkIocCollection
{
    public List<ExtractedIp> IpAddresses { get; set; } = new();
    public List<ExtractedUrl> Urls { get; set; } = new();
    public List<string> DefangedDomains { get; set; } = new();
}

public sealed class ExtractedIp
{
    public string RawIp { get; set; } = string.Empty;
    public string DefangedIp { get; set; } = string.Empty;
    public bool IsPrivateOrReserved { get; set; }
    public List<string> Sources { get; set; } = new();

    public IpInfoResult? IpInfo { get; set; }
    public AbuseIpDbResult? AbuseIpDb { get; set; }
}

public sealed class ExtractedUrl
{
    public string RawUrl { get; set; } = string.Empty;
    public string DefangedUrl { get; set; } = string.Empty;
    public string? Domain { get; set; }
    public string? DefangedDomain { get; set; }
    public string Source { get; set; } = string.Empty;
    public string? AnchorText { get; set; }
    public bool HasAnchorMismatch { get; set; }
    public string? MismatchReason { get; set; }

    public VirusTotalUrlResult? VirusTotal { get; set; }
}
