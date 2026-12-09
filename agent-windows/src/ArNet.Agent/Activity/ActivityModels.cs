namespace ArNet.Agent.Activity;

public sealed class ActivityPolicy
{
    public bool WorkTime { get; set; } = true;
    public bool Apps { get; set; } = true;
    public bool Websites { get; set; } = true;
    public bool Prints { get; set; } = true;
    public bool Bandwidth { get; set; } = true;
    public bool Screenshots { get; set; }
    public bool Emails { get; set; }
    public bool BlockApps { get; set; }
    public bool BlockWebsites { get; set; }
    /// <summary>panel-style TCP/IP stack integration (WFP ALE outbound IP blocks).</summary>
    public bool TcpipFilterEnabled { get; set; } = true;
    /// <summary>Install PAC (Proxy Auto-Config) pointing at the local HTTP proxy.</summary>
    public bool PacEnabled { get; set; }
    /// <summary>Legacy MITM flag — same PAC/proxy path as <see cref="PacEnabled"/>.</summary>
    public bool MitmEnabled { get; set; }
    /// <summary>When true, WWW is denied by default; only allow rules / <see cref="WebAllowList"/> pass.</summary>
    public bool WebDenyDefault { get; set; }
    /// <summary>Extra allowlist host suffixes for deny-default (from panel policy JSON).</summary>
    public List<string> WebAllowList { get; set; } = new();
    /// <summary>HTML landing page for hosts-file WWW blocks (panel-style).</summary>
    public string BlockPageHtml { get; set; } = "";
    public string BlockAppMessage { get; set; } = "";
    public string BlockDataGuardMessage { get; set; } = "";
    public string BlockFileExtMessage { get; set; } = "";
    public List<string> LocalNetworks { get; set; } = new(); // CIDRs from panel Options
    public int IdleBreakMinutes { get; set; } = 5;
    public int ScreenshotIntervalMin { get; set; } = 15;
    /// <summary>Static (+ allow) rules from heartbeat. Dynamic CERT syncs separately.</summary>
    public List<BlockRule> BlockRules { get; set; } = new();
    public string DynamicRevision { get; set; } = "";
    public bool DynamicEnabled { get; set; }
    /// <summary>
    /// Read foreground browser tab via UI Automation (title + Chromium address bar).
    /// Default off — enable only when tenant accepts desktop accessibility reads.
    /// </summary>
    public bool UiaActiveTabEnabled { get; set; }
}

public sealed class BlockRule
{
    public string Kind { get; set; } = ""; // website | app
    public string Pattern { get; set; } = "";
    public string Action { get; set; } = "block"; // block | allow
}

public sealed class ActivityBatch
{
    public string CollectedAt { get; set; } = DateTimeOffset.UtcNow.ToString("o");
    public string Account { get; set; } = "";
    public List<ActivitySessionDto> Sessions { get; set; } = new();
    public List<ActivityAppDto> Apps { get; set; } = new();
    public List<ActivityWebsiteDto> Websites { get; set; } = new();
    public List<ActivityWebsitePageDto> WebsitePages { get; set; } = new();
    public List<ActivityPrintDto> Prints { get; set; } = new();
    public ActivityBandwidthDto? Bandwidth { get; set; }
    public List<ActivityScreenshotDto> Screenshots { get; set; } = new();
    public List<ActivityEmailDto> Emails { get; set; } = new();
    public List<UsbFileEventDto> UsbFiles { get; set; } = new();
    public List<BlockViolationDto> BlockViolations { get; set; } = new();
    /// <summary>Latest UIA snapshot at batch upload (when policy uia_active_tab_enabled).</summary>
    public string ActiveUrl { get; set; } = "";
    public string ActiveTitle { get; set; } = "";
}

public sealed class ActivitySessionDto
{
    public string StartedAt { get; set; } = "";
    public string EndedAt { get; set; } = "";
    public int ActiveSeconds { get; set; }
    public int IdleSeconds { get; set; }
}

public sealed class ActivityAppDto
{
    public string Day { get; set; } = "";
    public string Account { get; set; } = "";
    public string ExeName { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public long ActiveMs { get; set; }
    public long RunningMs { get; set; }
    public bool Elevated { get; set; }
}

public sealed class ActivityWebsiteDto
{
    public string Day { get; set; } = "";
    public string Account { get; set; } = "";
    public string Host { get; set; } = "";
    public int Visits { get; set; }
    public int ActiveSeconds { get; set; }
    public string LastSeenAt { get; set; } = "";
    public string LastTitle { get; set; } = "";
    public string LastUrl { get; set; } = "";
    public string ActiveTitle { get; set; } = "";
    public string ActiveUrl { get; set; } = "";
}

public sealed class ActivityWebsitePageDto
{
    public string Day { get; set; } = "";
    public string Account { get; set; } = "";
    public string Host { get; set; } = "";
    public string Url { get; set; } = "";
    public string Title { get; set; } = "";
    public int Visits { get; set; }
    public int ActiveSeconds { get; set; }
    public string LastSeenAt { get; set; } = "";
    public string ActiveTitle { get; set; } = "";
    public string ActiveUrl { get; set; } = "";
}

public sealed class ActivityPrintDto
{
    public string ObservedAt { get; set; } = "";
    public string Printer { get; set; } = "";
    public string DocumentName { get; set; } = "";
    public int Pages { get; set; }
    public string JobStatus { get; set; } = "";
}

public sealed class ActivityBandwidthDto
{
    public string Day { get; set; } = "";
    public long BytesInLocal { get; set; }
    public long BytesOutLocal { get; set; }
    public long BytesInInternet { get; set; }
    public long BytesOutInternet { get; set; }
    public List<ActivityBandwidthProcessDto>? TopProcesses { get; set; }
}

public sealed class ActivityBandwidthProcessDto
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public long BytesInLocal { get; set; }
    public long BytesOutLocal { get; set; }
    public long BytesInInternet { get; set; }
    public long BytesOutInternet { get; set; }
}

public sealed class ActivityScreenshotDto
{
    public string TakenAt { get; set; } = "";
    public string Account { get; set; } = "";
    public int Width { get; set; }
    public int Height { get; set; }
    public string ContentType { get; set; } = "image/jpeg";
    public string DataBase64 { get; set; } = "";
}

public sealed class ActivityEmailDto
{
    public string ObservedAt { get; set; } = "";
    public string Account { get; set; } = "";
    public string Direction { get; set; } = "out";
    public string MailFrom { get; set; } = "";
    public string MailTo { get; set; } = "";
    public string Subject { get; set; } = "";
    public string MessageId { get; set; } = "";
}

public sealed class UsbFileEventDto
{
    public string ObservedAt { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string Path { get; set; } = "";
    public string Operation { get; set; } = "write";
    public long Bytes { get; set; }
    public string Account { get; set; } = "";
}
