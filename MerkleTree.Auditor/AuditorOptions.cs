using System.Globalization;

namespace MerkleTree.Auditor;

/// <summary>
/// Configuration of the auditor, section <c>Auditor</c>. The flat environment variables of the Kubernetes and Compose
/// manifests (<c>LOG_REPLICAS</c>, <c>AUDIT_INTERVAL</c>, <c>DATA_DIR</c>, <c>LOG_PUBLIC_KEY</c>,
/// <c>ALERT_WEBHOOK_URL</c>) fill the values that the section leaves empty (see <see cref="ApplyFlatSettings"/>).
/// </summary>
public sealed class AuditorOptions
{
    public const string SectionName = "Auditor";

    /// <summary>Base URLs of the replicas to audit, e.g. <c>http://log-replica-0.log-replica:8080</c>.</summary>
    public List<string> Replicas { get; set; } = [];

    /// <summary>Time between two audit rounds: <c>10s</c>, <c>500ms</c>, <c>2m</c>, or a <see cref="TimeSpan"/>.</summary>
    public string Interval { get; set; } = "10s";

    /// <summary>Timeout of one HTTP request to a replica.</summary>
    public string RequestTimeout { get; set; } = "5s";

    /// <summary>
    /// The log's Ed25519 public key (raw 32 bytes, base64). Recommended: pinning it out of band is what makes the
    /// auditor independent from the log. When empty, the key is fetched once from <c>/v1/log-info</c> and then
    /// pinned in the state file (trust on first use).
    /// </summary>
    public string? PublicKey { get; set; }

    /// <summary>
    /// Where the auditor keeps its memory (the last verified tree heads). It must survive restarts: an auditor that
    /// forgets the roots it has seen would accept a rewritten log as new.
    /// </summary>
    public string DataDir { get; set; } = "auditor-data";

    /// <summary>Random entries checked on each replica at each round (inclusion proof + leaf hash recomputed).</summary>
    public int InclusionSamples { get; set; } = 4;

    /// <summary>
    /// Every N rounds, download every entry, recompute every leaf hash and the root, and compare with the signed root.
    /// 0 disables it. The first round is always a full audit.
    /// </summary>
    public int FullAuditEvery { get; set; } = 30;

    /// <summary>
    /// Entries a full audit downloads and re-hashes per replica in one round. A pass over a large log is spread over
    /// several rounds instead of running in one burst, which keeps the auditor's CPU flat (it used to peak every
    /// <see cref="FullAuditEvery"/> rounds). The pass still checks every entry against the tree head signed when it
    /// started. 0 removes the limit: the whole pass runs in one round.
    /// </summary>
    public int FullAuditEntriesPerRound { get; set; } = 2000;

    /// <summary>Rounds a replica may stay behind the most advanced one without progressing before it is reported.</summary>
    public int StaleAfterRounds { get; set; } = 3;

    /// <summary>How far in the future a tree head timestamp may be before it is reported (clock skew).</summary>
    public string MaxClockSkew { get; set; } = "5m";

    /// <summary>Optional URL that receives each new alert as a JSON <c>POST</c>.</summary>
    public string? AlertWebhookUrl { get; set; }

    /// <summary>Alerts kept in the state file.</summary>
    public int MaxAlerts { get; set; } = 500;

    public TimeSpan GetInterval() => Duration.Parse(Interval);

    public TimeSpan GetRequestTimeout() => Duration.Parse(RequestTimeout);

    public TimeSpan GetMaxClockSkew() => Duration.Parse(MaxClockSkew);

    /// <summary>Decodes <see cref="PublicKey"/>, or <see langword="null"/> when it is not set.</summary>
    public byte[]? GetPublicKey() =>
        string.IsNullOrWhiteSpace(PublicKey) ? null : Convert.FromBase64String(PublicKey.Trim());

    /// <summary>Fills the empty values from the flat environment variables used by the deployment manifests.</summary>
    public void ApplyFlatSettings(IConfiguration configuration)
    {
        if (Replicas.Count == 0 && configuration["LOG_REPLICAS"] is { Length: > 0 } replicas)
            Replicas = [.. replicas.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];

        if (configuration["AUDIT_INTERVAL"] is { Length: > 0 } interval && configuration[$"{SectionName}:Interval"] is null)
            Interval = interval;

        if (configuration["DATA_DIR"] is { Length: > 0 } dataDir && configuration[$"{SectionName}:DataDir"] is null)
            DataDir = dataDir;

        if (string.IsNullOrWhiteSpace(PublicKey) && configuration["LOG_PUBLIC_KEY"] is { Length: > 0 } key)
            PublicKey = key;

        if (string.IsNullOrWhiteSpace(AlertWebhookUrl) && configuration["ALERT_WEBHOOK_URL"] is { Length: > 0 } webhook)
            AlertWebhookUrl = webhook;
    }

    /// <summary>Returns the configuration errors, empty when the options are valid.</summary>
    public IEnumerable<string> Validate()
    {
        if (Replicas.Count == 0)
            yield return "No replica to audit: set LOG_REPLICAS (comma-separated URLs) or Auditor:Replicas.";

        foreach (string replica in Replicas)
        {
            if (!Uri.TryCreate(replica, UriKind.Absolute, out Uri? uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
                yield return $"Replica '{replica}' is not an absolute http(s) URL.";
        }

        if (Replicas.Distinct(StringComparer.OrdinalIgnoreCase).Count() != Replicas.Count)
            yield return "The replica list contains duplicates.";

        foreach ((string name, string value) in new[]
                 { ("Interval", Interval), ("RequestTimeout", RequestTimeout), ("MaxClockSkew", MaxClockSkew) })
        {
            if (!Duration.TryParse(value, out TimeSpan d) || d <= TimeSpan.Zero)
                yield return $"{name} '{value}' is not a positive duration (e.g. 10s, 500ms, 2m).";
        }

        if (!string.IsNullOrWhiteSpace(PublicKey))
        {
            byte[]? key = null;
            try { key = GetPublicKey(); }
            catch (FormatException) { }
            if (key is not { Length: 32 })
                yield return "PublicKey must be the base64 of a raw 32-byte Ed25519 public key.";
        }

        if (InclusionSamples < 0) yield return "InclusionSamples must be >= 0.";
        if (FullAuditEvery < 0) yield return "FullAuditEvery must be >= 0.";
        if (FullAuditEntriesPerRound < 0) yield return "FullAuditEntriesPerRound must be >= 0.";
        if (StaleAfterRounds < 1) yield return "StaleAfterRounds must be >= 1.";
        if (MaxAlerts < 1) yield return "MaxAlerts must be >= 1.";

        if (!string.IsNullOrWhiteSpace(AlertWebhookUrl) && !Uri.TryCreate(AlertWebhookUrl, UriKind.Absolute, out _))
            yield return "AlertWebhookUrl is not an absolute URL.";
    }
}

/// <summary>Parses durations written as in the manifests (<c>10s</c>, <c>500ms</c>, <c>2m</c>, <c>1h</c>) or as a <see cref="TimeSpan"/>.</summary>
public static class Duration
{
    public static TimeSpan Parse(string value) =>
        TryParse(value, out TimeSpan result) ? result : throw new FormatException($"'{value}' is not a duration.");

    public static bool TryParse(string? value, out TimeSpan result)
    {
        result = default;
        if (string.IsNullOrWhiteSpace(value)) return false;
        string v = value.Trim().ToLowerInvariant();

        (string suffix, double factorMs)[] units = [("ms", 1), ("s", 1_000), ("m", 60_000), ("h", 3_600_000)];
        foreach ((string suffix, double factorMs) in units)
        {
            if (v.EndsWith(suffix, StringComparison.Ordinal)
                && double.TryParse(v[..^suffix.Length], NumberStyles.Float, CultureInfo.InvariantCulture, out double n))
            {
                result = TimeSpan.FromMilliseconds(n * factorMs);
                return true;
            }
        }

        // A bare number is a number of seconds.
        if (double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out double seconds))
        {
            result = TimeSpan.FromSeconds(seconds);
            return true;
        }

        return TimeSpan.TryParse(v, CultureInfo.InvariantCulture, out result);
    }
}
