namespace MerkleTree.BLL;

/// <summary>
/// Settings of the log service, bound from the <c>MerkleLog</c> configuration section
/// (environment variables: <c>MerkleLog__SigningKey</c>, <c>MerkleLog__DataDir</c>, ...).
/// </summary>
public sealed class MerkleLogOptions
{
    /// <summary>Name of the configuration section.</summary>
    public const string SectionName = "MerkleLog";

    /// <summary>
    /// The 32-byte Ed25519 private key seed used to sign tree heads, encoded in base64.
    /// Every replica of the same log must use the same key. Keep it in a secret, never in appsettings.json.
    /// </summary>
    public string? SigningKey { get; set; }

    /// <summary>
    /// Directory where the entries are persisted (<c>entries.jsonl</c>). When empty, the log is kept in memory
    /// only and is lost on restart. Falls back to the <c>DATA_DIR</c> environment variable (Kubernetes contract).
    /// </summary>
    public string? DataDir { get; set; }

    /// <summary>Maximum size in bytes (UTF-8) of the <see cref="LogEntry.Source"/> of an entry.</summary>
    public int MaxSourceBytes { get; set; } = 255;

    /// <summary>Maximum size in bytes (UTF-8) of the <see cref="LogEntry.Text"/> of an entry.</summary>
    public int MaxTextBytes { get; set; } = 64 * 1024;

    /// <summary>Maximum number of entries returned by one call to <c>GET /v1/entries</c>.</summary>
    public int MaxEntriesPerPage { get; set; } = 1000;
}
