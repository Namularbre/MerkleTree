using System.Text.Json;

namespace MerkleTree.Auditor.Auditing;

/// <summary>A verified signed tree head, as kept in the state file.</summary>
/// <param name="Timestamp">Signing time, Unix milliseconds (the signed value).</param>
public sealed record StoredTreeHead(long TreeSize, long Timestamp, byte[] RootHash, byte[] Signature)
{
    public static StoredTreeHead From(SignedTreeHead sth) =>
        new(sth.TreeSize, sth.Timestamp.ToUnixTimeMilliseconds(), sth.RootHash, sth.Signature);

    public SignedTreeHead ToSignedTreeHead() =>
        new(TreeSize, RootHash, DateTimeOffset.FromUnixTimeMilliseconds(Timestamp), Signature);
}

/// <summary>
/// The auditor's memory. The tree heads it has verified are the reference that every later answer must extend:
/// this is what turns "the log says it is fine" into "the log is consistent with what an outsider saw before".
/// </summary>
public sealed class AuditState
{
    /// <summary>The pinned public key of the log (raw Ed25519).</summary>
    public byte[]? PublicKey { get; set; }

    /// <summary>The last verified tree head of each replica, by replica name.</summary>
    public Dictionary<string, StoredTreeHead> Replicas { get; set; } = [];

    /// <summary>The largest verified tree head of the log, whatever the replica: no replica may ever contradict it.</summary>
    public StoredTreeHead? Checkpoint { get; set; }

    /// <summary>Number of rounds run so far.</summary>
    public long Rounds { get; set; }

    public DateTimeOffset? LastRoundAt { get; set; }

    /// <summary>Alert history, oldest first, trimmed to <see cref="AuditorOptions.MaxAlerts"/>.</summary>
    public List<Alert> Alerts { get; set; } = [];
}

/// <summary>Loads and saves the <see cref="AuditState"/> as JSON in the data directory, atomically.</summary>
public sealed class AuditStateStore
{
    public const string FileName = "auditor-state.json";

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() },
    };

    public AuditStateStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        Directory.CreateDirectory(directory);
        FilePath = Path.Combine(directory, FileName);
    }

    public string FilePath { get; }

    /// <summary>Loads the state, or a new empty state if there is none yet.</summary>
    /// <exception cref="InvalidDataException">The file exists but cannot be read: refuse to start with no memory.</exception>
    public AuditState Load()
    {
        if (!File.Exists(FilePath)) return new AuditState();
        try
        {
            return JsonSerializer.Deserialize<AuditState>(File.ReadAllBytes(FilePath), Json) ?? new AuditState();
        }
        catch (JsonException e)
        {
            // Starting over silently would forget every root seen so far, which is exactly what an attacker wants.
            throw new InvalidDataException($"{FilePath} is not a valid auditor state. Fix or remove it explicitly.", e);
        }
    }

    /// <summary>Writes to a temporary file, flushes it, then replaces the state file, so a crash never leaves half a file.</summary>
    public void Save(AuditState state)
    {
        string temp = FilePath + ".tmp";
        using (var file = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(file, state, Json);
            file.Flush(flushToDisk: true);
        }

        File.Move(temp, FilePath, overwrite: true);
    }
}
