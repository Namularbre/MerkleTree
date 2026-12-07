using System.Text.Json.Serialization;

namespace MerkleTree.Auditor.Auditing;

/// <summary>What the auditor can find. The critical ones mean the log, or a replica, cannot be trusted.</summary>
public enum FindingKind
{
    /// <summary>The replica did not answer (down, partitioned, overloaded). Availability, not integrity.</summary>
    Unreachable,

    /// <summary>The replica stays behind the others without progressing.</summary>
    Lagging,

    /// <summary>A tree head is dated too far in the future.</summary>
    ClockSkew,

    /// <summary>A tree head whose signature does not verify with the log's public key (forged, or key changed).</summary>
    BadSignature,

    /// <summary>The replica now serves a smaller tree than one it signed before: entries were removed.</summary>
    Rollback,

    /// <summary>The new tree does not extend the old one (consistency proof fails): history was changed.</summary>
    InconsistentHistory,

    /// <summary>An entry's content does not match its leaf hash, or is not in the signed tree.</summary>
    EntryTampered,

    /// <summary>Two replicas of the same log disagree on its history (split view / fork).</summary>
    Divergence,

    /// <summary>The replica answered outside the protocol (refused a valid proof request, malformed data).</summary>
    ProtocolViolation,
}

public enum Severity
{
    Warning,
    Critical,
}

/// <summary>One problem found during a round.</summary>
/// <param name="Replica">The replica concerned, or <c>*</c> for the log as a whole.</param>
public sealed record Finding(FindingKind Kind, string Replica, string Message)
{
    public Severity Severity => SeverityOf(Kind);

    public static Severity SeverityOf(FindingKind kind) => kind switch
    {
        FindingKind.Unreachable or FindingKind.Lagging or FindingKind.ClockSkew => Severity.Warning,
        _ => Severity.Critical,
    };

    /// <summary>Two findings with the same key are the same ongoing problem (one alert, not one per round).</summary>
    [JsonIgnore]
    public (FindingKind, string) Key => (Kind, Replica);
}

/// <summary>A finding the first time it is seen, as stored in the alert history.</summary>
public sealed record Alert(
    DateTimeOffset DetectedAt,
    long Round,
    FindingKind Kind,
    Severity Severity,
    string Replica,
    string Message);

/// <summary>What the auditor saw of one replica during a round.</summary>
/// <param name="Status"><c>ok</c>, <c>warning</c>, <c>critical</c> or <c>unreachable</c>.</param>
public sealed record ReplicaReport(
    string Replica,
    string Status,
    long? TreeSize,
    byte[]? RootHash,
    DateTimeOffset? Timestamp,
    int EntriesChecked,
    bool FullAudit);

/// <summary>The result of one audit round.</summary>
public sealed record AuditReport(
    long Round,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    string Status,
    IReadOnlyList<ReplicaReport> Replicas,
    StoredTreeHead? Checkpoint,
    IReadOnlyList<Finding> Findings);
