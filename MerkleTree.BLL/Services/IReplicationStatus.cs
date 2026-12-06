namespace MerkleTree.BLL.Services;

/// <summary>The replication state of this node, for the health checks and <c>GET /v1/cluster</c>.</summary>
public interface IReplicationStatus
{
    /// <summary>
    /// Gets whether this node can serve requests. With replication: it has joined the cluster. It may have no leader
    /// (no majority): it then serves reads only, and writes get a 503.
    /// </summary>
    bool IsReady { get; }

    /// <summary>Gets a snapshot of the replication state.</summary>
    ReplicationSnapshot GetSnapshot();
}

/// <summary>The replication state of a node at one point in time.</summary>
/// <param name="Mode"><c>standalone</c> (no replication) or <c>raft</c>.</param>
/// <param name="Role"><c>leader</c>, <c>follower</c> or <c>candidate</c> (<c>leader</c> in standalone mode).</param>
/// <param name="Node">This node's address in the cluster, if replicated.</param>
/// <param name="Leader">The leader's address, if one is known.</param>
/// <param name="Term">The Raft term (0 in standalone mode).</param>
/// <param name="CommitIndex">The index of the last committed Raft entry (0 in standalone mode).</param>
/// <param name="AppliedIndex">The index of the last Raft entry applied to the tree (0 in standalone mode).</param>
/// <param name="Members">The addresses of the members of the cluster and whether each is reachable.</param>
public sealed record ReplicationSnapshot(
    string Mode,
    string Role,
    string? Node,
    string? Leader,
    long Term,
    long CommitIndex,
    long AppliedIndex,
    IReadOnlyList<ReplicationMember> Members);

/// <summary>A member of the cluster as seen from this node.</summary>
/// <param name="Address">Its Raft address.</param>
/// <param name="Status"><c>available</c>, <c>unavailable</c> or <c>unknown</c>.</param>
/// <param name="IsLeader">Whether it is the leader.</param>
/// <param name="IsLocal">Whether it is this node.</param>
public sealed record ReplicationMember(string Address, string Status, bool IsLeader, bool IsLocal);

/// <summary>The status of a node without replication: always ready, always its own leader.</summary>
public sealed class StandaloneReplicationStatus : IReplicationStatus
{
    /// <inheritdoc />
    public bool IsReady => true;

    /// <inheritdoc />
    public ReplicationSnapshot GetSnapshot() => new("standalone", "leader", null, null, 0, 0, 0, []);
}
