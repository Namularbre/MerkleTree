namespace MerkleTree.BLL.Services;

/// <summary>
/// An append, as decided by the node that received it: everything that goes into the leaf except its index.
/// </summary>
/// <remarks>
/// <para>With replication, the leader builds the command (it picks the client id and the timestamp) and every
/// replica applies the same command. The timestamp is hashed, so it must be chosen once, before replication:
/// if each replica used its own clock, the leaves, and so the roots, would differ between replicas.</para>
/// <para>The index is not part of the command: it is the position of the entry in the log, given when the
/// command is applied, in the order of the replicated log, which is the same on every replica.</para>
/// </remarks>
/// <param name="ClientId">The client's idempotency key.</param>
/// <param name="ReceivedAt">When the entry was received, truncated to the millisecond.</param>
/// <param name="Source">The system that produced the entry.</param>
/// <param name="Text">The content of the entry.</param>
public sealed record AppendCommand(Guid ClientId, DateTimeOffset ReceivedAt, string Source, string Text);
