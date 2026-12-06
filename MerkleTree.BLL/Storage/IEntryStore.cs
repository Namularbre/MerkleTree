namespace MerkleTree.BLL.Storage;

/// <summary>
/// Durable, append-only storage of the log entries. The Merkle tree itself is not stored:
/// it is rebuilt from the entries at startup, so a change to a stored entry changes the root.
/// </summary>
public interface IEntryStore
{
    /// <summary>
    /// Reads every stored entry, in index order. Called once, at startup.
    /// </summary>
    /// <returns>The entries, whose <see cref="LogEntry.Index"/> must be 0, 1, 2, ...</returns>
    IEnumerable<LogEntry> LoadAll();

    /// <summary>
    /// Gets the index, in the replicated (Raft) log, of the command that produced the last stored entry, or 0 when
    /// the log is not replicated or empty. Valid after <see cref="LoadAll"/>. Commands up to this index are already
    /// in the store, so they are skipped when the replicated log is replayed at startup.
    /// </summary>
    long LastRaftIndex { get; }

    /// <summary>
    /// Durably appends an entry. When this method returns, the entry must survive a crash or a power cut.
    /// </summary>
    /// <param name="entry">The entry to store, whose index is the current number of stored entries.</param>
    /// <param name="raftIndex">The index of the replicated command that produced the entry, or 0 without replication.</param>
    void Append(LogEntry entry, long raftIndex = 0);
}
