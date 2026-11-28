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
    /// Durably appends an entry. When this method returns, the entry must survive a crash or a power cut.
    /// </summary>
    /// <param name="entry">The entry to store, whose index is the current number of stored entries.</param>
    void Append(LogEntry entry);
}
