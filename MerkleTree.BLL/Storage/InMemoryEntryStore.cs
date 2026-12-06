namespace MerkleTree.BLL.Storage;

/// <summary>
/// A store that keeps nothing: the log lives only in the <see cref="MerkleLog"/> held in memory,
/// and is lost when the process stops. Meant for development and tests.
/// </summary>
public sealed class InMemoryEntryStore : IEntryStore
{
    /// <inheritdoc />
    public IEnumerable<LogEntry> LoadAll() => [];

    /// <inheritdoc />
    public long LastRaftIndex => 0;

    /// <inheritdoc />
    public void Append(LogEntry entry, long raftIndex = 0)
    {
    }
}
