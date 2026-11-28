namespace MerkleTree.BLL.Services;

/// <summary>
/// The outcome of <see cref="MerkleLogService.Append"/>.
/// </summary>
/// <param name="Entry">The stored entry, with the index the log assigned to it.</param>
/// <param name="LeafHash">The leaf hash of the entry, to request an inclusion proof with.</param>
/// <param name="TreeSize">The size of the tree just after the append (at least <c>Entry.Index + 1</c>).</param>
/// <param name="Created">
/// <see langword="false"/> when an entry with the same client id was already in the log:
/// nothing was appended and the existing entry is returned (idempotent retry).
/// </param>
public sealed record AppendResult(LogEntry Entry, byte[] LeafHash, long TreeSize, bool Created);
