using System.Security.Cryptography;

namespace MerkleTree.Auditor.Auditing;

/// <summary>
/// Computes the RFC 9162 Merkle Tree Hash of a stream of leaf hashes without keeping them: only the roots of the
/// perfect subtrees on the right edge of the tree are kept (at most log2(n) + 1 hashes, about 2 KB for a billion
/// leaves). The full audit uses it so that its memory does not grow with the size of the log.
/// </summary>
/// <remarks>
/// The tree of RFC 9162 §2.1.1 splits n leaves into the largest power of two k &lt; n on the left and the rest on the
/// right. Its left subtrees are therefore perfect trees of decreasing sizes, which are exactly the stack built here:
/// <c>Add</c> merges two neighbours of the same size, and <see cref="Root"/> folds the stack from right to left.
/// </remarks>
public sealed class MerkleFrontier
{
    private readonly List<(byte[] Hash, long Size)> _stack = [];

    /// <summary>Number of leaves added so far.</summary>
    public long Count { get; private set; }

    /// <summary>Appends the next leaf hash (see <see cref="MerkleHasher.LeafHash(ReadOnlySpan{byte})"/>).</summary>
    public void Add(byte[] leafHash)
    {
        ArgumentNullException.ThrowIfNull(leafHash);

        byte[] hash = leafHash;
        long size = 1;
        while (_stack.Count > 0 && _stack[^1].Size == size)
        {
            hash = MerkleHasher.NodeHash(_stack[^1].Hash, hash);
            size *= 2;
            _stack.RemoveAt(_stack.Count - 1);
        }

        _stack.Add((hash, size));
        Count++;
    }

    /// <summary>The Merkle Tree Hash of the leaves added so far (SHA-256 of the empty string for none).</summary>
    public byte[] Root()
    {
        if (_stack.Count == 0) return SHA256.HashData([]);

        byte[] root = _stack[^1].Hash;
        for (int i = _stack.Count - 2; i >= 0; i--)
            root = MerkleHasher.NodeHash(_stack[i].Hash, root);
        return (byte[])root.Clone();
    }
}
