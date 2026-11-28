namespace MerkleTree;

/// <summary>
/// An append-only log backed by a Merkle tree (RFC 9162). Entries can only be added, never modified or removed,
/// and the log can prove both the inclusion of an entry and its own consistency over time.
/// </summary>
public class MerkleLog
{
    /// <summary>The entries of the log, in append order.</summary>
    private readonly List<LogEntry> _entries = [];

    /// <summary>The leaf hash of each entry, at the same index as in <see cref="_entries"/>.</summary>
    private readonly List<byte[]> _leafHashes = [];

    /// <summary>
    /// Cache of the subtree hashes already computed, keyed by <c>(start, n)</c>.
    /// Valid forever, since an append-only log never changes an existing range.
    /// </summary>
    private readonly Dictionary<(int Start, int N), byte[]> _subtreeCache = [];

    /// <summary>
    /// Gets the number of entries in the log.
    /// </summary>
    public int Count => _entries.Count;

    /// <summary>
    /// Appends a new entry at the end of the log. The log assigns the entry's
    /// <see cref="LogEntry.Index"/> itself (its position), so callers can never
    /// create gaps, duplicates or out-of-order indices.
    /// </summary>
    /// <param name="source">Identifier of the system that emitted the log line (e.g. hostname/app).</param>
    /// <param name="text">Raw log line, stored and hashed byte-exact (UTF-8).</param>
    /// <param name="clientId">
    /// Client-generated UUID v7 used for idempotency: lets a retrying agent avoid duplicates.
    /// Not part of the hashed bytes.
    /// </param>
    /// <param name="receivedAt">Time the server received the entry. Hashed at millisecond precision.</param>
    /// <returns>
    /// The stored entry, including its assigned <see cref="LogEntry.Index"/>, which the
    /// client can later use to request an inclusion proof.
    /// </returns>
    /// <remarks>
    /// The leaf hash (RFC 9162: SHA-256(0x00 || <see cref="LogEntry.ToCanonicalBytes"/>))
    /// is computed once here and cached. The tree root is not recomputed: call
    /// <see cref="Root()"/> and sign it when publishing a new tree head.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="source"/> or <paramref name="text"/> is null.</exception>
    public LogEntry Append(string source, string text, Guid clientId, DateTimeOffset receivedAt)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(text);

        var entry = new LogEntry(
            Index: _entries.Count,
            ReceivedAt: receivedAt,
            Source: source,
            Text: text,
            ClientId: clientId);

        _entries.Add(entry);
        _leafHashes.Add(MerkleHasher.LeafHash(entry.ToCanonicalBytes()));
        return entry;
    }

    /// <summary>
    /// Gets the entry stored at <paramref name="index"/>.
    /// </summary>
    /// <param name="index">The zero-based index of the entry, lower than <see cref="Count"/>.</param>
    /// <returns>The entry. It is an immutable record, so returning it does not expose the log to changes.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is not in <c>[0, Count)</c>.</exception>
    public LogEntry GetEntry(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);

        return _entries[index];
    }

    /// <summary>
    /// Gets the leaf hash of the entry at <paramref name="index"/>:
    /// <c>SHA-256(0x00 || entry.ToCanonicalBytes())</c>.
    /// </summary>
    /// <param name="index">The zero-based index of the entry, lower than <see cref="Count"/>.</param>
    /// <returns>A copy of the 32-byte leaf hash, so a caller modifying it cannot corrupt the tree.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="index"/> is not in <c>[0, Count)</c>.</exception>
    public byte[] GetLeafHash(int index)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, Count);

        return (byte[])_leafHashes[index].Clone();
    }

    /// <summary>
    /// Computes the root hash of the whole log.
    /// </summary>
    /// <returns>The 32-byte Merkle Tree Hash of all the entries.</returns>
    public byte[] Root()
    {
        return Mth(0, Count);
    }

    /// <summary>
    /// Computes the root hash of the log as it was when it contained <paramref name="n"/> entries.
    /// </summary>
    /// <param name="n">The size of the tree, between 0 and <see cref="Count"/>.</param>
    /// <returns>The 32-byte Merkle Tree Hash of the first <paramref name="n"/> entries.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="n"/> is negative or greater than <see cref="Count"/>.</exception>
    public byte[] Root(int n)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(n);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(n, Count);

        return Mth(0, n);
    }

    /// <summary>
    /// Builds the audit path proving that the entry at <paramref name="index"/> belongs to the tree of size <paramref name="n"/>
    /// (RFC 9162, section 2.1.3.1, <c>PATH(m, D[n])</c>).
    /// </summary>
    /// <remarks>
    /// The audit path only holds the hashes of the siblings met on the way from the leaf to the root,
    /// ordered from the leaf up: about <c>log2(n)</c> hashes, never the leaves themselves.
    /// The leaf hash of the proven entry is not part of the proof: the client computes it from the entry.
    /// </remarks>
    /// <param name="index">The zero-based index of the entry, lower than <paramref name="n"/>.</param>
    /// <param name="n">The size of the tree to prove against, between 1 and <see cref="Count"/>.</param>
    /// <returns>The inclusion proof.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="index"/> is not in <c>[0, n)</c>, or <paramref name="n"/> is greater than <see cref="Count"/>.
    /// </exception>
    public InclusionProof InclusionProof(int index, int n)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(index);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(index, n);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(n, Count);

        var auditPath = new List<byte[]>();
        AppendInclusionPath(index, 0, n, auditPath);
        return new InclusionProof(index, n, auditPath);
    }

    /// <summary>
    /// Builds the proof that the tree of size <paramref name="m"/> is a prefix of the tree of size <paramref name="n"/>
    /// (RFC 9162, section 2.1.4.1, <c>PROOF(m, D[n]) = SUBPROOF(m, D[n], true)</c>).
    /// </summary>
    /// <remarks>
    /// When <c>m = 0</c> or <c>m = n</c> the proof is empty: every tree extends the empty tree, and a tree extends itself.
    /// </remarks>
    /// <param name="m">The size of the older tree, between 0 and <paramref name="n"/>.</param>
    /// <param name="n">The size of the newer tree, between <paramref name="m"/> and <see cref="Count"/>.</param>
    /// <returns>The consistency proof.</returns>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The sizes do not satisfy <c>0 &lt;= m &lt;= n &lt;= Count</c>.
    /// </exception>
    public ConsistencyProof ConsistencyProof(int m, int n)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(m);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(m, n);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(n, Count);

        var path = new List<byte[]>();
        if (m > 0) AppendConsistencyPath(m, 0, n, true, path);
        return new ConsistencyProof(m, n, path);
    }

    /// <summary>
    /// Appends to <paramref name="path"/> the audit path of the leaf <paramref name="index"/>
    /// inside the subtree of the leaves <c>[start, start + n)</c> (RFC 9162, <c>PATH(m, D[n])</c>).
    /// </summary>
    /// <param name="index">The index of the leaf, relative to <paramref name="start"/>.</param>
    /// <param name="start">The zero-based index of the first leaf of the subtree.</param>
    /// <param name="n">The number of leaves in the subtree.</param>
    /// <param name="path">The list receiving the sibling hashes, from the leaf up.</param>
    private void AppendInclusionPath(int index, int start, int n, List<byte[]> path)
    {
        // A single leaf is its own root: nothing more to prove.
        if (n <= 1) return;

        int k = MerkleHasher.LargestPowerOfTwoSmallerThan(n);
        if (index < k)
        {
            // The leaf is in the left subtree: its sibling is the whole right subtree.
            AppendInclusionPath(index, start, k, path);
            path.Add(Mth(start + k, n - k));
        }
        else
        {
            // The leaf is in the right subtree: its sibling is the whole left subtree.
            AppendInclusionPath(index - k, start + k, n - k, path);
            path.Add(Mth(start, k));
        }
    }

    /// <summary>
    /// Appends to <paramref name="path"/> the consistency subproof between the first <paramref name="m"/> leaves
    /// and the subtree of the leaves <c>[start, start + n)</c> (RFC 9162, <c>SUBPROOF(m, D[n], b)</c>).
    /// </summary>
    /// <param name="m">The size of the older tree, relative to <paramref name="start"/>, between 1 and <paramref name="n"/>.</param>
    /// <param name="start">The zero-based index of the first leaf of the subtree.</param>
    /// <param name="n">The number of leaves in the subtree.</param>
    /// <param name="isOriginalTree">
    /// <c>b</c> in the RFC: <see langword="true"/> while the subtree of size <paramref name="m"/> is the old tree itself,
    /// whose root the client already knows, so its hash does not need to be sent.
    /// </param>
    /// <param name="path">The list receiving the subtree hashes.</param>
    private void AppendConsistencyPath(int m, int start, int n, bool isOriginalTree, List<byte[]> path)
    {
        if (m == n)
        {
            // The client knows the old root; any other complete subtree must be given explicitly.
            if (!isOriginalTree) path.Add(Mth(start, n));
            return;
        }

        int k = MerkleHasher.LargestPowerOfTwoSmallerThan(n);
        if (m <= k)
        {
            // The old tree lies entirely in the left subtree; the right subtree is new.
            AppendConsistencyPath(m, start, k, isOriginalTree, path);
            path.Add(Mth(start + k, n - k));
        }
        else
        {
            // The left subtree is complete in both trees; recurse into the right one.
            AppendConsistencyPath(m - k, start + k, n - k, false, path);
            path.Add(Mth(start, k));
        }
    }

    /// <summary>
    /// Computes the Merkle Tree Hash of the leaves <c>[start, start + n)</c> from the stored leaf hashes,
    /// using <see cref="_subtreeCache"/> to avoid recomputing known subtrees.
    /// </summary>
    /// <param name="start">The zero-based index of the first leaf of the range.</param>
    /// <param name="n">The number of leaves in the range.</param>
    /// <returns>The 32-byte Merkle Tree Hash of the range.</returns>
    /// <remarks>Returns a copy, so a caller modifying it (or a proof built from it) cannot corrupt the cache.</remarks>
    private byte[] Mth(int start, int n)
    {
        if (!_subtreeCache.TryGetValue((start, n), out byte[]? hash))
        {
            hash = MerkleHasher.SubtreeHash(_leafHashes, start, n);
            _subtreeCache[(start, n)] = hash;
        }

        return (byte[])hash.Clone();
    }
}
