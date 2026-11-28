using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Security.Cryptography;

namespace MerkleTree;

/// <summary>
/// Verifies Merkle proofs on the client side, without access to the log's content (RFC 9162, sections 2.1.3.2 and 2.1.4.2).
/// </summary>
/// <remarks>
/// Every method returns <see langword="false"/> instead of throwing on malformed input (<see langword="null"/> values,
/// hashes that are not <see cref="MerkleHasher.HashSize"/> bytes long, impossible sizes), since proofs come from an
/// untrusted server. Hashes are compared in constant time with <see cref="CryptographicOperations.FixedTimeEquals"/>.
/// </remarks>
public static class MerkleVerifier
{
    /// <summary>
    /// Checks that a leaf is included in the tree whose root is <paramref name="root"/>,
    /// by recomputing the root from the leaf hash and the audit path (RFC 9162, section 2.1.3.2).
    /// </summary>
    /// <param name="leafHash">The leaf hash of the entry (see <see cref="MerkleHasher.LeafHash(ReadOnlySpan{byte})"/>).</param>
    /// <param name="proof">The inclusion proof returned by the log.</param>
    /// <param name="root">The trusted root hash of the tree of size <see cref="InclusionProof.TreeSize"/>.</param>
    /// <returns>
    /// <see langword="true"/> if the recomputed root equals <paramref name="root"/>; <see langword="false"/> otherwise,
    /// or if any argument is malformed.
    /// </returns>
    public static bool VerifyInclusion(byte[]? leafHash, InclusionProof? proof, byte[]? root)
    {
        if (!IsHash(leafHash) || !IsHash(root) || proof?.AuditPath is null) return false;
        if (proof.LeafIndex < 0 || proof.LeafIndex >= proof.TreeSize) return false;
        if (!AreHashes(proof.AuditPath)) return false;

        long fn = proof.LeafIndex;
        long sn = proof.TreeSize - 1L;
        byte[] r = leafHash;

        foreach (byte[] p in proof.AuditPath)
        {
            // The path is longer than the height of the tree.
            if (sn == 0) return false;

            if (IsRightChild(fn) || fn == sn)
            {
                // The current node is a right child (or the last node of its level, promoted as is): sibling on the left.
                r = MerkleHasher.NodeHash(p, r);
                if (!IsRightChild(fn)) ShiftWhileLeftChild(ref fn, ref sn);
            }
            else
            {
                // The current node is a left child: sibling on the right.
                r = MerkleHasher.NodeHash(r, p);
            }

            fn >>= 1;
            sn >>= 1;
        }

        // sn != 0: the path is too short to reach the root.
        return sn == 0 && CryptographicOperations.FixedTimeEquals(r, root);
    }

    /// <summary>
    /// Checks that the tree of root <paramref name="oldRoot"/> is a prefix of the tree of root <paramref name="newRoot"/>
    /// (RFC 9162, section 2.1.4.2).
    /// </summary>
    /// <remarks>
    /// <para>When <see cref="ConsistencyProof.OldSize"/> equals <see cref="ConsistencyProof.NewSize"/>, the proof must be
    /// empty and both roots equal.</para>
    /// <para>When <see cref="ConsistencyProof.OldSize"/> is 0, the proof must be empty and <paramref name="oldRoot"/>
    /// must be the root of the empty tree (<c>SHA-256("")</c>): every tree extends the empty tree.</para>
    /// </remarks>
    /// <param name="oldRoot">The trusted root hash of the tree of size <see cref="ConsistencyProof.OldSize"/>.</param>
    /// <param name="newRoot">The root hash of the tree of size <see cref="ConsistencyProof.NewSize"/>.</param>
    /// <param name="proof">The consistency proof returned by the log.</param>
    /// <returns>
    /// <see langword="true"/> if both roots can be recomputed from the proof; <see langword="false"/> otherwise,
    /// or if any argument is malformed.
    /// </returns>
    public static bool VerifyConsistency(byte[]? oldRoot, byte[]? newRoot, ConsistencyProof? proof)
    {
        if (!IsHash(oldRoot) || !IsHash(newRoot) || proof?.Path is null) return false;
        if (proof.OldSize < 0 || proof.OldSize > proof.NewSize) return false;
        if (!AreHashes(proof.Path)) return false;

        if (proof.OldSize == 0)
            return proof.Path.Count == 0 && CryptographicOperations.FixedTimeEquals(oldRoot, SHA256.HashData([]));

        if (proof.OldSize == proof.NewSize)
            return proof.Path.Count == 0 && CryptographicOperations.FixedTimeEquals(oldRoot, newRoot);

        // Step 1: a non-trivial proof is never empty.
        if (proof.Path.Count == 0) return false;

        // Step 2: if the old tree is a complete subtree, its root is the starting point and is not sent by the log.
        List<byte[]> path = BitOperations.IsPow2(proof.OldSize) ? [oldRoot, .. proof.Path] : proof.Path;

        // Step 3.
        long fn = proof.OldSize - 1L;
        long sn = proof.NewSize - 1L;

        // Step 4: skip the levels where the old tree's last node is a right child of a complete subtree.
        while (IsRightChild(fn))
        {
            fn >>= 1;
            sn >>= 1;
        }

        // Step 5.
        byte[] fr = path[0];
        byte[] sr = path[0];

        // Step 6.
        foreach (byte[] c in path.Skip(1))
        {
            if (sn == 0) return false;

            if (IsRightChild(fn) || fn == sn)
            {
                fr = MerkleHasher.NodeHash(c, fr);
                sr = MerkleHasher.NodeHash(c, sr);
                if (!IsRightChild(fn)) ShiftWhileLeftChild(ref fn, ref sn);
            }
            else
            {
                sr = MerkleHasher.NodeHash(sr, c);
            }

            fn >>= 1;
            sn >>= 1;
        }

        // Step 7. Both comparisons are always evaluated, so the timing does not tell which one failed.
        bool oldMatches = CryptographicOperations.FixedTimeEquals(fr, oldRoot);
        bool newMatches = CryptographicOperations.FixedTimeEquals(sr, newRoot);
        return sn == 0 & oldMatches & newMatches;
    }

    /// <summary>Returns whether the node at this index is the right child of its parent (LSB set).</summary>
    private static bool IsRightChild(long index) => (index & 1) == 1;

    /// <summary>
    /// Right-shifts both indices until <paramref name="fn"/> is a right child or 0
    /// (RFC 9162: climbs the levels where the node has no sibling).
    /// </summary>
    private static void ShiftWhileLeftChild(ref long fn, ref long sn)
    {
        while (fn != 0 && !IsRightChild(fn))
        {
            fn >>= 1;
            sn >>= 1;
        }
    }

    /// <summary>Returns whether <paramref name="hash"/> is a non-null hash of <see cref="MerkleHasher.HashSize"/> bytes.</summary>
    private static bool IsHash([NotNullWhen(true)] byte[]? hash) =>
        hash is { Length: MerkleHasher.HashSize };

    /// <summary>Returns whether every element of <paramref name="hashes"/> is a well-formed hash.</summary>
    private static bool AreHashes(List<byte[]> hashes) => hashes.TrueForAll(IsHash);
}
