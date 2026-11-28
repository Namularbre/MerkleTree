using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace MerkleTree;

/// <summary>
/// Computes Merkle Tree Hashes (MTH) as specified in RFC 9162 (Certificate Transparency v2.0), section 2.1.1,
/// using SHA-256.
/// </summary>
/// <remarks>
/// Leaves and internal nodes use distinct one-byte prefixes (<see cref="LeafPrefix"/> and <see cref="NodePrefix"/>)
/// for domain separation, which prevents second-preimage attacks where an internal node could be passed off as a leaf.
/// </remarks>
public static class MerkleHasher
{
    /// <summary>Prefix byte prepended to the data of a leaf before hashing.</summary>
    public const byte LeafPrefix = 0x00;

    /// <summary>Prefix byte prepended to the two child hashes of an internal node before hashing.</summary>
    public const byte NodePrefix = 0x01;

    /// <summary>Size in bytes of every hash produced by this class (SHA-256).</summary>
    public const int HashSize = SHA256.HashSizeInBytes;

    /// <summary>Size in bytes of a prefix.</summary>
    private const int PrefixSize = sizeof(byte);

    /// <summary>The smallest number of leaves that can be split into two subtrees.</summary>
    private const int MinimumSplittableSize = 2;

    /// <summary>
    /// Computes the hash of a leaf: <c>SHA-256(0x00 || data)</c>.
    /// </summary>
    /// <param name="data">The raw bytes of the leaf, e.g. <see cref="LogEntry.ToCanonicalBytes"/>.</param>
    /// <returns>The 32-byte SHA-256 leaf hash.</returns>
    public static byte[] LeafHash(ReadOnlySpan<byte> data)
    {
        byte[] buf = new byte[PrefixSize + data.Length];
        buf[0] = LeafPrefix;
        data.CopyTo(buf.AsSpan(PrefixSize));
        return SHA256.HashData(buf);
    }

    /// <summary>
    /// Computes the hash of a leaf whose content is a text: <c>SHA-256(0x00 || UTF-8(text))</c>.
    /// </summary>
    /// <param name="text">The leaf content. It is encoded in UTF-8 before hashing.</param>
    /// <returns>The 32-byte SHA-256 leaf hash.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="text"/> is <see langword="null"/>.</exception>
    public static byte[] LeafHash(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        return LeafHash(Encoding.UTF8.GetBytes(text));
    }

    /// <summary>
    /// Computes the hash of an internal node: <c>SHA-256(0x01 || left || right)</c>.
    /// </summary>
    /// <param name="left">The hash of the left child.</param>
    /// <param name="right">The hash of the right child.</param>
    /// <returns>The 32-byte SHA-256 node hash.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="left"/> or <paramref name="right"/> is <see langword="null"/>.</exception>
    public static byte[] NodeHash(byte[] left, byte[] right)
    {
        ArgumentNullException.ThrowIfNull(left);
        ArgumentNullException.ThrowIfNull(right);

        byte[] buf = new byte[PrefixSize + left.Length + right.Length];
        buf[0] = NodePrefix;
        left.CopyTo(buf, PrefixSize);
        right.CopyTo(buf, PrefixSize + left.Length);
        return SHA256.HashData(buf);
    }

    /// <summary>
    /// Returns <c>k</c>, the largest power of two strictly smaller than <paramref name="n"/>:
    /// the size of the left subtree when a tree of <paramref name="n"/> leaves is split (RFC 9162, section 2.1.1).
    /// </summary>
    /// <param name="n">The number of leaves, at least 2.</param>
    /// <returns>The largest power of two <c>k</c> such that <c>k &lt; n &lt;= 2k</c>.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="n"/> is lower than 2.</exception>
    public static int LargestPowerOfTwoSmallerThan(int n)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(n, MinimumSplittableSize);

        return 1 << BitOperations.Log2((uint)(n - 1));
    }

    /// <summary>
    /// Computes the Merkle Tree Hash of the contiguous range of leaves
    /// <c>[start, start + numberOfLeavesInRange)</c>, as defined by RFC 9162.
    /// </summary>
    /// <remarks>
    /// <para>For a range of <c>n</c> leaves:</para>
    /// <list type="bullet">
    /// <item><description><c>n = 0</c>: the hash of the empty string, <c>SHA-256("")</c>.</description></item>
    /// <item><description><c>n = 1</c>: the leaf hash itself, which is already computed, so it is not hashed again.</description></item>
    /// <item><description><c>n &gt; 1</c>: with <c>k</c> the largest power of two strictly smaller than <c>n</c>,
    /// <c>NodeHash(MTH(first k leaves), MTH(remaining n - k leaves))</c>.</description></item>
    /// </list>
    /// <para>Calling it with <c>start = 0</c> and <c>numberOfLeavesInRange = leafHashes.Count</c> gives the root hash of the whole tree.</para>
    /// </remarks>
    /// <param name="leafHashes">
    /// The ordered leaf hashes of the full tree (see <see cref="LeafHash(ReadOnlySpan{byte})"/>).
    /// Only the requested range is read.
    /// </param>
    /// <param name="start">The zero-based index of the first leaf of the range.</param>
    /// <param name="numberOfLeavesInRange">The number of leaves in the range (not the size of <paramref name="leafHashes"/>).</param>
    /// <returns>
    /// The 32-byte Merkle Tree Hash of the range. It is always a new array, so the caller can modify it
    /// without altering <paramref name="leafHashes"/>.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="leafHashes"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="start"/> or <paramref name="numberOfLeavesInRange"/> is negative,
    /// or the range goes past the end of <paramref name="leafHashes"/>.
    /// </exception>
    public static byte[] SubtreeHash(IReadOnlyList<byte[]> leafHashes, int start, int numberOfLeavesInRange)
    {
        ArgumentNullException.ThrowIfNull(leafHashes);
        ArgumentOutOfRangeException.ThrowIfNegative(start);
        ArgumentOutOfRangeException.ThrowIfNegative(numberOfLeavesInRange);

        // Written as a subtraction so that start + numberOfLeavesInRange cannot overflow.
        if (numberOfLeavesInRange > leafHashes.Count - start)
            throw new ArgumentOutOfRangeException(nameof(numberOfLeavesInRange), "Range is bigger than the end of the list");

        if (numberOfLeavesInRange == 0) return SHA256.HashData([]);

        // Copied (not re-hashed) so that a caller modifying the returned root cannot corrupt the stored leaf hash.
        if (numberOfLeavesInRange == 1) return (byte[])leafHashes[start].Clone();

        int k = LargestPowerOfTwoSmallerThan(numberOfLeavesInRange);
        return NodeHash(
            SubtreeHash(leafHashes, start, k),
            SubtreeHash(leafHashes, start + k, numberOfLeavesInRange - k));
    }
}
