namespace MerkleTree.Tests;

public class MerkleLogTests
{
    /// <summary>Largest tree size tested exhaustively (every index / every pair of sizes).</summary>
    private const int MaxExhaustiveSize = 16;

    private static readonly DateTimeOffset FixedTime = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static MerkleLog BuildLog(int size)
    {
        var log = new MerkleLog();
        for (int i = 0; i < size; i++)
            log.Append("test-source", $"entry {i}", Guid.CreateVersion7(), FixedTime.AddSeconds(i));
        return log;
    }

    private static byte[] LeafHashOf(LogEntry entry) => MerkleHasher.LeafHash(entry.ToCanonicalBytes());

    private static byte[] Flipped(byte[] hash)
    {
        byte[] copy = (byte[])hash.Clone();
        copy[0] ^= 0xFF;
        return copy;
    }

    private static int CeilLog2(int n) => n <= 1 ? 0 : (int)Math.Ceiling(Math.Log2(n));

    public static TheoryData<int> Sizes()
    {
        var data = new TheoryData<int>();
        for (int n = 1; n <= MaxExhaustiveSize; n++) data.Add(n);
        return data;
    }

    // ---------- Count / Root ----------

    [Fact]
    public void Count_FollowsAppends()
    {
        var log = new MerkleLog();
        Assert.Equal(0, log.Count);

        log.Append("s", "a", Guid.CreateVersion7(), FixedTime);
        log.Append("s", "b", Guid.CreateVersion7(), FixedTime);

        Assert.Equal(2, log.Count);
    }

    [Fact]
    public void Append_AssignsSequentialIndices()
    {
        var log = new MerkleLog();

        Assert.Equal(0, log.Append("s", "a", Guid.CreateVersion7(), FixedTime).Index);
        Assert.Equal(1, log.Append("s", "b", Guid.CreateVersion7(), FixedTime).Index);
    }

    [Fact]
    public void Root_OfPastSize_DoesNotChangeAfterAppends()
    {
        var log = BuildLog(5);
        byte[] rootAt5 = log.Root();

        log.Append("s", "new", Guid.CreateVersion7(), FixedTime);

        Assert.Equal(rootAt5, log.Root(5));
        Assert.NotEqual(rootAt5, log.Root());
    }

    [Fact]
    public void Root_ReturnsACopy()
    {
        var log = BuildLog(4);
        byte[] expected = log.Root();

        log.Root()[0] ^= 0xFF;

        Assert.Equal(expected, log.Root());
    }

    [Fact]
    public void Root_SizeGreaterThanCount_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => BuildLog(3).Root(4));
    }

    // ---------- Inclusion proof: arguments ----------

    [Fact]
    public void InclusionProof_FirstLeafOfSingleLeafTree_IsEmpty()
    {
        InclusionProof proof = BuildLog(1).InclusionProof(0, 1);

        Assert.Empty(proof.AuditPath);
    }

    [Theory]
    [InlineData(-1, 4)] // negative index
    [InlineData(4, 4)]  // index == n
    [InlineData(9, 2)]  // index > n
    [InlineData(0, 0)]  // empty tree has no leaf
    [InlineData(0, 9)]  // n > Count
    public void InclusionProof_InvalidArguments_Throw(int index, int n)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => BuildLog(8).InclusionProof(index, n));
    }

    // ---------- Inclusion proof: content ----------

    [Fact]
    public void InclusionProof_OnlyContainsSiblingHashes()
    {
        var log = BuildLog(8);
        InclusionProof proof = log.InclusionProof(5, 8);

        // 8 leaves -> 3 levels -> 3 siblings, not the 8 leaf hashes.
        Assert.Equal(3, proof.AuditPath.Count);
    }

    [Fact]
    public void InclusionProof_ModifyingTheProof_DoesNotAlterTheLog()
    {
        var log = BuildLog(8);
        byte[] root = log.Root();

        InclusionProof proof = log.InclusionProof(2, 8);
        proof.AuditPath[0][0] ^= 0xFF;
        proof.AuditPath.Clear();

        Assert.Equal(root, log.Root());
        Assert.True(MerkleVerifier.VerifyInclusion(LeafHashOf(BuildEntry(log, 2)), log.InclusionProof(2, 8), root));
    }

    [Theory]
    [MemberData(nameof(Sizes))]
    public void InclusionProof_EveryLeafOfEveryTree_Verifies(int n)
    {
        var log = BuildLog(MaxExhaustiveSize);
        byte[] root = log.Root(n);

        for (int index = 0; index < n; index++)
        {
            InclusionProof proof = log.InclusionProof(index, n);

            Assert.True(proof.AuditPath.Count <= CeilLog2(n), $"proof too long for ({index}, {n})");
            Assert.True(MerkleVerifier.VerifyInclusion(LeafHashOf(BuildEntry(log, index)), proof, root), $"({index}, {n})");
        }
    }

    [Theory]
    [MemberData(nameof(Sizes))]
    public void InclusionProof_TamperedInputs_AreRejected(int n)
    {
        var log = BuildLog(MaxExhaustiveSize);
        byte[] root = log.Root(n);

        for (int index = 0; index < n; index++)
        {
            InclusionProof proof = log.InclusionProof(index, n);
            byte[] leaf = LeafHashOf(BuildEntry(log, index));

            // Wrong leaf.
            Assert.False(MerkleVerifier.VerifyInclusion(Flipped(leaf), proof, root));
            if (n > 1)
            {
                byte[] otherLeaf = LeafHashOf(BuildEntry(log, (index + 1) % n));
                Assert.False(MerkleVerifier.VerifyInclusion(otherLeaf, proof, root));
            }

            // Wrong root.
            Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof, Flipped(root)));

            // Each sibling hash altered.
            for (int i = 0; i < proof.AuditPath.Count; i++)
            {
                List<byte[]> path = [.. proof.AuditPath];
                path[i] = Flipped(path[i]);
                Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { AuditPath = path }, root));
            }

            // Path truncated or extended.
            if (proof.AuditPath.Count > 0)
                Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { AuditPath = proof.AuditPath[..^1] }, root));
            Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { AuditPath = [.. proof.AuditPath, root] }, root));

            // Lying about the position.
            for (int otherIndex = 0; otherIndex < n; otherIndex++)
            {
                if (otherIndex != index)
                    Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { LeafIndex = otherIndex }, root));
            }

            // Impossible sizes. Note: a bigger size is not always detected by the path alone (e.g. leaf 0 has the same
            // path in trees of size 3 and 4), which is why the root must come from a signed tree head of that size.
            Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { TreeSize = index }, root));
            Assert.False(MerkleVerifier.VerifyInclusion(leaf, proof with { LeafIndex = -1 }, root));
        }
    }

    // ---------- Consistency proof: arguments ----------

    [Theory]
    [InlineData(-1, 4)] // negative old size
    [InlineData(5, 4)]  // old size > new size
    [InlineData(4, 9)]  // new size > Count
    public void ConsistencyProof_InvalidArguments_Throw(int m, int n)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => BuildLog(8).ConsistencyProof(m, n));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(0, 5)]
    [InlineData(5, 5)]
    public void ConsistencyProof_TrivialCases_AreEmpty(int m, int n)
    {
        Assert.Empty(BuildLog(8).ConsistencyProof(m, n).Path);
    }

    // ---------- Consistency proof: content ----------

    [Fact]
    public void ConsistencyProof_EveryPairOfSizes_Verifies()
    {
        var log = BuildLog(MaxExhaustiveSize);

        for (int n = 0; n <= MaxExhaustiveSize; n++)
        for (int m = 0; m <= n; m++)
        {
            ConsistencyProof proof = log.ConsistencyProof(m, n);

            Assert.True(proof.Path.Count <= CeilLog2(n) + 1, $"proof too long for ({m}, {n})");
            Assert.True(MerkleVerifier.VerifyConsistency(log.Root(m), log.Root(n), proof), $"({m}, {n})");
        }
    }

    [Fact]
    public void ConsistencyProof_TamperedInputs_AreRejected()
    {
        var log = BuildLog(MaxExhaustiveSize);

        for (int n = 1; n <= MaxExhaustiveSize; n++)
        for (int m = 0; m <= n; m++)
        {
            ConsistencyProof proof = log.ConsistencyProof(m, n);
            byte[] oldRoot = log.Root(m);
            byte[] newRoot = log.Root(n);
            string where = $"({m}, {n})";

            Assert.False(MerkleVerifier.VerifyConsistency(Flipped(oldRoot), newRoot, proof), where);
            if (m > 0) Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, Flipped(newRoot), proof), where);

            for (int i = 0; i < proof.Path.Count; i++)
            {
                List<byte[]> path = [.. proof.Path];
                path[i] = Flipped(path[i]);
                Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, proof with { Path = path }), where);
            }

            if (proof.Path.Count > 0)
                Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, proof with { Path = proof.Path[..^1] }), where);
            Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, proof with { Path = [.. proof.Path, newRoot] }), where);

            // Roots swapped: the new tree is not a prefix of the old one.
            if (m > 0 && m < n)
                Assert.False(MerkleVerifier.VerifyConsistency(newRoot, oldRoot, proof), where);
        }
    }

    [Fact]
    public void ConsistencyProof_RewrittenHistory_IsRejected()
    {
        // Same first 3 entries, then a forked 4th entry: the honest proof for the fork cannot link to the original root.
        var original = BuildLog(6);
        byte[] oldRoot = original.Root(4);

        var forked = BuildLog(3);
        forked.Append("test-source", "rewritten entry 3", Guid.CreateVersion7(), FixedTime.AddSeconds(3));
        forked.Append("test-source", "entry 4", Guid.CreateVersion7(), FixedTime.AddSeconds(4));
        forked.Append("test-source", "entry 5", Guid.CreateVersion7(), FixedTime.AddSeconds(5));

        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, forked.Root(), forked.ConsistencyProof(4, 6)));
        Assert.True(MerkleVerifier.VerifyConsistency(original.Root(3), forked.Root(), forked.ConsistencyProof(3, 6)));
    }

    /// <summary>Rebuilds the entry stored at <paramref name="index"/> by <see cref="BuildLog"/> (ClientId is not hashed).</summary>
    private static LogEntry BuildEntry(MerkleLog log, int index) =>
        new(index, Guid.Empty, FixedTime.AddSeconds(index), "test-source", $"entry {index}");

    // ---------- GetEntry / GetLeafHash ----------

    [Fact]
    public void GetEntry_ReturnsTheAppendedEntry()
    {
        var log = new MerkleLog();
        LogEntry appended = log.Append("s", "a", Guid.CreateVersion7(), FixedTime);

        Assert.Equal(appended, log.GetEntry(0));
    }

    [Fact]
    public void GetLeafHash_MatchesTheEntryAndIsACopy()
    {
        MerkleLog log = BuildLog(3);
        byte[] expected = LeafHashOf(log.GetEntry(1));

        byte[] leafHash = log.GetLeafHash(1);
        Assert.Equal(expected, leafHash);

        leafHash[0] ^= 0xFF;
        Assert.Equal(expected, log.GetLeafHash(1));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3)]
    public void GetEntryAndLeafHash_OutOfRange_Throw(int index)
    {
        MerkleLog log = BuildLog(3);

        Assert.Throws<ArgumentOutOfRangeException>(() => log.GetEntry(index));
        Assert.Throws<ArgumentOutOfRangeException>(() => log.GetLeafHash(index));
    }
}
