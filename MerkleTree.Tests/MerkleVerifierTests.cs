namespace MerkleTree.Tests;

/// <summary>
/// Checks <see cref="MerkleVerifier"/> against the official Certificate Transparency test vectors
/// (https://github.com/google/certificate-transparency/blob/master/cpp/merkletree/merkle_tree_test.cc),
/// built on the same 8 leaves as <see cref="MerkleHasherTests"/>, and against malformed input.
/// </summary>
public class MerkleVerifierTests
{
    private static readonly string[] CtInputs =
    [
        "",
        "\0",
        "\u0010",
        " !",
        "01",
        "@ABC",
        "PQRSTUVW",
        "`abcdefghijklmno",
    ];

    private static readonly byte[][] CtLeafHashes = CtInputs.Select(MerkleHasher.LeafHash).ToArray();

    private static byte[] Root(int n) => MerkleHasher.SubtreeHash(CtLeafHashes, 0, n);

    private static List<byte[]> Path(params string[] hex) => hex.Select(Convert.FromHexString).ToList();

    /// <summary>(leaf index, tree size, audit path) from the reference vectors (indices made zero-based).</summary>
    public static TheoryData<int, int, string[]> InclusionVectors => new()
    {
        { 0, 1, [] },
        {
            0, 8,
            [
                "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
            ]
        },
        {
            5, 8,
            [
                "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
                "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            ]
        },
        { 2, 3, ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"] },
        {
            1, 5,
            [
                "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            ]
        },
    };

    /// <summary>(old size, new size, consistency path) from the reference vectors.</summary>
    public static TheoryData<int, int, string[]> ConsistencyVectors => new()
    {
        { 1, 1, [] },
        {
            1, 8,
            [
                "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
                "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
            ]
        },
        {
            6, 8,
            [
                "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
                "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
                "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            ]
        },
        {
            2, 5,
            [
                "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
                "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            ]
        },
    };

    // ---------- Official vectors ----------

    [Theory]
    [MemberData(nameof(InclusionVectors))]
    public void VerifyInclusion_AcceptsReferenceProofs(int index, int size, string[] path)
    {
        var proof = new InclusionProof(index, size, Path(path));

        Assert.True(MerkleVerifier.VerifyInclusion(CtLeafHashes[index], proof, Root(size)));
    }

    [Theory]
    [MemberData(nameof(ConsistencyVectors))]
    public void VerifyConsistency_AcceptsReferenceProofs(int m, int n, string[] path)
    {
        var proof = new ConsistencyProof(m, n, Path(path));

        Assert.True(MerkleVerifier.VerifyConsistency(Root(m), Root(n), proof));
    }

    [Fact]
    public void VerifyConsistency_FromEmptyTree_RequiresEmptyProofAndEmptyRoot()
    {
        Assert.True(MerkleVerifier.VerifyConsistency(Root(0), Root(5), new ConsistencyProof(0, 5, [])));
        Assert.False(MerkleVerifier.VerifyConsistency(Root(1), Root(5), new ConsistencyProof(0, 5, [])));
        Assert.False(MerkleVerifier.VerifyConsistency(Root(0), Root(5), new ConsistencyProof(0, 5, [Root(1)])));
    }

    [Fact]
    public void VerifyConsistency_SameSize_RequiresEqualRoots()
    {
        Assert.True(MerkleVerifier.VerifyConsistency(Root(4), Root(4), new ConsistencyProof(4, 4, [])));
        Assert.False(MerkleVerifier.VerifyConsistency(Root(4), Root(5), new ConsistencyProof(4, 4, [])));
    }

    [Fact]
    public void VerifyConsistency_NonTrivialEmptyProof_IsRejected()
    {
        // Even when the roots look plausible, sizes 4 -> 8 need at least one hash.
        Assert.False(MerkleVerifier.VerifyConsistency(Root(4), Root(8), new ConsistencyProof(4, 8, [])));
    }

    // ---------- Malformed input: false, never an exception ----------

    [Fact]
    public void VerifyInclusion_MalformedInput_ReturnsFalse()
    {
        byte[] leaf = CtLeafHashes[0];
        byte[] root = Root(8);
        var valid = new InclusionProof(0, 8, Path(
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"));
        Assert.True(MerkleVerifier.VerifyInclusion(leaf, valid, root));

        Assert.False(MerkleVerifier.VerifyInclusion(null, valid, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, null, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid, null));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf[..16], valid, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid, [.. root, 0]));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { AuditPath = null! }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { AuditPath = [valid.AuditPath[0], null!, valid.AuditPath[2]] }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { AuditPath = [valid.AuditPath[0], [1, 2, 3], valid.AuditPath[2]] }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { LeafIndex = -1 }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { LeafIndex = 8 }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { TreeSize = 0 }, root));
        Assert.False(MerkleVerifier.VerifyInclusion(leaf, valid with { TreeSize = -8 }, root));
    }

    [Fact]
    public void VerifyConsistency_MalformedInput_ReturnsFalse()
    {
        byte[] oldRoot = Root(2);
        byte[] newRoot = Root(5);
        var valid = new ConsistencyProof(2, 5, Path(
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"));
        Assert.True(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid));

        Assert.False(MerkleVerifier.VerifyConsistency(null, newRoot, valid));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, null, valid));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, null));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot[..31], newRoot, valid));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { Path = null! }));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { Path = [valid.Path[0], null!] }));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { Path = [valid.Path[0], []] }));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { OldSize = -2 }));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { OldSize = 6 }));
        Assert.False(MerkleVerifier.VerifyConsistency(oldRoot, newRoot, valid with { NewSize = 1 }));
    }
}
