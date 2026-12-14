using System.Security.Cryptography;
using MerkleTree.Auditor.Auditing;

namespace MerkleTree.Auditor.Tests;

public sealed class MerkleFrontierTests
{
    [Fact]
    public void Root_MatchesTheRecursiveDefinition_ForEverySize()
    {
        var leaves = new List<byte[]>();
        var frontier = new MerkleFrontier();
        Assert.Equal(SHA256.HashData([]), frontier.Root());

        for (int n = 1; n <= 300; n++)
        {
            byte[] leaf = MerkleHasher.LeafHash($"entry {n}");
            leaves.Add(leaf);
            frontier.Add(leaf);

            Assert.Equal(n, frontier.Count);
            Assert.Equal(MerkleHasher.SubtreeHash(leaves, 0, n), frontier.Root());
        }
    }
}
