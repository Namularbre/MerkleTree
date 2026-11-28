using MerkleTree.BLL.Services;

namespace MerkleTree.Api.Tests;

public class MerkleLogServiceTests
{
    [Fact]
    public void Append_AssignsSequentialIndicesAndGrowsTheTree()
    {
        using MerkleLogService log = TestLog.Create();

        AppendResult first = log.Append("s", "a", null);
        AppendResult second = log.Append("s", "b", null);

        Assert.Equal(0, first.Entry.Index);
        Assert.Equal(1, second.Entry.Index);
        Assert.Equal(2, second.TreeSize);
        Assert.Equal(2, log.TreeSize);
        Assert.True(first.Created);
    }

    [Fact]
    public void Append_SameClientId_IsIdempotent()
    {
        using MerkleLogService log = TestLog.Create();
        Guid clientId = Guid.CreateVersion7();

        AppendResult first = log.Append("s", "a", clientId);
        AppendResult retry = log.Append("s", "a", clientId);

        Assert.False(retry.Created);
        Assert.Equal(first.Entry, retry.Entry);
        Assert.Equal(first.LeafHash, retry.LeafHash);
        Assert.Equal(1, log.TreeSize);
    }

    [Fact]
    public void Append_LeafHashIsTheHashOfTheEntry()
    {
        using MerkleLogService log = TestLog.Create();

        AppendResult result = log.Append("s", "a", null);

        Assert.Equal(MerkleHasher.LeafHash(result.Entry.ToCanonicalBytes()), result.LeafHash);
        Assert.Equal(0, log.FindIndexByLeafHash(result.LeafHash));
    }

    [Fact]
    public void TreeHeads_AreSignedAndStableForOneSize()
    {
        using MerkleLogService log = TestLog.Create();
        log.Append("s", "a", null);

        SignedTreeHead head = log.GetLatestTreeHead();
        log.Append("s", "b", null);

        Assert.True(TreeHeadSigner.Verify(NSec.Cryptography.PublicKey.Import(
            NSec.Cryptography.SignatureAlgorithm.Ed25519, log.PublicKey, NSec.Cryptography.KeyBlobFormat.RawPublicKey), head));
        Assert.Same(head, log.GetTreeHead(1));
        Assert.Equal(2, log.GetLatestTreeHead().TreeSize);
    }

    [Fact]
    public void ConcurrentAppends_AreAllStoredOnce()
    {
        using MerkleLogService log = TestLog.Create();

        Parallel.For(0, 500, i => log.Append("s", $"entry {i}", null));

        Assert.Equal(500, log.TreeSize);
        var texts = log.GetEntries(0, 499).Select(e => e.Entry.Text).ToHashSet();
        Assert.Equal(500, texts.Count);
    }

    // ---------- persistence ----------

    [Fact]
    public void FileStore_RestartRebuildsTheSameTree()
    {
        using var dir = new TestLog.TempDir();
        SignedTreeHead before;
        Guid clientId = Guid.CreateVersion7();

        using (MerkleLogService log = TestLog.Create(TestLog.FileStore(dir.Path)))
        {
            log.Append("web-1", "first", clientId);
            log.Append("web-2", "second\nwith a newline", null);
            before = log.GetLatestTreeHead();
        }

        using MerkleLogService restarted = TestLog.Create(TestLog.FileStore(dir.Path));

        Assert.Equal(2, restarted.TreeSize);
        Assert.Equal(before.RootHash, restarted.GetLatestTreeHead().RootHash);
        Assert.Equal("second\nwith a newline", restarted.GetEntry(1).Entry.Text);
        // The idempotency keys survive the restart too.
        Assert.False(restarted.Append("web-1", "first", clientId).Created);
    }

    [Fact]
    public void FileStore_TornLastLineIsDroppedAndTheLogKeepsWorking()
    {
        using var dir = new TestLog.TempDir();
        using (MerkleLogService log = TestLog.Create(TestLog.FileStore(dir.Path)))
            log.Append("s", "acknowledged", null);

        File.AppendAllText(dir.EntriesFile, "{\"index\":1,\"client_id\":\"0199");

        using (MerkleLogService restarted = TestLog.Create(TestLog.FileStore(dir.Path)))
        {
            Assert.Equal(1, restarted.TreeSize);
            restarted.Append("s", "after the crash", null);
        }

        using MerkleLogService again = TestLog.Create(TestLog.FileStore(dir.Path));
        Assert.Equal(2, again.TreeSize);
        Assert.Equal("after the crash", again.GetEntry(1).Entry.Text);
    }

    [Fact]
    public void FileStore_CorruptedLineStopsTheStartup()
    {
        using var dir = new TestLog.TempDir();
        using (MerkleLogService log = TestLog.Create(TestLog.FileStore(dir.Path)))
        {
            log.Append("s", "a", null);
            log.Append("s", "b", null);
        }

        string[] lines = File.ReadAllLines(dir.EntriesFile);
        lines[0] = "garbage";
        File.WriteAllLines(dir.EntriesFile, lines);

        Assert.Throws<InvalidDataException>(() => TestLog.Create(TestLog.FileStore(dir.Path)));
    }

    [Fact]
    public void FileStore_TamperedEntry_IsDetectedByAConsistencyProof()
    {
        using var dir = new TestLog.TempDir();
        SignedTreeHead published;
        using (MerkleLogService log = TestLog.Create(TestLog.FileStore(dir.Path)))
        {
            for (int i = 0; i < 5; i++) log.Append("s", $"entry {i}", null);
            published = log.GetLatestTreeHead();
            log.Append("s", "entry 5", null);
        }

        // An attacker with disk access rewrites entry 2, keeping the file valid.
        string content = File.ReadAllText(dir.EntriesFile).Replace("entry 2", "entry X");
        File.WriteAllText(dir.EntriesFile, content);

        using MerkleLogService tampered = TestLog.Create(TestLog.FileStore(dir.Path));
        ConsistencyProof proof = tampered.GetConsistencyProof(published.TreeSize, tampered.TreeSize);

        Assert.False(MerkleVerifier.VerifyConsistency(published.RootHash, tampered.GetLatestTreeHead().RootHash, proof));
    }
}
