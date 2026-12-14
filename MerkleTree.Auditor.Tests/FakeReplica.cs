using System.Security.Cryptography;
using MerkleTree.Auditor.Client;

namespace MerkleTree.Auditor.Tests;

/// <summary>
/// An in-memory replica of the log, built on the real <see cref="MerkleLog"/> and <see cref="TreeHeadSigner"/>,
/// with knobs to simulate failures and attacks.
/// </summary>
internal sealed class FakeReplica : ILogClient, IDisposable
{
    private TreeHeadSigner _signer;
    private MerkleLog _log = new();

    public FakeReplica(string name, byte[] signingKey)
    {
        Name = name;
        _signer = new TreeHeadSigner((byte[])signingKey.Clone());
    }

    public string Name { get; }

    public List<LogEntry> Entries { get; } = [];

    /// <summary>Every call fails as if the replica were down or partitioned.</summary>
    public bool Down { get; set; }

    /// <summary>Changes an entry as it is served (the stored tree is untouched).</summary>
    public Func<RemoteEntry, RemoteEntry>? ServeEntry { get; set; }

    public byte[] PublicKey => _signer.PublicKey.Export(NSec.Cryptography.KeyBlobFormat.RawPublicKey);

    public void Dispose() => _signer.Dispose();

    /// <summary>Replaces the content of the replica (what a Raft follower or an attacker with disk access would do), and rebuilds the tree.</summary>
    public void SetEntries(IEnumerable<LogEntry> entries)
    {
        List<LogEntry> copy = [.. entries];
        Entries.Clear();
        Entries.AddRange(copy);
        _log = new MerkleLog();
        foreach (LogEntry e in Entries) _log.Append(e.Source, e.Text, e.ClientId, e.ReceivedAt);
    }

    /// <summary>The attacker also stole (or replaced) the signing key.</summary>
    public void ReplaceSigningKey(byte[] key)
    {
        _signer.Dispose();
        _signer = new TreeHeadSigner((byte[])key.Clone());
    }

    public Task<byte[]> GetPublicKeyAsync(CancellationToken cancellationToken)
    {
        ThrowIfDown();
        return Task.FromResult(PublicKey);
    }

    public Task<SignedTreeHead> GetLatestTreeHeadAsync(CancellationToken cancellationToken)
    {
        ThrowIfDown();
        return Task.FromResult(_signer.Sign(_log.Count, _log.Root()));
    }

    public Task<ConsistencyProof> GetConsistencyProofAsync(long first, long second, CancellationToken cancellationToken)
    {
        ThrowIfDown();
        if (second > _log.Count) throw new LogProtocolException($"{Name}: second > size");
        return Task.FromResult(_log.ConsistencyProof((int)first, (int)second));
    }

    public Task<InclusionProof> GetInclusionProofAsync(long index, long treeSize, CancellationToken cancellationToken)
    {
        ThrowIfDown();
        return Task.FromResult(_log.InclusionProof((int)index, (int)treeSize));
    }

    public Task<RemoteEntry> GetEntryAsync(long index, CancellationToken cancellationToken)
    {
        ThrowIfDown();
        return Task.FromResult(Serve((int)index));
    }

    /// <summary>Entries served by <see cref="GetEntriesAsync"/> so far (what a full audit downloads).</summary>
    public long EntriesServed { get; private set; }

    public Task<IReadOnlyList<RemoteEntry>> GetEntriesAsync(long start, long end, CancellationToken cancellationToken)
    {
        ThrowIfDown();
        // Pages of 3, to exercise paging.
        long last = Math.Min(Math.Min(end, _log.Count - 1), start + 2);
        IReadOnlyList<RemoteEntry> page = [.. Enumerable.Range((int)start, (int)(last - start + 1)).Select(Serve)];
        EntriesServed += page.Count;
        return Task.FromResult(page);
    }

    private RemoteEntry Serve(int index)
    {
        var entry = new RemoteEntry(_log.GetEntry(index), _log.GetLeafHash(index));
        return ServeEntry is null ? entry : ServeEntry(entry);
    }

    private void ThrowIfDown()
    {
        if (Down) throw new LogUnreachableException($"{Name}: connection refused");
    }
}

/// <summary>A replicated log: the same entries go to every replica, like Raft does.</summary>
internal sealed class FakeCluster : IDisposable
{
    public static readonly DateTimeOffset T0 = new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);

    public FakeCluster(int replicas = 3)
    {
        Replicas = Enumerable.Range(0, replicas).Select(i => new FakeReplica($"http://replica-{i}", SigningKey)).ToList();
    }

    public byte[] SigningKey { get; } = RandomNumberGenerator.GetBytes(TreeHeadSigner.PrivateKeySize);

    public List<LogEntry> Entries { get; } = [];

    public List<FakeReplica> Replicas { get; }

    public FakeReplica this[int i] => Replicas[i];

    public static LogEntry Entry(long index, string text) =>
        new(index, Guid.CreateVersion7(), T0.AddSeconds(index), "web-1/MyShop.Web", text);

    /// <summary>Appends entries and replicates them to the given replicas (all by default).</summary>
    public void Append(int count, params int[] to)
    {
        for (int i = 0; i < count; i++) Entries.Add(Entry(Entries.Count, $"GET /catalog 200 #{Entries.Count}"));
        foreach (int r in to.Length == 0 ? Enumerable.Range(0, Replicas.Count) : to)
            Replicas[r].SetEntries(Entries);
    }

    public void Dispose()
    {
        foreach (FakeReplica r in Replicas) r.Dispose();
    }
}
