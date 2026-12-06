using System.Security.Cryptography;
using MerkleTree.BLL.Storage;
using Microsoft.Extensions.Logging;

namespace MerkleTree.BLL.Services;

/// <summary>
/// The log as a service: a thread-safe <see cref="MerkleLog"/>, made durable by an <see cref="IEntryStore"/>,
/// whose tree heads are signed with a <see cref="TreeHeadSigner"/>.
/// </summary>
/// <remarks>
/// <para>Every operation runs under one lock. <see cref="MerkleLog"/> is not thread-safe (even reads fill its
/// subtree cache), and appends must be totally ordered anyway, since the root depends on the order of the leaves.</para>
/// <para>With replication, the leader calls <see cref="CreateCommand"/>, the command goes through Raft, and every
/// replica calls <see cref="Apply"/> once it is committed. Without replication, <see cref="Append"/> does both.</para>
/// <para>An entry is written to the store (and flushed to disk) <em>before</em> it is added to the tree, so an
/// acknowledged entry is always on disk, and the tree never holds an entry that the store does not.</para>
/// <para>Sizes passed to the read methods must have been checked against <see cref="TreeSize"/> by the caller.
/// The log only grows, so a size that was valid stays valid.</para>
/// </remarks>
public sealed class MerkleLogService : IDisposable
{
    private readonly Lock _gate = new();
    private readonly MerkleLog _log = new();
    private readonly IEntryStore _store;
    private readonly TreeHeadSigner _signer;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<MerkleLogService> _logger;

    /// <summary>Index of each entry by its client id, to make appends idempotent.</summary>
    private readonly Dictionary<Guid, int> _indexByClientId = [];

    /// <summary>Index of each entry by its leaf hash (hex), to serve inclusion proofs by hash (RFC 9162 style).</summary>
    private readonly Dictionary<string, int> _indexByLeafHash = [];

    /// <summary>The tree heads already signed, by tree size, so that one size always gets the same STH.</summary>
    private readonly Dictionary<long, SignedTreeHead> _treeHeads = [];

    /// <summary>The index of the last replicated command applied (see <see cref="LastAppliedRaftIndex"/>).</summary>
    private long _lastAppliedRaftIndex;

    /// <summary>
    /// Creates the service and rebuilds the tree from the entries in <paramref name="store"/>.
    /// </summary>
    /// <param name="store">Where the entries are persisted.</param>
    /// <param name="signer">The signer of the tree heads. The service owns it and disposes it.</param>
    /// <param name="timeProvider">The clock used to timestamp the entries.</param>
    /// <param name="logger">The logger.</param>
    /// <exception cref="InvalidDataException">The store holds damaged entries.</exception>
    public MerkleLogService(IEntryStore store, TreeHeadSigner signer, TimeProvider timeProvider, ILogger<MerkleLogService> logger)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(logger);

        _store = store;
        _signer = signer;
        _timeProvider = timeProvider;
        _logger = logger;

        foreach (LogEntry stored in store.LoadAll())
        {
            LogEntry replayed = _log.Append(stored.Source, stored.Text, stored.ClientId, stored.ReceivedAt);
            if (replayed.Index != stored.Index)
                throw new InvalidDataException($"Stored entry {stored.Index} was replayed at index {replayed.Index}.");
            Index(replayed);
        }

        _lastAppliedRaftIndex = store.LastRaftIndex;

        if (_log.Count > 0)
            _logger.LogInformation("Rebuilt the Merkle log from storage: {Count} entries, root {Root}",
                _log.Count, Convert.ToHexStringLower(_log.Root()));
    }

    /// <summary>Gets the Ed25519 public key that verifies the tree heads, in raw format (32 bytes).</summary>
    public byte[] PublicKey => _signer.PublicKey.Export(NSec.Cryptography.KeyBlobFormat.RawPublicKey);

    /// <summary>Gets the log id: the SHA-256 of the raw public key.</summary>
    public byte[] LogId => SHA256.HashData(PublicKey);

    /// <summary>Gets the current number of entries.</summary>
    public long TreeSize
    {
        get
        {
            lock (_gate) return _log.Count;
        }
    }

    /// <summary>
    /// Gets the index of the last replicated (Raft) command applied to the tree, or 0 without replication.
    /// Commands up to this index are skipped when they are applied again (replay of the Raft log at startup).
    /// </summary>
    public long LastAppliedRaftIndex
    {
        get
        {
            lock (_gate) return _lastAppliedRaftIndex;
        }
    }

    /// <summary>
    /// Appends an entry, or returns the existing one if an entry with the same <paramref name="clientId"/> exists.
    /// Used without replication: it is <see cref="CreateCommand"/> followed by <see cref="Apply"/>.
    /// </summary>
    /// <param name="source">The system that produced the entry.</param>
    /// <param name="text">The content of the entry.</param>
    /// <param name="clientId">The client's idempotency key (a UUID v7). A new one is generated when it is <see langword="null"/>.</param>
    /// <returns>The stored entry and its leaf hash.</returns>
    public AppendResult Append(string source, string text, Guid? clientId)
    {
        lock (_gate)
        {
            if (clientId is { } id && TryGetByClientIdLocked(id) is { } existing) return existing;
            return ApplyLocked(CreateCommand(source, text, clientId), raftIndex: 0)!;
        }
    }

    /// <summary>
    /// Builds the command of a new append: picks the client id (when the client gave none) and the timestamp.
    /// Called once, by the node that received the request (the leader), before the command is replicated.
    /// </summary>
    /// <param name="source">The system that produced the entry.</param>
    /// <param name="text">The content of the entry.</param>
    /// <param name="clientId">The client's idempotency key. A new UUID v7 is generated when it is <see langword="null"/>.</param>
    public AppendCommand CreateCommand(string source, string text, Guid? clientId)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(text);

        // Truncated to the millisecond: that is what is hashed and stored.
        DateTimeOffset receivedAt = DateTimeOffset.FromUnixTimeMilliseconds(_timeProvider.GetUtcNow().ToUnixTimeMilliseconds());
        return new AppendCommand(clientId ?? Guid.CreateVersion7(), receivedAt, source, text);
    }

    /// <summary>
    /// Applies a command to the tree: stores the entry (fsync) and adds it as the next leaf, unless an entry with the
    /// same client id is already in the log. Deterministic: the same commands, applied in the same order, give the
    /// same tree on every replica.
    /// </summary>
    /// <param name="command">The command to apply.</param>
    /// <param name="raftIndex">
    /// The index of the command in the replicated log, or 0 without replication. A command whose index is not
    /// greater than <see cref="LastAppliedRaftIndex"/> was already applied and is skipped.
    /// </param>
    /// <returns>
    /// The stored entry (or the existing one, with <see cref="AppendResult.Created"/> = <see langword="false"/>), or
    /// <see langword="null"/> when the command was already applied (replay).
    /// </returns>
    public AppendResult? Apply(AppendCommand command, long raftIndex = 0)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentOutOfRangeException.ThrowIfNegative(raftIndex);

        lock (_gate) return ApplyLocked(command, raftIndex);
    }

    /// <summary>Finds the entry appended with this client id.</summary>
    /// <returns>The entry (with <see cref="AppendResult.Created"/> = <see langword="false"/>), or <see langword="null"/>.</returns>
    public AppendResult? FindByClientId(Guid clientId)
    {
        lock (_gate) return TryGetByClientIdLocked(clientId);
    }

    /// <summary>Gets the entry at <paramref name="index"/> and its leaf hash.</summary>
    /// <param name="index">The index of the entry, lower than <see cref="TreeSize"/>.</param>
    public (LogEntry Entry, byte[] LeafHash) GetEntry(long index)
    {
        lock (_gate) return (_log.GetEntry(index.ToIntIndex()), _log.GetLeafHash(index.ToIntIndex()));
    }

    /// <summary>Gets the entries <c>[start, end]</c> (both included, as in RFC 9162 get-entries) with their leaf hashes.</summary>
    /// <param name="start">The first index.</param>
    /// <param name="end">The last index, lower than <see cref="TreeSize"/>.</param>
    public IReadOnlyList<(LogEntry Entry, byte[] LeafHash)> GetEntries(long start, long end)
    {
        lock (_gate)
        {
            var entries = new List<(LogEntry, byte[])>((int)(end - start + 1));
            for (int i = start.ToIntIndex(); i <= end; i++)
                entries.Add((_log.GetEntry(i), _log.GetLeafHash(i)));
            return entries;
        }
    }

    /// <summary>Finds the index of the entry whose leaf hash is <paramref name="leafHash"/>.</summary>
    /// <returns>The index, or <see langword="null"/> if no entry has this leaf hash.</returns>
    public long? FindIndexByLeafHash(byte[] leafHash)
    {
        ArgumentNullException.ThrowIfNull(leafHash);
        lock (_gate) return _indexByLeafHash.TryGetValue(Convert.ToHexString(leafHash), out int index) ? index : null;
    }

    /// <summary>Gets the signed tree head of the current tree.</summary>
    public SignedTreeHead GetLatestTreeHead()
    {
        lock (_gate) return GetTreeHeadLocked(_log.Count);
    }

    /// <summary>Gets the signed tree head of the tree of size <paramref name="treeSize"/>.</summary>
    /// <param name="treeSize">A size between 0 and <see cref="TreeSize"/>.</param>
    public SignedTreeHead GetTreeHead(long treeSize)
    {
        lock (_gate) return GetTreeHeadLocked(treeSize);
    }

    /// <summary>Builds the inclusion proof of the entry <paramref name="index"/> in the tree of size <paramref name="treeSize"/>.</summary>
    public InclusionProof GetInclusionProof(long index, long treeSize)
    {
        lock (_gate) return _log.InclusionProof(index.ToIntIndex(), treeSize.ToIntIndex());
    }

    /// <summary>Builds the consistency proof between the trees of sizes <paramref name="first"/> and <paramref name="second"/>.</summary>
    public ConsistencyProof GetConsistencyProof(long first, long second)
    {
        lock (_gate) return _log.ConsistencyProof(first.ToIntIndex(), second.ToIntIndex());
    }

    /// <summary>Releases the signing key.</summary>
    public void Dispose() => _signer.Dispose();

    /// <summary>Returns the stored STH of this size, or signs one. Must be called under <see cref="_gate"/>.</summary>
    private SignedTreeHead GetTreeHeadLocked(long treeSize)
    {
        if (!_treeHeads.TryGetValue(treeSize, out SignedTreeHead? head))
        {
            head = _signer.Sign(treeSize, _log.Root(treeSize.ToIntIndex()));
            _treeHeads[treeSize] = head;
        }

        return head;
    }

    /// <summary>Applies a command. Must be called under <see cref="_gate"/>.</summary>
    private AppendResult? ApplyLocked(AppendCommand command, long raftIndex)
    {
        if (raftIndex > 0)
        {
            if (raftIndex <= _lastAppliedRaftIndex) return null;
            _lastAppliedRaftIndex = raftIndex;
        }

        // A retry that was replicated twice (e.g. sent again to a new leader) must not create a second leaf.
        // Checked here, at apply time, so that every replica makes the same decision.
        if (TryGetByClientIdLocked(command.ClientId) is { } existing) return existing;

        var entry = new LogEntry(_log.Count, command.ClientId, command.ReceivedAt, command.Source, command.Text);

        // Durable first: if the disk write fails, the tree is unchanged and the client gets an error.
        _store.Append(entry, raftIndex);
        LogEntry appended = _log.Append(command.Source, command.Text, command.ClientId, command.ReceivedAt);
        Index(appended);

        return new AppendResult(appended, _log.GetLeafHash(appended.Index.ToIntIndex()), _log.Count, Created: true);
    }

    /// <summary>Finds an entry by client id. Must be called under <see cref="_gate"/>.</summary>
    private AppendResult? TryGetByClientIdLocked(Guid clientId) =>
        _indexByClientId.TryGetValue(clientId, out int existing)
            ? new AppendResult(_log.GetEntry(existing), _log.GetLeafHash(existing), _log.Count, Created: false)
            : null;

    /// <summary>Adds an appended entry to the lookup tables. Must be called under <see cref="_gate"/> (or from the constructor).</summary>
    private void Index(LogEntry entry)
    {
        int index = entry.Index.ToIntIndex();
        _indexByClientId.TryAdd(entry.ClientId, index);
        _indexByLeafHash[Convert.ToHexString(_log.GetLeafHash(index))] = index;
    }
}

/// <summary>Conversions between the <see langword="long"/> sizes of the API and the <see langword="int"/> sizes of <see cref="MerkleLog"/>.</summary>
internal static class SizeExtensions
{
    /// <summary>Converts a size or index to <see langword="int"/>, throwing if it does not fit.</summary>
    public static int ToIntIndex(this long value) => checked((int)value);
}
