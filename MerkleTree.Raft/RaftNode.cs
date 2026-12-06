using System.Net;
using DotNext.Net.Cluster;
using DotNext.Net.Cluster.Consensus.Raft;
using DotNext.Net.Cluster.Consensus.Raft.Membership;
using DotNext.Net.Cluster.Consensus.Raft.StateMachine;
using MerkleTree.BLL.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace MerkleTree.Raft;

/// <summary>
/// The Raft node of a replica: its write-ahead log (persistent, flushed on commit), its state machine (the Merkle log),
/// and its membership in the cluster, over TCP. Started and stopped with the host.
/// </summary>
/// <remarks>
/// The members are a fixed list given in the configuration (no cold start, no dynamic membership): every replica
/// starts with the same list and they elect a leader among themselves.
/// </remarks>
public sealed class RaftNode : IHostedService, IReplicationStatus, IAsyncDisposable
{
    private readonly RaftOptions _options;
    private readonly MerkleLogService _log;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<RaftNode> _logger;

    private WriteAheadLog? _wal;
    private RaftCluster? _cluster;
    private InMemoryClusterConfigurationStorage<EndPoint>? _membership;

    /// <summary>Creates a node. Nothing runs until <see cref="StartAsync"/>.</summary>
    /// <param name="options">The settings, already including the WAL directory.</param>
    /// <param name="log">The local Merkle log, already rebuilt from its entries file.</param>
    /// <param name="loggerFactory">The logger factory.</param>
    /// <exception cref="InvalidOperationException">The settings are not valid.</exception>
    public RaftNode(RaftOptions options, MerkleLogService log, ILoggerFactory loggerFactory)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(log);
        ArgumentNullException.ThrowIfNull(loggerFactory);

        options.Validate();
        _options = options;
        _log = log;
        _loggerFactory = loggerFactory;
        _logger = loggerFactory.CreateLogger<RaftNode>();
        PublicEndPoint = RaftOptions.ParseEndPoint(options.PublicEndPoint!);
    }

    /// <summary>Gets this node's address in the cluster.</summary>
    public EndPoint PublicEndPoint { get; }

    /// <summary>Gets the Raft cluster as seen from this node.</summary>
    /// <exception cref="InvalidOperationException">The node is not started.</exception>
    public IRaftCluster Cluster => _cluster ?? throw new InvalidOperationException("The Raft node is not started.");

    /// <summary>Gets whether this node is the leader right now.</summary>
    public bool IsLeader => _cluster is { } cluster && !cluster.LeadershipToken.IsCancellationRequested;

    /// <summary>Gets whether a leader is known: writes can be accepted (by this node or by forwarding to the leader).</summary>
    public bool HasLeader => _cluster is { Readiness.IsCompletedSuccessfully: true, Leader: not null };

    /// <inheritdoc />
    /// <remarks>
    /// Ready once the node has replayed its log and joined the cluster, even without a leader: a replica cut off from
    /// the majority still serves reads and proofs of what was committed (degraded, read-only mode); its writes get a 503.
    /// </remarks>
    public bool IsReady => _cluster is { Readiness.IsCompletedSuccessfully: true };

    /// <summary>Gets the replication settings.</summary>
    internal RaftOptions Options => _options;

    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (_cluster is not null) throw new InvalidOperationException("The Raft node is already started.");

        Directory.CreateDirectory(_options.WalDir!);
        var stateMachine = new MerkleStateMachine(_log, _loggerFactory.CreateLogger<MerkleStateMachine>());

        // DotNext 6 always flushes on commit: an entry is on this node's disk before the node acknowledges it to the
        // leader, so a majority that has acknowledged an entry has it on disk (R6), even after a power cut.
        _wal = new WriteAheadLog(new WriteAheadLog.Options { Location = _options.WalDir! }, stateMachine);

        var listen = new IPEndPoint(IPAddress.Parse(_options.ListenAddress), _options.Port);
        var configuration = new RaftCluster.TcpConfiguration(listen)
        {
            PublicEndPoint = PublicEndPoint,
            ConfigurationStorage = null, // null: DotNext creates an in-memory storage, filled below
            ColdStart = false,
            LowerElectionTimeout = _options.LowerElectionTimeout,
            UpperElectionTimeout = _options.UpperElectionTimeout,
            RequestTimeout = TimeSpan.FromMilliseconds(_options.LowerElectionTimeout),
            LoggerFactory = _loggerFactory,
        };
        configuration.Metadata[RaftOptions.ApiUrlMetadataKey] = _options.ApiUrl!;

        // The fixed list of members, the same on every node.
        _membership = (InMemoryClusterConfigurationStorage<EndPoint>)configuration.ConfigurationStorage!;
        InMemoryClusterConfigurationStorage<EndPoint>.Builder members = _membership.CreateInitialConfigurationBuilder();
        foreach (string member in _options.Members) members.Add(RaftOptions.ParseEndPoint(member));
        members.Build();

        _cluster = new RaftCluster(configuration) { AuditTrail = _wal };
        _cluster.LeaderChanged += OnLeaderChanged;

        // Replays the committed entries that the entries file does not have yet, then joins the cluster.
        await _cluster.StartAsync(cancellationToken);
        _logger.LogInformation("Raft node {Node} started with members {Members}, {Size} entries applied (raft index {RaftIndex})",
            _options.PublicEndPoint, string.Join(", ", _options.Members), _log.TreeSize, _log.LastAppliedRaftIndex);
    }

    /// <inheritdoc />
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_cluster is null) return;
        _cluster.LeaderChanged -= OnLeaderChanged;
        await _cluster.StopAsync(cancellationToken);
    }

    /// <summary>Gets the base URL of the leader's HTTP API, or <see langword="null"/> when no leader is known.</summary>
    public async Task<Uri?> GetLeaderApiUrlAsync(CancellationToken cancellationToken)
    {
        if (_cluster?.Leader is not { } leader) return null;
        if (!leader.IsRemote) return new Uri(_options.ApiUrl!);

        try
        {
            IReadOnlyDictionary<string, string> metadata = await leader.GetMetadataAsync(false, cancellationToken);
            return metadata.TryGetValue(RaftOptions.ApiUrlMetadataKey, out string? url) ? new Uri(url) : null;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _logger.LogWarning(e, "Cannot read the API URL of the leader {Leader}", leader.EndPoint);
            return null;
        }
    }

    /// <inheritdoc />
    public ReplicationSnapshot GetSnapshot()
    {
        RaftCluster? cluster = _cluster;
        WriteAheadLog? wal = _wal;
        if (cluster is null || wal is null)
            return new ReplicationSnapshot("raft", "stopped", _options.PublicEndPoint, null, 0, 0, 0, []);

        IClusterMember? leader = cluster.Leader;
        string role = IsLeader ? "leader" : leader is not null ? "follower" : "candidate";
        var members = cluster.Members
            .Select(m => new ReplicationMember(
                Format(m.EndPoint),
                m.Status switch
                {
                    ClusterMemberStatus.Available => "available",
                    ClusterMemberStatus.Unavailable => "unavailable",
                    _ => "unknown",
                },
                m.IsLeader,
                !m.IsRemote))
            .OrderBy(m => m.Address, StringComparer.Ordinal)
            .ToList();

        return new ReplicationSnapshot(
            "raft",
            role,
            _options.PublicEndPoint,
            leader is null ? null : Format(leader.EndPoint),
            ((IPersistentState)wal).Term,
            wal.LastCommittedEntryIndex,
            wal.LastAppliedIndex,
            members);
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (_cluster is not null)
        {
            _cluster.LeaderChanged -= OnLeaderChanged;
            await _cluster.DisposeAsync();
        }

        if (_wal is not null) await _wal.DisposeAsync();
    }

    private void OnLeaderChanged(ICluster cluster, IClusterMember? leader) =>
        _logger.LogInformation("Raft node {Node}: leader is now {Leader}", _options.PublicEndPoint,
            leader is null ? "(none, election in progress)" : Format(leader.EndPoint));

    private static string Format(EndPoint endPoint) => endPoint switch
    {
        DnsEndPoint dns => $"{dns.Host}:{dns.Port}",
        _ => endPoint.ToString() ?? "?",
    };
}
