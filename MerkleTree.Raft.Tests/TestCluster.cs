using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using MerkleTree.BLL.Services;
using MerkleTree.BLL.Storage;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace MerkleTree.Raft.Tests;

/// <summary>
/// A cluster of Raft replicas running in the test process, on localhost, each with its own data directory
/// (entries file + Raft WAL), like the pods of the StatefulSet with their volumes.
/// </summary>
internal sealed class TestCluster : IAsyncDisposable
{
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private readonly byte[] _signingKey = RandomNumberGenerator.GetBytes(TreeHeadSigner.PrivateKeySize);
    private readonly string _root = Directory.CreateTempSubdirectory("merkle-raft-tests-").FullName;
    private readonly int[] _ports;
    private readonly TestNode?[] _nodes;

    private readonly string _host;

    /// <param name="size">The number of replicas.</param>
    /// <param name="host">The host name of the members: an IP, or a DNS name as in Kubernetes.</param>
    public TestCluster(int size, string host = "127.0.0.1")
    {
        _host = host;
        _ports = Enumerable.Range(0, size).Select(_ => FreePort()).ToArray();
        _nodes = new TestNode?[size];
    }

    public IReadOnlyList<string> Members => _ports.Select(p => $"{_host}:{p}").ToList();

    public int Size => _ports.Length;

    public TestNode Node(int i) => _nodes[i] ?? throw new InvalidOperationException($"Node {i} is stopped.");

    public IEnumerable<TestNode> Running => _nodes.OfType<TestNode>();

    public async Task StartAllAsync()
    {
        await Task.WhenAll(Enumerable.Range(0, Size).Select(StartAsync));
    }

    /// <summary>Starts (or restarts) node <paramref name="i"/> with its data directory, kept between restarts.</summary>
    public async Task StartAsync(int i)
    {
        if (_nodes[i] is not null) throw new InvalidOperationException($"Node {i} is already running.");

        string dataDir = Path.Combine(_root, $"node-{i}");
        var store = new FileEntryStore(dataDir, NullLogger<FileEntryStore>.Instance);
        var log = new MerkleLogService(store, new TreeHeadSigner((byte[])_signingKey.Clone()), TimeProvider.System,
            NullLogger<MerkleLogService>.Instance);

        var options = new RaftOptions
        {
            Enabled = true,
            ListenAddress = "127.0.0.1",
            Port = _ports[i],
            PublicEndPoint = Members[i],
            Members = [.. Members],
            ApiUrl = $"http://node-{i}.test:8080",
            WalDir = Path.Combine(dataDir, "raft"),
            LowerElectionTimeout = 300,
            UpperElectionTimeout = 600,
            ReplicationTimeout = TimeSpan.FromSeconds(3),
        };

        var node = new RaftNode(options, log, NullLoggerFactory.Instance);
        await node.StartAsync(CancellationToken.None);
        _nodes[i] = new TestNode(i, node, log, new RaftLogWriter(node, log), store.FilePath);
    }

    /// <summary>Stops node <paramref name="i"/> as a crash would (its data directory stays).</summary>
    public async Task StopAsync(int i)
    {
        TestNode node = Node(i);
        _nodes[i] = null;
        await node.DisposeAsync();
    }

    /// <summary>Waits until the running nodes agree on one leader, and returns it.</summary>
    public async Task<TestNode> WaitForLeaderAsync()
    {
        TestNode? leader = null;
        await WaitUntilAsync(() =>
        {
            var leaders = Running.Where(n => n.Raft.IsLeader).ToList();
            leader = leaders.Count == 1 && Running.All(n => n.Raft.HasLeader) ? leaders[0] : null;
            return leader is not null;
        }, "a leader is elected");
        return leader!;
    }

    /// <summary>
    /// Appends through the current leader, as a well-behaved client does: on a 503 (leader change, e.g. when the
    /// machine running the tests is busy), it retries with the same client id, so the entry is never duplicated.
    /// </summary>
    public async Task<AppendResult> AppendAsync(string text, Guid? clientId = null)
    {
        Guid id = clientId ?? Guid.CreateVersion7();
        using var timeout = new CancellationTokenSource(Patience);
        while (true)
        {
            TestNode leader = await WaitForLeaderAsync();
            try
            {
                return await leader.Writer.AppendAsync("shop", text, id);
            }
            catch (Exception e) when (e is LogUnavailableException or NotLeaderException && !timeout.IsCancellationRequested)
            {
                await Task.Delay(100);
            }
        }
    }

    /// <summary>Waits until every running node has applied <paramref name="size"/> entries, and checks that their roots are equal.</summary>
    public async Task WaitForConvergenceAsync(long size)
    {
        await WaitUntilAsync(() => Running.All(n => n.Log.TreeSize == size), $"every running node has {size} entries");
        var roots = Running.Select(n => Convert.ToHexString(n.Log.GetTreeHead(size).RootHash)).Distinct().ToList();
        Assert.Single(roots);
    }

    public static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        using var timeout = new CancellationTokenSource(Patience);
        while (!condition())
        {
            if (timeout.IsCancellationRequested) throw new TimeoutException($"Timed out waiting until {what}.");
            await Task.Delay(50);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (TestNode node in Running) await node.DisposeAsync();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }
}

/// <summary>One running replica.</summary>
internal sealed record TestNode(int Id, RaftNode Raft, MerkleLogService Log, RaftLogWriter Writer, string EntriesFile) : IAsyncDisposable
{
    public async ValueTask DisposeAsync()
    {
        await Raft.StopAsync(CancellationToken.None);
        await Raft.DisposeAsync();
        Log.Dispose();
    }
}
