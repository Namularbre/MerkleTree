using System.Net;

namespace MerkleTree.Raft;

/// <summary>
/// Settings of the replication, bound from the <c>Raft</c> configuration section
/// (environment variables: <c>Raft__Enabled</c>, <c>Raft__PublicEndPoint</c>, <c>Raft__Members__0</c>, ...).
/// </summary>
/// <remarks>
/// The members are a fixed list: every replica gets the same list, including itself. With Kubernetes, the
/// StatefulSet gives each pod a stable name (<c>merkle-log-0.merkle-log</c>, ...), so the list never changes.
/// </remarks>
public sealed class RaftOptions
{
    /// <summary>Name of the configuration section.</summary>
    public const string SectionName = "Raft";

    /// <summary>Metadata key under which each node publishes the base URL of its HTTP API.</summary>
    public const string ApiUrlMetadataKey = "api";

    /// <summary>
    /// Whether the log is replicated with Raft. When <see langword="false"/> (the default), the node is standalone:
    /// it writes directly to its own log.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>The address on which the Raft transport (TCP) listens. Defaults to every interface.</summary>
    public string ListenAddress { get; set; } = "0.0.0.0";

    /// <summary>The TCP port of the Raft transport. Defaults to 3262.</summary>
    public int Port { get; set; } = 3262;

    /// <summary>
    /// The address of this node as the other members know it, <c>host:port</c> (for example
    /// <c>merkle-log-0.merkle-log:3262</c>). Must be one of <see cref="Members"/>, written the same way.
    /// </summary>
    public string? PublicEndPoint { get; set; }

    /// <summary>The addresses (<c>host:port</c>) of all the members of the cluster, this node included.</summary>
    public List<string> Members { get; set; } = [];

    /// <summary>
    /// The base URL of this node's HTTP API as the other members can reach it (for example
    /// <c>http://merkle-log-0.merkle-log:8080</c>). Followers forward the writes to the leader's URL.
    /// </summary>
    public string? ApiUrl { get; set; }

    /// <summary>
    /// Directory of the Raft write-ahead log. Defaults to <c>raft</c> under <c>MerkleLog:DataDir</c>.
    /// It must be on the same persistent volume as the entries.
    /// </summary>
    public string? WalDir { get; set; }

    /// <summary>Lower bound of the election timeout, in milliseconds.</summary>
    public int LowerElectionTimeout { get; set; } = 300;

    /// <summary>Upper bound of the election timeout, in milliseconds.</summary>
    public int UpperElectionTimeout { get; set; } = 600;

    /// <summary>How long a write waits for a majority before the client gets a 503 (it can then retry).</summary>
    public TimeSpan ReplicationTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Parses a <c>host:port</c> address: an <see cref="IPEndPoint"/> for an IP, a <see cref="DnsEndPoint"/> otherwise.</summary>
    /// <exception cref="FormatException">The address is not <c>host:port</c>.</exception>
    public static EndPoint ParseEndPoint(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        value = value.Trim();

        int colon = value.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(value.AsSpan(colon + 1), out int port) || port is <= 0 or > 65535)
            throw new FormatException($"'{value}' is not a host:port address.");

        string host = value[..colon].Trim('[', ']');
        return IPAddress.TryParse(host, out IPAddress? ip)
            ? new IPEndPoint(ip, port)
            : new DnsEndPoint(host.ToLowerInvariant(), port);
    }

    /// <summary>Checks the settings of an enabled cluster.</summary>
    /// <exception cref="InvalidOperationException">A setting is missing or wrong.</exception>
    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(PublicEndPoint))
            throw new InvalidOperationException("Raft:PublicEndPoint is missing (this node's host:port, e.g. merkle-log-0.merkle-log:3262).");
        if (Members.Count == 0)
            throw new InvalidOperationException("Raft:Members is empty (the host:port of every member, this node included).");
        if (string.IsNullOrWhiteSpace(ApiUrl) || !Uri.TryCreate(ApiUrl, UriKind.Absolute, out _))
            throw new InvalidOperationException("Raft:ApiUrl is missing or not an absolute URL (e.g. http://merkle-log-0.merkle-log:8080).");
        if (string.IsNullOrWhiteSpace(WalDir))
            throw new InvalidOperationException("Raft:WalDir (or MerkleLog:DataDir) is missing: the Raft log must be persistent.");
        if (LowerElectionTimeout <= 0 || UpperElectionTimeout <= LowerElectionTimeout)
            throw new InvalidOperationException("Raft election timeouts must satisfy 0 < LowerElectionTimeout < UpperElectionTimeout.");

        EndPoint self = ParseEndPoint(PublicEndPoint);
        if (!Members.Select(ParseEndPoint).Contains(self))
            throw new InvalidOperationException($"Raft:PublicEndPoint ({PublicEndPoint}) is not in Raft:Members.");
    }
}
