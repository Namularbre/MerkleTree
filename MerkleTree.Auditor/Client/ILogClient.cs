namespace MerkleTree.Auditor.Client;

/// <summary>An entry as served by a replica, with the leaf hash the replica claims for it.</summary>
public sealed record RemoteEntry(LogEntry Entry, byte[] LeafHash);

/// <summary>
/// The read API of one log replica (RFC 9162 section 5 style). Everything it returns is untrusted: the auditor checks
/// it with the public key and the verification algorithms.
/// </summary>
public interface ILogClient
{
    /// <summary>Name of the replica in reports and alerts (its base URL).</summary>
    string Name { get; }

    Task<byte[]> GetPublicKeyAsync(CancellationToken cancellationToken);

    Task<SignedTreeHead> GetLatestTreeHeadAsync(CancellationToken cancellationToken);

    Task<ConsistencyProof> GetConsistencyProofAsync(long first, long second, CancellationToken cancellationToken);

    Task<InclusionProof> GetInclusionProofAsync(long index, long treeSize, CancellationToken cancellationToken);

    Task<RemoteEntry> GetEntryAsync(long index, CancellationToken cancellationToken);

    /// <summary>Entries [start, end], both included. A replica may return fewer than asked (one page).</summary>
    Task<IReadOnlyList<RemoteEntry>> GetEntriesAsync(long start, long end, CancellationToken cancellationToken);
}

/// <summary>The replica cannot be reached right now (network error, timeout, 5xx). Not a sign of tampering.</summary>
public sealed class LogUnreachableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The replica answered, but not as the protocol requires (4xx on a valid request, malformed body).</summary>
public sealed class LogProtocolException(string message, Exception? inner = null) : Exception(message, inner);
