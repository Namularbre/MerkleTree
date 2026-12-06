namespace MerkleTree.BLL.Services;

/// <summary>
/// Appends entries to the log: directly on a single node (<see cref="LocalLogWriter"/>), or through the
/// consensus of the replicas (the Raft writer of <c>MerkleTree.Raft</c>).
/// </summary>
public interface ILogWriter
{
    /// <summary>
    /// Appends an entry, or returns the existing one if an entry with the same <paramref name="clientId"/> exists.
    /// When the task completes, the entry is durable (on a majority of replicas with replication).
    /// </summary>
    /// <param name="source">The system that produced the entry.</param>
    /// <param name="text">The content of the entry.</param>
    /// <param name="clientId">The client's idempotency key. A new one is generated when it is <see langword="null"/>.</param>
    /// <param name="cancellationToken">Cancels the wait (the entry may still be committed later: retry with the same client id).</param>
    /// <exception cref="NotLeaderException">This replica is not the leader: the request must be sent to the leader.</exception>
    /// <exception cref="LogUnavailableException">No quorum or no leader for now: the client should retry later.</exception>
    Task<AppendResult> AppendAsync(string source, string text, Guid? clientId, CancellationToken cancellationToken = default);
}

/// <summary>Writes directly to the local <see cref="MerkleLogService"/> (a single node, no replication).</summary>
/// <param name="log">The log.</param>
public sealed class LocalLogWriter(MerkleLogService log) : ILogWriter
{
    /// <inheritdoc />
    public Task<AppendResult> AppendAsync(string source, string text, Guid? clientId, CancellationToken cancellationToken = default) =>
        Task.FromResult(log.Append(source, text, clientId));
}

/// <summary>Thrown by a replica that is not the leader, so that the write can be forwarded to the leader.</summary>
/// <param name="leaderApiUrl">The base URL of the leader's HTTP API.</param>
public sealed class NotLeaderException(Uri leaderApiUrl)
    : Exception($"This replica is not the leader. The leader is {leaderApiUrl}.")
{
    /// <summary>Gets the base URL of the leader's HTTP API (for example <c>http://merkle-log-0.merkle-log:8080/</c>).</summary>
    public Uri LeaderApiUrl { get; } = leaderApiUrl;
}

/// <summary>
/// Thrown when the log cannot accept writes for now: no leader is elected, or no majority of replicas answers.
/// The client should retry later, with the same client id.
/// </summary>
public sealed class LogUnavailableException(string message, Exception? innerException = null) : Exception(message, innerException);
