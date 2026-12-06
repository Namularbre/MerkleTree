using DotNext.Net.Cluster.Consensus.Raft;
using MerkleTree.BLL.Services;
using NotLeaderException = MerkleTree.BLL.Services.NotLeaderException;

namespace MerkleTree.Raft;

/// <summary>
/// Appends entries through Raft: the leader builds the command, replicates it, and answers once a majority has it on
/// disk and the local tree has applied it. A follower refuses with <see cref="NotLeaderException"/>, so that the API
/// forwards the request to the leader.
/// </summary>
/// <param name="node">The local Raft node.</param>
/// <param name="log">The local Merkle log.</param>
public sealed class RaftLogWriter(RaftNode node, MerkleLogService log) : ILogWriter
{
    /// <inheritdoc />
    public async Task<AppendResult> AppendAsync(string source, string text, Guid? clientId, CancellationToken cancellationToken = default)
    {
        IRaftCluster cluster = node.Cluster;
        CancellationToken leadership = cluster.LeadershipToken;
        if (leadership.IsCancellationRequested)
        {
            Uri? leader = await node.GetLeaderApiUrlAsync(cancellationToken);
            if (leader is null || !node.HasLeader)
                throw new LogUnavailableException("No leader is elected for now (election in progress, or no majority of replicas up).");
            throw new NotLeaderException(leader);
        }

        // Fast path for a retry of an entry that is already committed. A retry that races with the first attempt is
        // caught at apply time instead, the same way on every replica.
        if (clientId is { } id && log.FindByClientId(id) is { } existing) return existing;

        AppendCommand command = log.CreateCommand(source, text, clientId);
        var applied = new TaskCompletionSource<AppendResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, leadership);
        timeout.CancelAfter(node.Options.ReplicationTimeout);
        try
        {
            // Returns once a majority has the entry (it is committed); the state machine then applies it locally
            // and completes `applied` with the index and leaf hash.
            await cluster.ReplicateAsync(AppendCommandSerializer.Serialize(command), applied, timeout.Token);
            return await applied.Task.WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LogUnavailableException(
                "The entry was not confirmed by a majority of replicas in time (leader change or no quorum). "
                + $"It may still be committed: retry with the same client_id ({command.ClientId}).", e);
        }
        catch (LeaderOperationException e)
        {
            // Lost the leadership between the check above and the replication.
            throw new LogUnavailableException($"This replica stopped being the leader. Retry with the same client_id ({command.ClientId}).", e);
        }
    }
}
