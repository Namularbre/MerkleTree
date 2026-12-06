using System.Buffers;
using DotNext.Net.Cluster.Consensus.Raft.StateMachine;
using RaftLogEntry = DotNext.Net.Cluster.Consensus.Raft.StateMachine.LogEntry;
using MerkleTree.BLL.Services;
using Microsoft.Extensions.Logging;

namespace MerkleTree.Raft;

/// <summary>
/// The Raft state machine of a replica: applies each committed append command to the local
/// <see cref="MerkleLogService"/> (entries file + Merkle tree), in the order of the Raft log.
/// </summary>
/// <remarks>
/// <para>The Raft log is the source of truth for the order of the entries. The entries file is the state of this
/// machine: it records the Raft index of each entry, so the commands that were applied before a restart are skipped
/// when the write-ahead log replays them (<see cref="MerkleLogService.Apply"/> ignores an index already applied).</para>
/// <para>There is no Raft snapshot: the Raft log is kept whole. It is enough for this project; a long-lived log would
/// use the entries file as a snapshot to compact the Raft log.</para>
/// </remarks>
internal sealed class MerkleStateMachine(MerkleLogService log, ILogger<MerkleStateMachine> logger) : IStateMachine
{
    /// <inheritdoc />
    public ISnapshot? Snapshot => null;

    /// <inheritdoc />
    public ValueTask<long> ApplyAsync(RaftLogEntry entry, CancellationToken token)
    {
        // Membership entries and the empty entry that each new leader commits carry no command.
        if (entry.IsConfiguration || entry.IsSnapshot) return ValueTask.FromResult(entry.Index);

        byte[] payload = ReadPayload(in entry);
        if (payload.Length == 0) return ValueTask.FromResult(entry.Index);

        // On the leader, the writer that proposed the command waits for its result (index, leaf hash).
        var waiter = entry.Context as TaskCompletionSource<AppendResult>;
        try
        {
            AppendCommand command = AppendCommandSerializer.Deserialize(payload);
            AppendResult? result = log.Apply(command, entry.Index);
            if (result is { Created: false })
                logger.LogInformation("Raft entry {RaftIndex}: client id {ClientId} is already in the log, no new leaf",
                    entry.Index, command.ClientId);

            if (waiter is not null)
                waiter.TrySetResult(result ?? log.FindByClientId(command.ClientId)
                    ?? throw new InvalidOperationException($"Raft entry {entry.Index} was skipped but is not in the log."));
        }
        catch (Exception e)
        {
            // A command that cannot be applied (disk full, damaged entry) stops this replica: applying the next
            // ones would give a different tree from the other replicas.
            logger.LogCritical(e, "Cannot apply Raft entry {RaftIndex} to the Merkle log", entry.Index);
            waiter?.TrySetException(e);
            throw;
        }

        return ValueTask.FromResult(entry.Index);
    }

    /// <inheritdoc />
    public ValueTask ReclaimGarbageAsync(long watermark, CancellationToken token) => ValueTask.CompletedTask;

    private static byte[] ReadPayload(in RaftLogEntry entry)
    {
        if (entry.TryGetPayload(out ReadOnlySequence<byte> sequence)) return sequence.ToArray();

        var buffer = new ArrayBufferWriter<byte>();
        foreach (ReadOnlyMemory<byte> segment in entry.GetPayload()) buffer.Write(segment.Span);
        return buffer.WrittenSpan.ToArray();
    }
}
