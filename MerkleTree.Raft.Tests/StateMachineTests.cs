using System.Security.Cryptography;
using MerkleTree.BLL.Services;
using MerkleTree.BLL.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace MerkleTree.Raft.Tests;

/// <summary>The apply side of replication, without a cluster: determinism, duplicates, and replay after a restart.</summary>
public class StateMachineTests : IDisposable
{
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(TreeHeadSigner.PrivateKeySize);
    private readonly string _dir = Directory.CreateTempSubdirectory("merkle-apply-tests-").FullName;

    [Fact]
    public void The_same_commands_give_the_same_tree_on_every_replica()
    {
        using MerkleLogService leader = Create(new InMemoryEntryStore());
        using MerkleLogService follower = Create(new InMemoryEntryStore());

        // The leader builds the commands (client id and timestamp), every replica applies them in the same order.
        var commands = Enumerable.Range(0, 50).Select(i => leader.CreateCommand("shop", $"order {i}", null)).ToList();
        for (int i = 0; i < commands.Count; i++)
        {
            leader.Apply(commands[i], i + 1);
            follower.Apply(commands[i], i + 1);
        }

        Assert.Equal(leader.GetLatestTreeHead().RootHash, follower.GetLatestTreeHead().RootHash);
    }

    [Fact]
    public void A_command_with_a_client_id_already_in_the_log_adds_no_leaf()
    {
        using MerkleLogService log = Create(new InMemoryEntryStore());
        AppendCommand command = log.CreateCommand("shop", "paid", Guid.CreateVersion7());

        AppendResult? first = log.Apply(command, 1);
        AppendResult? second = log.Apply(command with { ReceivedAt = command.ReceivedAt.AddSeconds(1) }, 2);

        Assert.True(first!.Created);
        Assert.False(second!.Created);
        Assert.Equal(1, log.TreeSize);
        Assert.Equal(2, log.LastAppliedRaftIndex);
    }

    [Fact]
    public void A_command_already_applied_is_skipped_on_replay()
    {
        using MerkleLogService log = Create(new InMemoryEntryStore());
        AppendCommand command = log.CreateCommand("shop", "a", null);

        Assert.NotNull(log.Apply(command, 7));
        Assert.Null(log.Apply(log.CreateCommand("shop", "b", null), 7));
        Assert.Null(log.Apply(log.CreateCommand("shop", "c", null), 3));
        Assert.Equal(1, log.TreeSize);
    }

    [Fact]
    public void The_entries_file_remembers_the_raft_index_across_restarts()
    {
        byte[] root;
        using (MerkleLogService log = Create(FileStore()))
        {
            log.Apply(log.CreateCommand("shop", "a", null), 2);
            log.Apply(log.CreateCommand("shop", "b", null), 5);
            root = log.GetLatestTreeHead().RootHash;
        }

        using MerkleLogService restarted = Create(FileStore());
        Assert.Equal(5, restarted.LastAppliedRaftIndex);
        Assert.Equal(root, restarted.GetLatestTreeHead().RootHash);
        Assert.Null(restarted.Apply(restarted.CreateCommand("shop", "b again", null), 5));
        Assert.NotNull(restarted.Apply(restarted.CreateCommand("shop", "c", null), 6));
        Assert.Contains("\"raft_index\":6", File.ReadAllLines(Path.Combine(_dir, FileEntryStore.FileName))[2]);
    }

    [Fact]
    public void Lines_written_without_replication_keep_the_old_format()
    {
        using (MerkleLogService log = Create(FileStore())) log.Append("shop", "a", null);

        string line = File.ReadAllLines(Path.Combine(_dir, FileEntryStore.FileName)).Single();
        Assert.DoesNotContain("raft_index", line);
        using MerkleLogService restarted = Create(FileStore());
        Assert.Equal(0, restarted.LastAppliedRaftIndex);
    }

    [Fact]
    public void A_command_survives_the_round_trip_through_the_raft_log()
    {
        var command = new AppendCommand(Guid.CreateVersion7(), DateTimeOffset.FromUnixTimeMilliseconds(1_700_000_000_123),
            "web-1", "line with \"quotes\"\nand a newline");

        Assert.Equal(command, AppendCommandSerializer.Deserialize(AppendCommandSerializer.Serialize(command)));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private FileEntryStore FileStore() => new(_dir, NullLogger<FileEntryStore>.Instance);

    private MerkleLogService Create(IEntryStore store) =>
        new(store, new TreeHeadSigner((byte[])_key.Clone()), TimeProvider.System, NullLogger<MerkleLogService>.Instance);
}
