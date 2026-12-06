using MerkleTree.BLL.Services;

namespace MerkleTree.Raft.Tests;

/// <summary>A cluster of 3 replicas: replication, failover, catch-up and loss of quorum.</summary>
public class ReplicationTests
{
    [Fact]
    public async Task Entries_written_to_the_leader_reach_every_replica_with_the_same_root()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        await cluster.WaitForLeaderAsync();

        for (int i = 0; i < 20; i++)
        {
            AppendResult result = await cluster.AppendAsync($"order {i}");
            Assert.True(result.Created);
            Assert.Equal(i, result.Entry.Index);
        }

        await cluster.WaitForConvergenceAsync(20);
    }

    [Fact]
    public async Task Members_can_be_given_by_dns_name_as_in_kubernetes()
    {
        await using var cluster = new TestCluster(3, host: "localhost");
        await cluster.StartAllAsync();
        await cluster.WaitForLeaderAsync();

        await cluster.AppendAsync("via dns names");
        await cluster.WaitForConvergenceAsync(1);
    }

    [Fact]
    public async Task A_follower_refuses_writes_and_names_the_leader()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        TestNode leader = await cluster.WaitForLeaderAsync();
        TestNode follower = cluster.Running.First(n => n != leader);

        var error = await Assert.ThrowsAsync<NotLeaderException>(() => follower.Writer.AppendAsync("shop", "x", null));
        Assert.Equal(new Uri($"http://node-{leader.Id}.test:8080"), error.LeaderApiUrl);
        Assert.Equal(0, follower.Log.TreeSize);
    }

    [Fact]
    public async Task Retrying_with_the_same_client_id_does_not_add_a_leaf()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        Guid clientId = Guid.CreateVersion7();

        AppendResult first = await cluster.AppendAsync("paid", clientId);
        AppendResult retry = await cluster.AppendAsync("paid", clientId);

        Assert.True(first.Created);
        Assert.False(retry.Created);
        Assert.Equal(first.Entry, retry.Entry);
        await cluster.WaitForConvergenceAsync(1);
    }

    [Fact]
    public async Task When_the_leader_dies_a_new_leader_is_elected_and_writes_continue()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        for (int i = 0; i < 5; i++) await cluster.AppendAsync($"before {i}");
        await cluster.WaitForConvergenceAsync(5);
        TestNode oldLeader = await cluster.WaitForLeaderAsync();

        await cluster.StopAsync(oldLeader.Id);
        TestNode newLeader = await cluster.WaitForLeaderAsync();
        Assert.NotEqual(oldLeader.Id, newLeader.Id);

        for (int i = 0; i < 5; i++) await cluster.AppendAsync($"after {i}");
        await cluster.WaitForConvergenceAsync(10);

        // The old leader comes back with its volume, catches up, and ends with the same tree.
        await cluster.StartAsync(oldLeader.Id);
        await cluster.WaitForConvergenceAsync(10);
    }

    [Fact]
    public async Task A_stopped_follower_catches_up_when_it_restarts()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        TestNode leader = await cluster.WaitForLeaderAsync();
        TestNode follower = cluster.Running.First(n => n != leader);

        await cluster.AppendAsync("a");
        await cluster.WaitForConvergenceAsync(1);
        await cluster.StopAsync(follower.Id);

        // 2 of 3 replicas are a majority: writes go on.
        for (int i = 0; i < 10; i++) await cluster.AppendAsync($"while down {i}");

        await cluster.StartAsync(follower.Id);
        await cluster.WaitForConvergenceAsync(11);
        Assert.Equal(11, File.ReadAllLines(cluster.Node(follower.Id).EntriesFile).Length);
    }

    [Fact]
    public async Task A_restarted_replica_does_not_apply_its_entries_twice()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        await cluster.WaitForLeaderAsync();
        for (int i = 0; i < 5; i++) await cluster.AppendAsync($"entry {i}");
        await cluster.WaitForConvergenceAsync(5);

        // Restart every node: each one reloads its entries file, then the WAL replays the committed commands,
        // which must all be skipped (they are already in the file).
        for (int i = 0; i < cluster.Size; i++) await cluster.StopAsync(i);
        await cluster.StartAllAsync();
        await cluster.AppendAsync("after restart");

        await cluster.WaitForConvergenceAsync(6);
        foreach (TestNode node in cluster.Running) Assert.Equal(6, File.ReadAllLines(node.EntriesFile).Length);
    }

    [Fact]
    public async Task Without_a_majority_writes_are_refused_and_reads_still_work()
    {
        await using var cluster = new TestCluster(3);
        await cluster.StartAllAsync();
        await cluster.AppendAsync("committed");
        await cluster.WaitForConvergenceAsync(1);
        TestNode leader = await cluster.WaitForLeaderAsync();

        TestNode survivor = cluster.Running.First(n => n != leader);
        foreach (TestNode other in cluster.Running.Where(n => n != survivor).ToList()) await cluster.StopAsync(other.Id);

        // The survivor alone has no quorum: it cannot elect a leader, so writes fail (503 for the client).
        await TestCluster.WaitUntilAsync(() => !survivor.Raft.HasLeader, "the survivor knows it has no leader");
        Assert.True(survivor.Raft.IsReady); // still serves reads
        await Assert.ThrowsAsync<LogUnavailableException>(() => survivor.Writer.AppendAsync("shop", "refused", null));
        Assert.False(survivor.Raft.IsLeader);
        Assert.Equal(1, survivor.Log.TreeSize);

        // Reads and proofs keep working from what was committed.
        Assert.Equal("committed", survivor.Log.GetEntry(0).Entry.Text);
        Assert.Equal(1, survivor.Log.GetTreeHead(1).TreeSize);
    }
}
