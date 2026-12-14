using System.Security.Cryptography;
using MerkleTree.Auditor.Auditing;
using MerkleTree.Auditor.Client;

namespace MerkleTree.Auditor.Tests;

public sealed class LogAuditorTests : IDisposable
{
    private readonly TempDir _dir = new();
    private readonly FakeCluster _cluster = new();
    private readonly RecordingAlertSink _sink = new();

    public void Dispose()
    {
        _cluster.Dispose();
        _dir.Dispose();
    }

    private LogAuditor NewAuditor(Action<AuditorOptions>? configure = null) =>
        Auditors.Create(_cluster.Replicas, Auditors.Options(_dir.Path, configure), _sink);

    private static Task<AuditReport> Round(LogAuditor auditor) => auditor.RunRoundAsync(CancellationToken.None);

    // ---------- Healthy log ----------

    [Fact]
    public async Task HealthyCluster_IsOk_AndTheCheckpointFollowsTheLog()
    {
        LogAuditor auditor = NewAuditor(o => o.FullAuditEvery = 2);
        _cluster.Append(5);

        AuditReport first = await Round(auditor);
        Assert.Equal("ok", first.Status);
        Assert.Empty(first.Findings);
        Assert.All(first.Replicas, r => Assert.Equal("ok", r.Status));
        Assert.Equal(5, first.Checkpoint!.TreeSize);

        _cluster.Append(4);
        AuditReport second = await Round(auditor);
        Assert.Equal("ok", second.Status);
        Assert.Equal(9, second.Checkpoint!.TreeSize);
        Assert.Empty(_sink.Alerts);
    }

    [Fact]
    public async Task EmptyLog_IsOk()
    {
        LogAuditor auditor = NewAuditor(o => o.FullAuditEvery = 1);

        AuditReport report = await Round(auditor);
        Assert.Equal("ok", report.Status);
        Assert.Equal(0, report.Checkpoint!.TreeSize);

        _cluster.Append(3);
        Assert.Equal("ok", (await Round(auditor)).Status);
    }

    [Fact]
    public async Task FollowerSlightlyBehind_IsOk()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(4);
        _cluster.Append(2, 0, 1); // replica 2 has not applied the last 2 entries yet

        AuditReport report = await Round(auditor);

        Assert.Equal("ok", report.Status);
        Assert.Equal(6, report.Checkpoint!.TreeSize);
        Assert.Equal(4, report.Replicas[2].TreeSize);
    }

    // ---------- Availability (warnings, not tampering) ----------

    [Fact]
    public async Task ReplicaDown_IsAWarning_RaisedOnce_ThenResolved()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(3);
        _cluster[1].Down = true;

        AuditReport down1 = await Round(auditor);
        AuditReport down2 = await Round(auditor);

        Assert.Equal("warning", down1.Status);
        Assert.Equal("unreachable", down1.Replicas[1].Status);
        Assert.Single(down1.Of(FindingKind.Unreachable));
        Assert.Single(down2.Of(FindingKind.Unreachable));
        Alert alert = Assert.Single(_sink.Alerts); // one alert for the ongoing problem, not one per round
        Assert.Equal(Severity.Warning, alert.Severity);

        _cluster[1].Down = false;
        Assert.Equal("ok", (await Round(auditor)).Status);
    }

    [Fact]
    public async Task AllReplicasDown_NothingVerified_NoKeyPinned()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Replicas.ForEach(r => r.Down = true);

        AuditReport report = await Round(auditor);

        Assert.Equal("warning", report.Status);
        Assert.Null(auditor.PinnedPublicKey);
        Assert.Null(report.Checkpoint);
    }

    [Fact]
    public async Task ReplicaStuckBehind_IsReportedAsLagging()
    {
        LogAuditor auditor = NewAuditor(o => o.StaleAfterRounds = 3);
        _cluster.Append(3);

        // Replica 2 stops applying entries while the others go on.
        for (int round = 1; round <= 2; round++)
        {
            _cluster.Append(1, 0, 1);
            Assert.Empty((await Round(auditor)).Of(FindingKind.Lagging));
        }

        AuditReport report = await Round(auditor);
        Finding lag = Assert.Single(report.Of(FindingKind.Lagging));
        Assert.Equal(_cluster[2].Name, lag.Replica);
        Assert.Equal(Severity.Warning, lag.Severity);
    }

    // ---------- Signatures ----------

    [Fact]
    public async Task FirstRound_PinsTheServedKey_AndAnotherKeyIsThenRejected()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(3);
        await Round(auditor);
        Assert.Equal(_cluster[0].PublicKey, auditor.PinnedPublicKey);

        // The attacker swaps the key on one replica (and serves the matching public key): the pinned key still wins.
        _cluster[0].ReplaceSigningKey(RandomNumberGenerator.GetBytes(32));
        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.BadSignature));
        Assert.Equal(_cluster[0].Name, finding.Replica);
        Assert.Equal("critical", report.Status);
        Assert.Equal(Severity.Critical, Assert.Single(_sink.Alerts).Severity);
    }

    [Fact]
    public async Task ConfiguredKey_RejectsTreeHeadsSignedByAnotherKey()
    {
        using var other = new TreeHeadSigner(RandomNumberGenerator.GetBytes(32));
        string otherKey = Convert.ToBase64String(other.PublicKey.Export(NSec.Cryptography.KeyBlobFormat.RawPublicKey));
        LogAuditor auditor = NewAuditor(o => o.PublicKey = otherKey);
        _cluster.Append(2);

        AuditReport report = await Round(auditor);

        Assert.Equal(3, report.Of(FindingKind.BadSignature).Count());
        Assert.Null(report.Checkpoint);
    }

    // ---------- Tampering ----------

    [Fact]
    public async Task RewrittenEntry_OnOneReplica_IsInconsistentHistory()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(6);
        await Round(auditor);

        // An attacker with disk access edits entry 2 and the replica rebuilds its tree (and signs it: it has the key).
        List<LogEntry> forged = [.. _cluster.Entries];
        forged[2] = forged[2] with { Text = "GET /admin 200 (trace erased)" };
        _cluster[1].SetEntries(forged);

        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.InconsistentHistory));
        Assert.Equal(_cluster[1].Name, finding.Replica);
        Assert.Equal("critical", report.Replicas[1].Status);
        Assert.Equal("ok", report.Replicas[0].Status);
    }

    [Fact]
    public async Task RewrittenEntry_ThenAppends_IsStillDetected()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(6);
        await Round(auditor);

        List<LogEntry> forged = [.. _cluster.Entries];
        forged[0] = forged[0] with { Text = "nothing happened" };
        for (int i = 6; i < 10; i++) forged.Add(FakeCluster.Entry(i, $"more {i}"));
        _cluster[0].SetEntries(forged);

        AuditReport report = await Round(auditor);

        Assert.Single(report.Of(FindingKind.InconsistentHistory));
    }

    [Fact]
    public async Task WholeClusterRewritten_AfterAnAuditorRestart_IsDetected()
    {
        _cluster.Append(8);
        await Round(NewAuditor());

        // Every replica rewritten consistently (the attacker controls the whole log cluster),
        // and the auditor restarted in between: its persisted memory is what catches it.
        List<LogEntry> forged = [.. _cluster.Entries];
        forged[5] = forged[5] with { Source = "someone-else" };
        _cluster.Replicas.ForEach(r => r.SetEntries(forged));

        AuditReport report = await Round(NewAuditor());

        Assert.Equal(3, report.Of(FindingKind.InconsistentHistory).Count());
        Assert.Equal("critical", report.Status);
    }

    [Fact]
    public async Task DeletedEntries_AreARollback()
    {
        LogAuditor auditor = NewAuditor();
        _cluster.Append(7);
        await Round(auditor);

        _cluster[2].SetEntries(_cluster.Entries.Take(4));

        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.Rollback));
        Assert.Equal(_cluster[2].Name, finding.Replica);
    }

    [Fact]
    public async Task EntryServedWithChangedContent_IsEntryTampered()
    {
        LogAuditor auditor = NewAuditor(o => o.InclusionSamples = 10);
        _cluster.Append(5);
        _cluster[0].ServeEntry = e => e.Entry.Index == 3 ? e with { Entry = e.Entry with { Text = "edited" } } : e;

        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.EntryTampered));
        Assert.Equal(_cluster[0].Name, finding.Replica);
        Assert.Contains("Entry 3", finding.Message);
    }

    [Fact]
    public async Task EntryServedWithMatchingFakeLeafHash_FailsTheInclusionProof()
    {
        LogAuditor auditor = NewAuditor(o => o.InclusionSamples = 10);
        _cluster.Append(5);
        _cluster[0].ServeEntry = e =>
        {
            if (e.Entry.Index != 1) return e;
            LogEntry edited = e.Entry with { Text = "edited" };
            return new RemoteEntry(edited, MerkleHasher.LeafHash(edited.ToCanonicalBytes()));
        };

        AuditReport report = await Round(auditor);

        Assert.Contains("inclusion proof fails", Assert.Single(report.Of(FindingKind.EntryTampered)).Message);
    }

    [Fact]
    public async Task FullAudit_FindsATamperedEntryThatSamplingMissed()
    {
        LogAuditor auditor = NewAuditor(o => { o.InclusionSamples = 0; o.FullAuditEvery = 1; });
        _cluster.Append(11);
        _cluster[2].ServeEntry = e => e.Entry.Index == 7 ? e with { Entry = e.Entry with { Text = "edited" } } : e;

        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.EntryTampered));
        Assert.Equal(_cluster[2].Name, finding.Replica);
        Assert.Contains("Full audit", finding.Message);
    }

    [Fact]
    public async Task FullAudit_IsSpreadOverRounds_AndChecksTheTreeHeadSignedWhenItStarted()
    {
        LogAuditor auditor = NewAuditor(o => { o.InclusionSamples = 0; o.FullAuditEvery = 100; o.FullAuditEntriesPerRound = 4; });
        _cluster.Append(10);

        AuditReport first = await Round(auditor);
        Assert.All(first.Replicas, r => Assert.False(r.FullAudit));
        Assert.All(first.Replicas, r => Assert.Equal(4, r.EntriesChecked));
        Assert.All(_cluster.Replicas, r => Assert.Equal(4, r.EntriesServed));

        // The log keeps growing during the pass: the pass still ends at the 10 entries of the head it started from.
        _cluster.Append(5);
        AuditReport second = await Round(auditor);
        Assert.All(second.Replicas, r => Assert.False(r.FullAudit));

        AuditReport third = await Round(auditor);
        Assert.Equal("ok", third.Status);
        Assert.All(third.Replicas, r => Assert.True(r.FullAudit));
        Assert.All(third.Replicas, r => Assert.Equal(2, r.EntriesChecked));
        Assert.All(_cluster.Replicas, r => Assert.Equal(10, r.EntriesServed));

        // No new pass before the next due round.
        Assert.All((await Round(auditor)).Replicas, r => Assert.Equal(0, r.EntriesChecked));
    }

    [Fact]
    public async Task FullAudit_SpreadOverRounds_StillFindsATamperedEntry()
    {
        LogAuditor auditor = NewAuditor(o => { o.InclusionSamples = 0; o.FullAuditEvery = 100; o.FullAuditEntriesPerRound = 4; });
        _cluster.Append(11);
        _cluster[1].ServeEntry = e => e.Entry.Index == 9 ? e with { Entry = e.Entry with { Text = "edited" } } : e;

        Assert.Equal("ok", (await Round(auditor)).Status);
        Assert.Equal("ok", (await Round(auditor)).Status);
        AuditReport third = await Round(auditor);

        Finding finding = Assert.Single(third.Of(FindingKind.EntryTampered));
        Assert.Equal(_cluster[1].Name, finding.Replica);
        Assert.Contains("entry 9", finding.Message);
    }

    [Fact]
    public async Task FullAudit_ResumesAfterTheReplicaWasUnreachable()
    {
        LogAuditor auditor = NewAuditor(o => { o.InclusionSamples = 0; o.FullAuditEvery = 100; o.FullAuditEntriesPerRound = 4; });
        _cluster.Append(8);

        await Round(auditor);
        _cluster[0].Down = true;
        await Round(auditor);
        _cluster[0].Down = false;
        AuditReport third = await Round(auditor);

        Assert.True(third.Replicas[0].FullAudit);
        Assert.Equal(8, _cluster[0].EntriesServed);
    }

    // ---------- Replicas compared with each other ----------

    [Fact]
    public async Task ReplicasWithDifferentHistories_AreADivergence()
    {
        // Seen for the first time: nothing in memory yet, only the comparison between replicas can catch it.
        _cluster.Append(5);
        List<LogEntry> forked = [.. _cluster.Entries];
        forked[1] = forked[1] with { Text = "forked" };
        _cluster[2].SetEntries(forked);
        LogAuditor auditor = NewAuditor();

        AuditReport report = await Round(auditor);

        Finding finding = Assert.Single(report.Of(FindingKind.Divergence));
        Assert.Equal(_cluster[2].Name, finding.Replica);
        Assert.Null(report.Checkpoint); // no checkpoint while the replicas disagree on what the log is
    }

    [Fact]
    public async Task LaggingFollowerWithForkedPrefix_IsADivergence()
    {
        _cluster.Append(4);
        List<LogEntry> forked = [.. _cluster.Entries.Take(3)];
        forked[0] = forked[0] with { Text = "forked" };
        _cluster[1].SetEntries(forked);

        AuditReport report = await Round(NewAuditor());

        Assert.Single(report.Of(FindingKind.Divergence));
    }

    [Fact]
    public async Task ReplicaRewrittenWhileTheAuditorWasNotWatchingIt_ContradictsTheCheckpoint()
    {
        // Only replica 0 is audited at first; later another auditor setup includes a rewritten replica 2 alone.
        _cluster.Append(6);
        await Round(Auditors.Create([_cluster[0]], Auditors.Options(_dir.Path), _sink));

        List<LogEntry> forged = [.. _cluster.Entries];
        forged[4] = forged[4] with { Text = "forged" };
        forged.Add(FakeCluster.Entry(6, "new"));
        _cluster[2].SetEntries(forged);

        AuditReport report = await Round(Auditors.Create([_cluster[2]], Auditors.Options(_dir.Path), _sink));

        Finding finding = Assert.Single(report.Of(FindingKind.InconsistentHistory));
        Assert.Contains("checkpoint", finding.Message);
    }

    // ---------- Memory ----------

    [Fact]
    public async Task State_IsPersistedAcrossRestarts()
    {
        _cluster.Append(3);
        _cluster[1].Down = true;
        await Round(NewAuditor());

        LogAuditor restarted = NewAuditor();
        Assert.Equal(_cluster[0].PublicKey, restarted.PinnedPublicKey);
        Assert.Single(restarted.GetAlerts());

        AuditReport report = await Round(restarted);
        Assert.Equal(2, report.Round);
        Assert.Equal(3, report.Checkpoint!.TreeSize);
    }

    [Fact]
    public void CorruptStateFile_StopsTheAuditor()
    {
        File.WriteAllText(Path.Combine(_dir.Path, AuditStateStore.FileName), "{ not json");

        Assert.Throws<InvalidDataException>(() => NewAuditor());
    }

    [Fact]
    public async Task AlertHistory_IsTrimmed()
    {
        LogAuditor auditor = NewAuditor(o => o.MaxAlerts = 2);
        _cluster.Append(2);
        _cluster.Replicas.ForEach(r => r.Down = true);
        _cluster[0].Down = false;

        await Round(auditor); // replicas 1 and 2 down: 2 alerts
        _cluster[0].ReplaceSigningKey(RandomNumberGenerator.GetBytes(32));
        await Round(auditor); // + bad signature on 0

        IReadOnlyList<Alert> alerts = auditor.GetAlerts();
        Assert.Equal(2, alerts.Count);
        Assert.Equal(FindingKind.BadSignature, alerts[0].Kind); // newest first
    }
}
