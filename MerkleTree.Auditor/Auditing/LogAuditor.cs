using System.Security.Cryptography;
using MerkleTree.Auditor.Client;
using NSec.Cryptography;

namespace MerkleTree.Auditor.Auditing;

/// <summary>
/// The independent auditor (witness) of a replicated Merkle log. Each round, for every replica:
/// <list type="number">
/// <item><description>fetch its latest signed tree head (STH) and verify the Ed25519 signature with the pinned key;</description></item>
/// <item><description>check that it extends the last STH verified for that replica (consistency proof, RFC 9162 §2.1.4):
/// a smaller tree is a rollback, a non-extending one is a rewritten history;</description></item>
/// <item><description>check a few random entries (plus the newest): their content must hash to the served leaf hash,
/// and an inclusion proof must place that leaf in the signed tree (RFC 9162 §2.1.3);</description></item>
/// <item><description>periodically, download every entry and recompute the root (full audit). A pass is spread over
/// several rounds (<see cref="AuditorOptions.FullAuditEntriesPerRound"/>) and hashes the entries as they stream in, so
/// neither its CPU nor its memory grows into a burst with the size of the log.</description></item>
/// </list>
/// Then across replicas: every replica must be a prefix of the most advanced one (else divergence / split view), and the
/// most advanced one must extend the log's checkpoint (the largest STH ever verified), which is persisted.
/// </summary>
/// <remarks>
/// Rounds are serialized: the background loop and a manual <c>POST /v1/audit</c> never run at the same time.
/// The auditor never writes to the log and only needs its public read API.
/// </remarks>
public sealed class LogAuditor
{
    private readonly IReadOnlyList<ILogClient> _replicas;
    private readonly AuditorOptions _options;
    private readonly AuditStateStore _store;
    private readonly IAlertSink _alerts;
    private readonly TimeProvider _time;
    private readonly ILogger<LogAuditor> _logger;
    private readonly Random _random;

    private readonly SemaphoreSlim _roundGate = new(1, 1);
    private readonly Lock _sync = new();
    private readonly AuditState _state;
    private readonly Dictionary<FindingKind, long> _alertCounts = [];

    /// <summary>Per replica: the size it was stuck at while behind, and for how many rounds.</summary>
    private readonly Dictionary<string, (long Size, int Rounds)> _lag = [];

    /// <summary>The problems seen in the previous round, so that an ongoing problem raises one alert, not one per round.</summary>
    private HashSet<(FindingKind, string)> _active = [];

    /// <summary>Per replica: the full audit in progress, if any. Only touched inside a round (under the round gate).</summary>
    private readonly Dictionary<string, FullAuditPass> _passes = [];

    public LogAuditor(
        IReadOnlyList<ILogClient> replicas,
        AuditorOptions options,
        AuditStateStore store,
        IAlertSink alerts,
        TimeProvider time,
        ILogger<LogAuditor> logger,
        Random? random = null)
    {
        ArgumentNullException.ThrowIfNull(replicas);
        if (replicas.Count == 0) throw new ArgumentException("At least one replica is needed.", nameof(replicas));

        _replicas = replicas;
        _options = options;
        _store = store;
        _alerts = alerts;
        _time = time;
        _logger = logger;
        _random = random ?? Random.Shared;
        _state = store.Load();
    }

    /// <summary>The result of the last completed round, or <see langword="null"/> before the first one.</summary>
    public AuditReport? LastReport { get; private set; }

    public IReadOnlyList<ILogClient> Replicas => _replicas;

    /// <summary>A copy of the alert history, newest first.</summary>
    public IReadOnlyList<Alert> GetAlerts()
    {
        lock (_sync) return _state.Alerts.AsEnumerable().Reverse().ToList();
    }

    /// <summary>Number of alerts raised since the process started, by kind.</summary>
    public IReadOnlyDictionary<FindingKind, long> GetAlertCounts()
    {
        lock (_sync) return new Dictionary<FindingKind, long>(_alertCounts);
    }

    /// <summary>The pinned public key (raw), if known yet.</summary>
    public byte[]? PinnedPublicKey
    {
        get { lock (_sync) return _state.PublicKey?.ToArray(); }
    }

    /// <summary>Runs one audit round over every replica and returns its report.</summary>
    public async Task<AuditReport> RunRoundAsync(CancellationToken cancellationToken)
    {
        await _roundGate.WaitAsync(cancellationToken);
        try
        {
            return await RunRoundLockedAsync(cancellationToken);
        }
        finally
        {
            _roundGate.Release();
        }
    }

    private async Task<AuditReport> RunRoundLockedAsync(CancellationToken ct)
    {
        DateTimeOffset startedAt = _time.GetUtcNow();
        long round = _state.Rounds + 1;
        // A due round starts a new pass on the replicas that have none running; a running pass just goes on.
        bool fullAuditDue = _options.FullAuditEvery > 0 && (round - 1) % _options.FullAuditEvery == 0;

        var findings = new List<Finding>();
        var observations = new List<Observation>();
        var reports = new List<ReplicaReport>();

        PublicKey? key = await ResolvePublicKeyAsync(findings, ct);
        foreach (ILogClient replica in _replicas)
        {
            if (key is null)
            {
                reports.Add(new ReplicaReport(replica.Name, "unreachable", null, null, null, 0, false));
                continue;
            }

            (Observation? observation, ReplicaReport replicaReport) = await AuditReplicaAsync(replica, key, round, fullAuditDue, findings, ct);
            reports.Add(replicaReport);
            if (observation is not null) observations.Add(observation);
        }

        if (observations.Count > 0)
        {
            await CrossCheckAsync(observations, findings, ct);
            CheckLag(observations, findings);
        }

        // Replicas the cross-check found at fault are not "ok" any more.
        reports = reports.Select(r => r with { Status = Worst(r.Status, findings.Where(f => f.Replica == r.Replica)) }).ToList();

        DateTimeOffset completedAt = _time.GetUtcNow();
        string status = Worst("ok", findings);
        List<Alert> newAlerts = RecordFindings(round, completedAt, findings);

        StoredTreeHead? checkpoint;
        lock (_sync)
        {
            _state.Rounds = round;
            _state.LastRoundAt = completedAt;
            checkpoint = _state.Checkpoint;
            _store.Save(_state);
        }

        var report = new AuditReport(round, startedAt, completedAt, status, reports, checkpoint, findings);
        LastReport = report;

        foreach (Alert alert in newAlerts)
            await _alerts.RaiseAsync(alert, ct);

        int fullAudits = reports.Count(r => r.FullAudit);
        _logger.LogInformation(
            "Audit round {Round}{Full}: {Status}, {Reachable}/{Total} replica(s) verified, checkpoint size {Checkpoint}, {Findings} finding(s)",
            round, fullAudits > 0 ? $" ({fullAudits} full audit(s) completed)" : "", status, observations.Count, _replicas.Count, checkpoint?.TreeSize, findings.Count);
        return report;
    }

    // ---------------------------------------------------------------------------------------------
    // Public key
    // ---------------------------------------------------------------------------------------------

    private async Task<PublicKey?> ResolvePublicKeyAsync(List<Finding> findings, CancellationToken ct)
    {
        byte[]? configured = _options.GetPublicKey();
        byte[]? raw;
        lock (_sync)
        {
            if (configured is not null && _state.PublicKey is not null && !configured.AsSpan().SequenceEqual(_state.PublicKey))
                _logger.LogWarning("The configured public key replaces the key pinned in {File}", _store.FilePath);
            if (configured is not null) _state.PublicKey = configured;
            raw = _state.PublicKey;
        }

        if (raw is null)
        {
            // Trust on first use: take the key from the first replica that answers, then never accept another one.
            foreach (ILogClient replica in _replicas)
            {
                try
                {
                    raw = await replica.GetPublicKeyAsync(ct);
                    if (raw.Length != 32) throw new LogProtocolException($"{replica.Name}: the public key is not 32 bytes.");
                    _logger.LogWarning(
                        "No public key configured: pinned the key served by {Replica} (log id {LogId}). Set LOG_PUBLIC_KEY to pin it out of band",
                        replica.Name, Convert.ToHexStringLower(SHA256.HashData(raw)));
                    lock (_sync) _state.PublicKey = raw;
                    break;
                }
                catch (Exception e) when (e is LogUnreachableException or LogProtocolException)
                {
                    _logger.LogDebug("Cannot fetch the public key from {Replica}: {Error}", replica.Name, e.Message);
                    raw = null;
                }
            }

            if (raw is null)
            {
                findings.Add(new Finding(FindingKind.Unreachable, "*",
                    "No replica served the log's public key: nothing can be verified this round."));
                return null;
            }
        }

        try
        {
            return PublicKey.Import(SignatureAlgorithm.Ed25519, raw, KeyBlobFormat.RawPublicKey);
        }
        catch (FormatException)
        {
            findings.Add(new Finding(FindingKind.ProtocolViolation, "*", "The pinned public key is not a valid Ed25519 key."));
            return null;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // One replica
    // ---------------------------------------------------------------------------------------------

    private async Task<(Observation?, ReplicaReport)> AuditReplicaAsync(
        ILogClient replica, PublicKey key, long round, bool fullAuditDue, List<Finding> findings, CancellationToken ct)
    {
        string name = replica.Name;
        int checkedEntries = 0;
        bool fullAuditCompleted = false;

        SignedTreeHead sth;
        try
        {
            sth = await replica.GetLatestTreeHeadAsync(ct);
        }
        catch (LogUnreachableException e)
        {
            findings.Add(new Finding(FindingKind.Unreachable, name, e.Message));
            return (null, new ReplicaReport(name, "unreachable", null, null, null, 0, false));
        }
        catch (LogProtocolException e)
        {
            findings.Add(new Finding(FindingKind.ProtocolViolation, name, e.Message));
            return (null, new ReplicaReport(name, "critical", null, null, null, 0, false));
        }

        ReplicaReport Report(string status) =>
            new(name, status, sth.TreeSize, sth.RootHash, sth.Timestamp, checkedEntries, fullAuditCompleted && status != "critical");

        // 1. Signature: a tree head that the log's key did not sign is worthless (forged, or the key was swapped).
        if (!TreeHeadSigner.Verify(key, sth))
        {
            findings.Add(new Finding(FindingKind.BadSignature, name,
                $"The tree head of size {sth.TreeSize} is not signed by the log's key."));
            return (null, Report("critical"));
        }

        if (sth.Timestamp > _time.GetUtcNow() + _options.GetMaxClockSkew())
            findings.Add(new Finding(FindingKind.ClockSkew, name, $"The tree head is dated {sth.Timestamp:O}, in the future."));

        // 2. History: the new head must extend the last head verified for this replica.
        StoredTreeHead? last;
        lock (_sync) _state.Replicas.TryGetValue(name, out last);

        if (last is not null)
        {
            if (sth.TreeSize < last.TreeSize)
            {
                findings.Add(new Finding(FindingKind.Rollback, name,
                    $"Serves a tree of size {sth.TreeSize} after having signed size {last.TreeSize}: entries were removed."));
                _passes.Remove(name);
                return (null, Report("critical"));
            }

            try
            {
                if (await CheckExtendsAsync(replica, last.ToSignedTreeHead(), sth, ct) is { } error)
                {
                    findings.Add(new Finding(FindingKind.InconsistentHistory, name, error));
                    _passes.Remove(name);
                    return (null, Report("critical"));
                }
            }
            catch (LogUnreachableException e)
            {
                findings.Add(new Finding(FindingKind.Unreachable, name, e.Message));
                return (null, Report("unreachable"));
            }
            catch (LogProtocolException e)
            {
                findings.Add(new Finding(FindingKind.ProtocolViolation, name, e.Message));
                return (null, Report("critical"));
            }
        }

        // The history is proven append-only: this head becomes the new reference for this replica.
        lock (_sync) _state.Replicas[name] = StoredTreeHead.From(sth);

        // 3. Content: sampled entries, and every entry during a full audit.
        if (fullAuditDue && !_passes.ContainsKey(name))
            _passes[name] = new FullAuditPass(sth, round);
        _passes.TryGetValue(name, out FullAuditPass? pass);
        long passStart = pass?.Next ?? 0;

        try
        {
            foreach (long index in SampleIndices(sth.TreeSize))
            {
                checkedEntries++;
                if (await CheckEntryAsync(replica, sth, index, ct) is { } finding)
                {
                    findings.Add(finding);
                    break;
                }
            }

            if (pass is not null)
            {
                if (await ContinueFullAuditAsync(replica, pass, ct) is { } full)
                {
                    findings.Add(full);
                    _passes.Remove(name);
                }
                else if (pass.IsDone)
                {
                    _passes.Remove(name);
                    fullAuditCompleted = true;
                    _logger.LogInformation("Full audit of {Replica} verified {Size} entries (rounds {From} to {To})",
                        name, pass.Target.TreeSize, pass.StartedRound, round);
                }
            }
        }
        catch (LogUnreachableException e)
        {
            // The pass resumes where it stopped at the next round.
            findings.Add(new Finding(FindingKind.Unreachable, name, $"While checking entries: {e.Message}"));
        }
        catch (LogProtocolException e)
        {
            findings.Add(new Finding(FindingKind.ProtocolViolation, name, e.Message));
            _passes.Remove(name);
        }

        if (pass is not null) checkedEntries += (int)(pass.Next - passStart);
        return (new Observation(replica, sth), Report(Worst("ok", findings.Where(f => f.Replica == name))));
    }

    /// <summary>
    /// Checks that <paramref name="newer"/> extends <paramref name="older"/>, with a consistency proof from <paramref name="prover"/>.
    /// </summary>
    /// <returns><see langword="null"/> if it does; otherwise why not.</returns>
    private static async Task<string?> CheckExtendsAsync(
        ILogClient prover, SignedTreeHead older, SignedTreeHead newer, CancellationToken ct)
    {
        if (older.TreeSize == newer.TreeSize)
        {
            return CryptographicOperations.FixedTimeEquals(older.RootHash, newer.RootHash)
                ? null
                : $"Two different roots signed for the same size {newer.TreeSize}: the tree was rebuilt.";
        }

        if (older.TreeSize == 0)
        {
            return CryptographicOperations.FixedTimeEquals(older.RootHash, SHA256.HashData([]))
                ? null
                : "The signed root of the empty tree is not SHA-256(\"\").";
        }

        ConsistencyProof proof = await prover.GetConsistencyProofAsync(older.TreeSize, newer.TreeSize, ct);
        if (proof.OldSize != older.TreeSize || proof.NewSize != newer.TreeSize)
            throw new LogProtocolException(
                $"{prover.Name}: asked a consistency proof {older.TreeSize} -> {newer.TreeSize}, got {proof.OldSize} -> {proof.NewSize}.");

        return MerkleVerifier.VerifyConsistency(older.RootHash, newer.RootHash, proof)
            ? null
            : $"The tree of size {newer.TreeSize} does not extend the tree of size {older.TreeSize} "
              + "(consistency proof fails): entries were changed, removed or reordered.";
    }

    /// <summary>Checks one entry: its content hashes to its leaf hash, and that leaf is in the signed tree.</summary>
    private static async Task<Finding?> CheckEntryAsync(ILogClient replica, SignedTreeHead sth, long index, CancellationToken ct)
    {
        RemoteEntry entry = await replica.GetEntryAsync(index, ct);
        if (entry.Entry.Index != index)
            return new Finding(FindingKind.ProtocolViolation, replica.Name, $"Asked for entry {index}, got entry {entry.Entry.Index}.");

        byte[] leaf = MerkleHasher.LeafHash(entry.Entry.ToCanonicalBytes());
        if (!CryptographicOperations.FixedTimeEquals(leaf, entry.LeafHash))
            return new Finding(FindingKind.EntryTampered, replica.Name,
                $"Entry {index}: its content does not hash to the leaf hash served with it.");

        InclusionProof proof = await replica.GetInclusionProofAsync(index, sth.TreeSize, ct);
        if (proof.LeafIndex != index || proof.TreeSize != sth.TreeSize)
            return new Finding(FindingKind.ProtocolViolation, replica.Name,
                $"Asked an inclusion proof for entry {index} in tree {sth.TreeSize}, got {proof.LeafIndex} in {proof.TreeSize}.");

        return MerkleVerifier.VerifyInclusion(leaf, proof, sth.RootHash)
            ? null
            : new Finding(FindingKind.EntryTampered, replica.Name,
                $"Entry {index} as served is not in the signed tree of size {sth.TreeSize} (inclusion proof fails).");
    }

    /// <summary>
    /// Advances a full audit by at most <see cref="AuditorOptions.FullAuditEntriesPerRound"/> entries: downloads them,
    /// recomputes each leaf hash and feeds it to the pass's <see cref="MerkleFrontier"/>. Once every entry of the
    /// target tree head is in, compares the recomputed root with the signed one.
    /// </summary>
    /// <returns>A finding if an entry or the root does not match; <see langword="null"/> otherwise (done or not).</returns>
    private async Task<Finding?> ContinueFullAuditAsync(ILogClient replica, FullAuditPass pass, CancellationToken ct)
    {
        SignedTreeHead target = pass.Target;
        long remaining = target.TreeSize - pass.Next;
        long budget = _options.FullAuditEntriesPerRound > 0 ? _options.FullAuditEntriesPerRound : long.MaxValue;
        long stop = remaining <= budget ? target.TreeSize : pass.Next + budget;

        while (pass.Next < stop)
        {
            IReadOnlyList<RemoteEntry> page = await replica.GetEntriesAsync(pass.Next, stop - 1, ct);
            if (page.Count == 0)
                throw new LogProtocolException($"{replica.Name}: empty page of entries from index {pass.Next}.");

            foreach (RemoteEntry entry in page)
            {
                if (pass.Next == stop) break;
                if (entry.Entry.Index != pass.Next)
                    return new Finding(FindingKind.ProtocolViolation, replica.Name,
                        $"Full audit: expected entry {pass.Next}, got entry {entry.Entry.Index}.");

                byte[] leaf = MerkleHasher.LeafHash(entry.Entry.ToCanonicalBytes());
                if (!CryptographicOperations.FixedTimeEquals(leaf, entry.LeafHash))
                    return new Finding(FindingKind.EntryTampered, replica.Name,
                        $"Full audit: entry {pass.Next}'s content does not hash to the leaf hash served with it.");

                pass.Frontier.Add(leaf);
                pass.Next++;
            }
        }

        if (!pass.IsDone) return null;

        return CryptographicOperations.FixedTimeEquals(pass.Frontier.Root(), target.RootHash)
            ? null
            : new Finding(FindingKind.EntryTampered, replica.Name,
                $"Full audit: the {target.TreeSize} entries served do not hash to the signed root.");
    }

    private IEnumerable<long> SampleIndices(long treeSize)
    {
        if (treeSize == 0 || _options.InclusionSamples == 0) return [];

        // The newest entry is always checked; the others are drawn at random so a tamperer cannot predict them.
        var indices = new SortedSet<long> { treeSize - 1 };
        int wanted = (int)Math.Min(_options.InclusionSamples, treeSize);
        while (indices.Count < wanted)
            indices.Add(_random.NextInt64(treeSize));
        return indices;
    }

    // ---------------------------------------------------------------------------------------------
    // Across replicas
    // ---------------------------------------------------------------------------------------------

    private async Task CrossCheckAsync(List<Observation> observations, List<Finding> findings, CancellationToken ct)
    {
        // The most advanced replica (usually the Raft leader). Every other one must be a prefix of it.
        Observation reference = observations.MaxBy(o => o.Sth.TreeSize)!;
        bool diverged = false;

        foreach (Observation other in observations.Where(o => o != reference))
        {
            try
            {
                if (await CheckExtendsAsync(reference.Client, other.Sth, reference.Sth, ct) is { } error)
                {
                    diverged = true;
                    findings.Add(new Finding(FindingKind.Divergence, other.Client.Name,
                        $"Disagrees with {reference.Client.Name} (size {other.Sth.TreeSize} vs {reference.Sth.TreeSize}): {error}"));
                }
            }
            catch (LogUnreachableException e)
            {
                _logger.LogWarning("Cannot compare {Replica} with {Reference}: {Error}", other.Client.Name, reference.Client.Name, e.Message);
            }
            catch (LogProtocolException e)
            {
                findings.Add(new Finding(FindingKind.ProtocolViolation, reference.Client.Name, e.Message));
            }
        }

        // The log's checkpoint: the largest head ever verified. Nobody may contradict it, even after every replica restarted.
        SignedTreeHead? checkpoint;
        lock (_sync) checkpoint = _state.Checkpoint?.ToSignedTreeHead();

        if (checkpoint is null)
        {
            if (!diverged) SetCheckpoint(reference.Sth);
            return;
        }

        if (reference.Sth.TreeSize < checkpoint.TreeSize)
        {
            findings.Add(new Finding(FindingKind.Lagging, "*",
                $"No reachable replica has reached the checkpoint size {checkpoint.TreeSize} (largest: {reference.Sth.TreeSize})."));
            return;
        }

        try
        {
            if (await CheckExtendsAsync(reference.Client, checkpoint, reference.Sth, ct) is { } error)
                findings.Add(new Finding(FindingKind.InconsistentHistory, reference.Client.Name,
                    $"Does not extend the log's checkpoint (size {checkpoint.TreeSize}, signed {checkpoint.Timestamp:O}): {error}"));
            else if (!diverged)
                SetCheckpoint(reference.Sth);
        }
        catch (LogUnreachableException e)
        {
            _logger.LogWarning("Cannot check {Reference} against the checkpoint: {Error}", reference.Client.Name, e.Message);
        }
        catch (LogProtocolException e)
        {
            findings.Add(new Finding(FindingKind.ProtocolViolation, reference.Client.Name, e.Message));
        }
    }

    private void SetCheckpoint(SignedTreeHead sth)
    {
        lock (_sync) _state.Checkpoint = StoredTreeHead.From(sth);
    }

    private void CheckLag(List<Observation> observations, List<Finding> findings)
    {
        long max = observations.Max(o => o.Sth.TreeSize);
        foreach (Observation o in observations)
        {
            string name = o.Client.Name;
            if (o.Sth.TreeSize >= max)
            {
                _lag.Remove(name);
                continue;
            }

            // Behind is normal for a follower for a moment; behind and not progressing is not.
            _lag[name] = _lag.TryGetValue(name, out var lag) && lag.Size == o.Sth.TreeSize
                ? (lag.Size, lag.Rounds + 1)
                : (o.Sth.TreeSize, 1);

            if (_lag[name].Rounds >= _options.StaleAfterRounds)
                findings.Add(new Finding(FindingKind.Lagging, name,
                    $"Stuck at size {o.Sth.TreeSize} for {_lag[name].Rounds} rounds while another replica is at {max}."));
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Alerts
    // ---------------------------------------------------------------------------------------------

    private List<Alert> RecordFindings(long round, DateTimeOffset now, List<Finding> findings)
    {
        var current = findings.Select(f => f.Key).ToHashSet();
        var newAlerts = findings
            .Where(f => !_active.Contains(f.Key))
            .DistinctBy(f => f.Key)
            .Select(f => new Alert(now, round, f.Kind, f.Severity, f.Replica, f.Message))
            .ToList();

        foreach ((FindingKind kind, string replica) in _active.Except(current))
            _logger.LogInformation("Resolved: {Kind} on {Replica}", kind, replica);
        _active = current;

        lock (_sync)
        {
            _state.Alerts.AddRange(newAlerts);
            if (_state.Alerts.Count > _options.MaxAlerts)
                _state.Alerts.RemoveRange(0, _state.Alerts.Count - _options.MaxAlerts);
            foreach (Alert alert in newAlerts)
                _alertCounts[alert.Kind] = _alertCounts.GetValueOrDefault(alert.Kind) + 1;
        }

        return newAlerts;
    }

    /// <summary>Raises <paramref name="status"/> to <c>critical</c> or <c>warning</c> according to the findings.</summary>
    private static string Worst(string status, IEnumerable<Finding> findings)
    {
        foreach (Finding f in findings)
        {
            if (f.Severity == Severity.Critical) return "critical";
            if (status == "ok") status = "warning";
        }

        return status;
    }

    private sealed record Observation(ILogClient Client, SignedTreeHead Sth);

    /// <summary>A full audit of one replica against the tree head it signed when the pass started.</summary>
    private sealed class FullAuditPass(SignedTreeHead target, long startedRound)
    {
        public SignedTreeHead Target { get; } = target;

        public long StartedRound { get; } = startedRound;

        /// <summary>Index of the next entry to download.</summary>
        public long Next { get; set; }

        public MerkleFrontier Frontier { get; } = new();

        public bool IsDone => Next >= Target.TreeSize;
    }
}
