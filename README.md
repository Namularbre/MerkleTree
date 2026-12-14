# MerkleTree

An append-only, tamper-evident log built on a Merkle tree (RFC 9162 hashing, proofs and signed tree heads).

| Project | Role |
|---|---|
| `MerkleTree` | The library: hashing, `MerkleLog`, inclusion and consistency proofs, `MerkleVerifier`, `TreeHeadSigner` (Ed25519). No I/O. |
| `MerkleTree.BLL` | `MerkleLogService`: a thread-safe log, persisted by an `IEntryStore`, with signed tree heads. |
| `MerkleTree.Raft` | Replication with Raft (DotNext): the state machine that applies committed entries to the tree, the Raft node, and the writer that replicates appends. |
| `MerkleTree.Api` | The HTTP API (`/v1`). A follower forwards writes to the leader. |
| `MerkleTree.Auditor` | The independent auditor (witness): polls every replica, verifies signatures and proofs, compares the replicas, raises alerts. Depends only on `MerkleTree`. |
| `MerkleTree.Tests`, `MerkleTree.Api.Tests`, `MerkleTree.Raft.Tests`, `MerkleTree.Auditor.Tests` | Unit tests of the library; service and HTTP integration tests; a 3-replica cluster in process (failover, catch-up, loss of quorum); tampering scenarios against the auditor. |

## Run

```bash
# Development: a random signing key is generated, entries are kept in memory unless DATA_DIR is set,
# and the writer key is `dev-writer-key` (appsettings.Development.json).
dotnet run --project MerkleTree.Api            # API reference at http://localhost:5148/scalar

# Kubernetes (the target): 3 replicas kept in sync with Raft, see deploy/k8s/
kubectl apply -k deploy/k8s/overlays/hyperv               # or overlays/rpi, or an Argo CD app on that path; see deploy/k8s/README.md
deploy/k8s/chaos.sh status                                # role, leader, term and size of each replica

# Docker Compose, for local development: the same 3-replica cluster on :8080, :8081 and :8082
export MERKLE_SIGNING_KEY=$(openssl rand -base64 32)
export MERKLE_WRITER_KEY=$(openssl rand -base64 32)   # the key the shop sends in X-Api-Key
export MERKLE_WRITER_KEY_HASH=$(printf '%s' "$MERKLE_WRITER_KEY" | sha256sum | cut -d' ' -f1)
docker compose up --build                             # + the auditor on :7100
```

| Setting | Env var | Default | Purpose |
|---|---|---|---|
| `MerkleLog:SigningKey` | `MerkleLog__SigningKey` | none (required outside Development) | Base64 32-byte Ed25519 seed that signs the tree heads |
| `Auth:ApiKeys:<writer>` | `Auth__ApiKeys__<writer>` | none (required outside Development) | SHA-256 (hex) of the API key of each writer allowed to append |
| `MerkleLog:DataDir` | `MerkleLog__DataDir` or `DATA_DIR` | memory only (`/data` in the Docker image) | Directory of `entries.jsonl` |
| `MerkleLog:MaxSourceBytes` / `MaxTextBytes` | | 255 / 65536 | Size limits of an entry |
| `MerkleLog:MaxEntriesPerPage` | | 1000 | Page size of `GET /v1/entries` |
| `Raft:Enabled` | `Raft__Enabled` | `false` (standalone) | Replicate the log with Raft |
| `Raft:Members` | `Raft__Members__0`, `__1`, ... | none | `host:port` of every replica, this one included (a fixed list) |
| `Raft:PublicEndPoint` | `Raft__PublicEndPoint` | none | This replica's `host:port`, as written in `Members` |
| `Raft:ApiUrl` | `Raft__ApiUrl` | none | This replica's API base URL, where followers forward writes when it leads |
| `Raft:Port` / `ListenAddress` | | 3262 / `0.0.0.0` | Where the Raft transport (TCP) listens |
| `Raft:WalDir` | | `<DataDir>/raft` | The Raft write-ahead log (on the same volume as the entries) |
| `Raft:LowerElectionTimeout` / `UpperElectionTimeout` | | 300 / 600 ms | Election timeout range |
| `Raft:ReplicationTimeout` | | 5 s | How long a write waits for a majority before a 503 |

## API

JSON in snake_case; hashes, keys and signatures in base64. Errors are RFC 9457 problem details.

### Authentication

- **Writes** (`POST /v1/entries`) need an API key in the `X-Api-Key` header. Without a valid key: `401`.
  Each writer (the shop, a log agent) has its own key, so one can be revoked without touching the others.
- **Reads and proofs are public.** That is the point of a transparency log: an auditor, a witness or another
  cluster must be able to fetch the signed tree heads and check the proofs without any secret. Integrity does
  not come from hiding the log but from the signatures and the consistency proofs.
- The server stores only the **SHA-256 of each key** (`Auth:ApiKeys:<writer>`), compared in constant time, so a
  leaked configuration does not give write access. Keys are random (32 bytes), so a plain hash is enough (no
  password hashing needed).
- The service refuses to start outside Development when no key is configured.
- Why API keys and not JWT / OAuth: writers are machines, not users, and there is no identity provider in the
  project. A JWT would need one (or our own token issuer) for no gain here. The endpoints are in a route group
  with a named policy (`LogWriter`), so switching to `AddJwtBearer` later only changes the registration.
- Use HTTPS (or the cluster ingress TLS) in production: the key travels in a header.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/entries` | Append `{source, text, client_id?}`. `201` with `{index, leaf_hash, client_id, received_at, tree_size}` once the entry is on disk (on a majority of replicas when replicated); `503` with `Retry-After` when no leader or no majority is available; `200` with the existing entry when `client_id` was already used (safe retry). |
| `GET` | `/v1/entries?start=&end=` | Entries `[start, end]`, both included, at most one page. |
| `GET` | `/v1/entries/{index}` | One entry and its leaf hash. |
| `GET` | `/v1/sth` | Signed tree head of the current tree: `{tree_size, timestamp, root_hash, signature}`. |
| `GET` | `/v1/sth/{tree_size}` | Signed tree head of a past size. |
| `GET` | `/v1/proof/inclusion?leaf_hash=\|index=&tree_size=` | Audit path of an entry (`tree_size` defaults to the current size). `leaf_hash` accepts base64 or base64url. |
| `GET` | `/v1/proof/consistency?first=&second=` | Proof that the tree of size `first` is a prefix of the tree of size `second`. |
| `GET` | `/v1/log-info` | `log_id` (SHA-256 of the public key), `public_key`, algorithms, `tree_size`. |
| `GET` | `/v1/cluster` | Replication state seen by this replica: `mode`, `role`, `leader`, `term`, `commit_index`, `applied_index`, `tree_size`, `members`. |
| `GET` | `/health`, `/health/live`, `/health/ready` | Liveness / readiness. |

A client verifies the log with the library only: `TreeHeadSigner.Verify(publicKey, sth)`, then
`MerkleVerifier.VerifyInclusion(leafHash, proof, sth.RootHash)` and
`MerkleVerifier.VerifyConsistency(oldSth.RootHash, newSth.RootHash, proof)`.

## Replication (Raft)

With `Raft:Enabled`, N replicas (3 on Kubernetes) form one log. The Raft log decides the order of the entries;
each replica applies the committed entries to its own tree, so all the replicas have the same tree.

1. A write reaches any replica (the Kubernetes Service load-balances). A follower forwards it to the leader
   (`LeaderForwarder`), with the writer's API key, which the leader checks again.
2. The leader builds the command: client id and timestamp, fixed once, since the timestamp is hashed.
3. The leader replicates the command. Each replica writes it to its Raft log and flushes it to disk before
   acknowledging. Once a majority has it, the command is committed.
4. Each replica applies the committed command: the entry goes to `entries.jsonl` (fsync, with its `raft_index`)
   and becomes the next leaf. A client id already in the log adds no leaf, on every replica the same way.
5. The leader answers 201 only then, with the index and leaf hash.

| Situation | Behaviour |
|---|---|
| 1 replica of 3 down | Writes continue (2 of 3 is a majority). The replica catches up from the leader when it is back. |
| Leader down | A new leader is elected (under a second). A write in flight gets a 503: retry with the same `client_id`. |
| 2 replicas of 3 down, or a replica cut off | No majority: writes get a 503 with `Retry-After`. Reads and proofs are still served from what was committed. |
| Restart | The replica reloads `entries.jsonl`, then replays only the Raft entries after its last `raft_index`. |

Reads and proofs are served by any replica from its applied state; a follower can be a few milliseconds behind the
leader (`GET /v1/cluster` shows each replica's role, leader, term and size). Every replica signs its tree heads
with the same key: for one size the root is the same everywhere, only the STH timestamp differs.

## Independent auditor

`MerkleTree.Auditor` is a separate service that checks the log from the outside, with nothing but the public read API
and the log's public key. It never writes to the log and shares no code with the server (only the `MerkleTree`
library, i.e. the RFC 9162 algorithms). Every `AUDIT_INTERVAL`, for each replica:

1. **Signature.** Fetch `GET /v1/sth` and verify the Ed25519 signature with the pinned public key.
2. **History.** The new tree head must extend the last one verified for that replica: a smaller tree is a
   `Rollback`; a different root for the same size, or a failed consistency proof (`GET /v1/proof/consistency`), is an
   `InconsistentHistory` (entries changed, removed or reordered).
3. **Content.** A few random entries plus the newest: the entry's content must hash to the leaf hash served with it,
   and an inclusion proof must place that leaf in the signed tree (`EntryTampered` otherwise).
4. **Full audit** every `Auditor:FullAuditEvery` rounds (and at the first round): download every entry, recompute
   every leaf hash and the root, compare with the root signed when the pass started. A pass is spread over several
   rounds, at most `Auditor:FullAuditEntriesPerRound` entries per replica per round, and the root is computed on the
   fly from the right edge of the tree (log2(n) hashes), so the auditor's CPU and memory stay flat instead of peaking
   every 5 minutes as the log grows.

Then across replicas: every replica must be a prefix of the most advanced one (`Divergence` otherwise: a split view),
and the most advanced one must extend the **checkpoint**, the largest tree head ever verified. The verified heads are
persisted in `DATA_DIR/auditor-state.json`: this memory is what makes a rewrite detectable, even if every replica is
rewritten consistently and re-signed with the real key. An unreadable state file stops the auditor rather than
starting with no memory.

| Finding | Severity | Meaning |
|---|---|---|
| `Unreachable`, `Lagging`, `ClockSkew` | warning | Availability: a replica is down, stuck behind the others, or dated in the future |
| `BadSignature` | critical | A tree head not signed by the log's key (forged, or the key was swapped) |
| `Rollback` | critical | A replica serves a smaller tree than one it signed before |
| `InconsistentHistory` | critical | The history was rewritten (consistency with an earlier head fails) |
| `EntryTampered` | critical | An entry does not match its leaf hash, or is not in the signed tree |
| `Divergence` | critical | Two replicas disagree on the history |
| `ProtocolViolation` | critical | A replica refused a valid proof request or answered malformed data |

A problem raises **one alert** when it appears (not one per round): a `Critical` or `Warning` line in the logs
(`AUDIT ALERT ...`), an entry in `GET /v1/alerts` (kept across restarts), the Prometheus metrics, and a JSON `POST` to
`ALERT_WEBHOOK_URL` if set.

| Endpoint | |
|---|---|
| `GET /health` | Liveness / readiness |
| `GET /v1/status` | Last round: verdict, each replica's size, root and status, checkpoint, findings |
| `GET /v1/alerts` | Alert history, newest first |
| `POST /v1/audit` | Run a round now (handy right after a tampering demo) |
| `GET /metrics` | `merkle_auditor_status`, `merkle_auditor_replica_up`, `merkle_auditor_replica_tree_size`, `merkle_auditor_alerts_total`, ... |

| Setting | Env var | Default | Purpose |
|---|---|---|---|
| `Auditor:Replicas` | `LOG_REPLICAS` (comma-separated) | none (required) | Base URL of each replica, e.g. `http://merkle-log-0.merkle-log:8080` |
| `Auditor:Interval` | `AUDIT_INTERVAL` | `10s` | Time between rounds (`500ms`, `10s`, `2m`, ...) |
| `Auditor:DataDir` | `DATA_DIR` | `auditor-data` (`/data` in the image) | Where the verified heads and alerts are kept |
| `Auditor:PublicKey` | `LOG_PUBLIC_KEY` | trust on first use | The log's public key (base64, `public_key` of `/v1/log-info`). Recommended: pinned out of band |
| `Auditor:AlertWebhookUrl` | `ALERT_WEBHOOK_URL` | none | Receives each new alert as JSON |
| `Auditor:InclusionSamples` | | 4 | Entries checked per replica per round |
| `Auditor:FullAuditEvery` | | 30 | Rounds between two full audits (0: never) |
| `Auditor:FullAuditEntriesPerRound` | | 2000 | Entries a full audit checks per replica per round (0: the whole pass in one round) |
| `Auditor:StaleAfterRounds` | | 3 | Rounds a replica may stay behind without progressing |
| `Auditor:RequestTimeout` | | `5s` | Timeout of one request to a replica |

Demo on Kubernetes: `deploy/k8s/chaos.sh tamper 1 2` edits entry 2 on `merkle-log-1`'s disk and restarts the pod;
`deploy/k8s/chaos.sh audit` then shows the `InconsistentHistory` on that replica, while the two others stay `ok`.

## Storage and failures

- An entry is written to `entries.jsonl` and flushed to disk (fsync) **before** it is added to the tree and
  acknowledged, so an acknowledged entry survives a crash or a power cut. With replication, it is also in the Raft
  log of a majority of the replicas before it is acknowledged.
- At startup the tree is rebuilt from the file. A half-written last line (crash during an append, never
  acknowledged) is dropped with a warning. Any other unreadable line stops the startup.
- An entry edited on disk but still valid changes the rebuilt root: a consistency proof against a tree head
  published earlier then fails, which is how the auditor detects tampering.

```bash
dotnet test
```
