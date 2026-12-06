# MerkleTree

An append-only, tamper-evident log built on a Merkle tree (RFC 9162 hashing, proofs and signed tree heads).

| Project | Role |
|---|---|
| `MerkleTree` | The library: hashing, `MerkleLog`, inclusion and consistency proofs, `MerkleVerifier`, `TreeHeadSigner` (Ed25519). No I/O. |
| `MerkleTree.BLL` | `MerkleLogService`: a thread-safe log, persisted by an `IEntryStore`, with signed tree heads. |
| `MerkleTree.Api` | The HTTP API (`/v1`). |
| `MerkleTree.Tests`, `MerkleTree.Api.Tests` | Unit tests of the library; service and HTTP integration tests. |

## Run

```bash
# Development: a random signing key is generated, entries are kept in memory unless DATA_DIR is set,
# and the writer key is `dev-writer-key` (appsettings.Development.json).
dotnet run --project MerkleTree.Api            # API reference at http://localhost:5148/scalar

# Docker Compose (two independent logs on :8080 and :8081)
export MERKLE_SIGNING_KEY=$(openssl rand -base64 32)
export MERKLE_WRITER_KEY=$(openssl rand -base64 32)   # the key the shop sends in X-Api-Key
export MERKLE_WRITER_KEY_HASH=$(printf '%s' "$MERKLE_WRITER_KEY" | sha256sum | cut -d' ' -f1)
docker compose up --build
```

| Setting | Env var | Default | Purpose |
|---|---|---|---|
| `MerkleLog:SigningKey` | `MerkleLog__SigningKey` | none (required outside Development) | Base64 32-byte Ed25519 seed that signs the tree heads |
| `Auth:ApiKeys:<writer>` | `Auth__ApiKeys__<writer>` | none (required outside Development) | SHA-256 (hex) of the API key of each writer allowed to append |
| `MerkleLog:DataDir` | `MerkleLog__DataDir` or `DATA_DIR` | memory only (`/data` in the Docker image) | Directory of `entries.jsonl` |
| `MerkleLog:MaxSourceBytes` / `MaxTextBytes` | | 255 / 65536 | Size limits of an entry |
| `MerkleLog:MaxEntriesPerPage` | | 1000 | Page size of `GET /v1/entries` |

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
| `POST` | `/v1/entries` | Append `{source, text, client_id?}`. `201` with `{index, leaf_hash, client_id, received_at, tree_size}` once the entry is on disk; `200` with the existing entry when `client_id` was already used (safe retry). |
| `GET` | `/v1/entries?start=&end=` | Entries `[start, end]`, both included, at most one page. |
| `GET` | `/v1/entries/{index}` | One entry and its leaf hash. |
| `GET` | `/v1/sth` | Signed tree head of the current tree: `{tree_size, timestamp, root_hash, signature}`. |
| `GET` | `/v1/sth/{tree_size}` | Signed tree head of a past size. |
| `GET` | `/v1/proof/inclusion?leaf_hash=\|index=&tree_size=` | Audit path of an entry (`tree_size` defaults to the current size). `leaf_hash` accepts base64 or base64url. |
| `GET` | `/v1/proof/consistency?first=&second=` | Proof that the tree of size `first` is a prefix of the tree of size `second`. |
| `GET` | `/v1/log-info` | `log_id` (SHA-256 of the public key), `public_key`, algorithms, `tree_size`. |
| `GET` | `/health`, `/health/live`, `/health/ready` | Liveness / readiness. |

A client verifies the log with the library only: `TreeHeadSigner.Verify(publicKey, sth)`, then
`MerkleVerifier.VerifyInclusion(leafHash, proof, sth.RootHash)` and
`MerkleVerifier.VerifyConsistency(oldSth.RootHash, newSth.RootHash, proof)`.

## Storage and failures

- An entry is written to `entries.jsonl` and flushed to disk (fsync) **before** it is added to the tree and
  acknowledged, so an acknowledged entry survives a crash or a power cut.
- At startup the tree is rebuilt from the file. A half-written last line (crash during an append, never
  acknowledged) is dropped with a warning. Any other unreadable line stops the startup.
- An entry edited on disk but still valid changes the rebuilt root: a consistency proof against a tree head
  published earlier then fails, which is how the auditor detects tampering.

```bash
dotnet test
```
