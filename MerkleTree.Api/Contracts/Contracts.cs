namespace MerkleTree.Api.Contracts;

// Request and response bodies of the /v1 API. JSON uses snake_case (as RFC 9162) and hashes, keys and
// signatures are base64 strings (byte[] is serialized as base64 by System.Text.Json).

/// <summary>Body of <c>POST /v1/entries</c>.</summary>
/// <param name="Source">The system that produced the entry, e.g. <c>web-1/MyShop.Web</c>.</param>
/// <param name="Text">The log line, stored and hashed byte-exact (UTF-8).</param>
/// <param name="ClientId">
/// Optional idempotency key (a UUID v7). Sending the same entry again with the same client id returns the
/// existing entry instead of appending a duplicate, so a client can safely retry after a timeout.
/// </param>
public sealed record AppendEntryRequest(string? Source, string? Text, Guid? ClientId);

/// <summary>Answer of <c>POST /v1/entries</c>: the entry is durably stored.</summary>
/// <param name="Index">The position assigned to the entry.</param>
/// <param name="LeafHash">The leaf hash of the entry, for <c>GET /v1/proof/inclusion</c>.</param>
/// <param name="ClientId">The idempotency key of the entry (generated if the request had none).</param>
/// <param name="ReceivedAt">The time the log received the entry (millisecond precision, hashed).</param>
/// <param name="TreeSize">The size of the tree just after the append.</param>
public sealed record AppendEntryResponse(long Index, byte[] LeafHash, Guid ClientId, DateTimeOffset ReceivedAt, long TreeSize);

/// <summary>One entry of the log, as returned by <c>GET /v1/entries</c>.</summary>
public sealed record EntryResponse(long Index, Guid ClientId, DateTimeOffset ReceivedAt, string Source, string Text, byte[] LeafHash);

/// <summary>Answer of <c>GET /v1/entries</c>.</summary>
public sealed record EntriesResponse(IReadOnlyList<EntryResponse> Entries);

/// <summary>A Signed Tree Head (RFC 9162, section 4.10).</summary>
/// <param name="TreeSize">The number of entries covered.</param>
/// <param name="Timestamp">The signing time, in milliseconds since the Unix epoch (the signed value).</param>
/// <param name="RootHash">The root hash of the tree of this size.</param>
/// <param name="Signature">The Ed25519 signature of the tree head (see <see cref="TreeHeadSigner"/> for the signed payload).</param>
public sealed record SignedTreeHeadResponse(long TreeSize, long Timestamp, byte[] RootHash, byte[] Signature);

/// <summary>Answer of <c>GET /v1/proof/inclusion</c>.</summary>
public sealed record InclusionProofResponse(long LeafIndex, long TreeSize, IReadOnlyList<byte[]> AuditPath);

/// <summary>Answer of <c>GET /v1/proof/consistency</c>.</summary>
public sealed record ConsistencyProofResponse(long First, long Second, IReadOnlyList<byte[]> ConsistencyPath);

/// <summary>Answer of <c>GET /v1/log-info</c>: what a client needs to verify the log.</summary>
/// <param name="LogId">SHA-256 of <paramref name="PublicKey"/>.</param>
/// <param name="PublicKey">The raw 32-byte Ed25519 public key that verifies the tree heads.</param>
/// <param name="HashAlgorithm">Always <c>SHA-256</c>.</param>
/// <param name="SignatureAlgorithm">Always <c>Ed25519</c>.</param>
/// <param name="TreeSize">The current size of the tree.</param>
public sealed record LogInfoResponse(byte[] LogId, byte[] PublicKey, string HashAlgorithm, string SignatureAlgorithm, long TreeSize);

/// <summary>Answer of the health endpoints.</summary>
public sealed record HealthResponse(bool Status);

/// <summary>
/// Response of <c>GET /v1/cluster</c>: the replication state as seen by the replica that answers.
/// <c>tree_size</c> is what this replica has applied; a follower can be slightly behind the leader.
/// </summary>
public sealed record ClusterResponse(
    string Mode,
    string Role,
    string? Node,
    string? Leader,
    long Term,
    long CommitIndex,
    long AppliedIndex,
    long TreeSize,
    IReadOnlyList<ClusterMemberResponse> Members);

/// <summary>A member of the cluster in <see cref="ClusterResponse"/>.</summary>
public sealed record ClusterMemberResponse(string Address, string Status, bool IsLeader, bool IsLocal);
