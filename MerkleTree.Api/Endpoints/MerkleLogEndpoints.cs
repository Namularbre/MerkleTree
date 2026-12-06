using System.Text;
using MerkleTree.Api.Contracts;
using MerkleTree.Api.Replication;
using MerkleTree.BLL;
using MerkleTree.BLL.Services;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace MerkleTree.Api.Endpoints;

/// <summary>
/// The two route groups of the API, returned so that <c>Program.cs</c> can add policies to each of them
/// (for example authentication on writes only).
/// </summary>
/// <param name="Writes">The endpoints that change the log (<c>POST /v1/entries</c>).</param>
/// <param name="Reads">The endpoints that only read the log (entries, tree heads, proofs, log info).</param>
public sealed record MerkleLogRouteGroups(RouteGroupBuilder Writes, RouteGroupBuilder Reads);

/// <summary>
/// The HTTP API of the log, versioned under <c>/v1</c>, modelled on RFC 9162 section 5.
/// </summary>
public static class MerkleLogEndpoints
{
    /// <summary>Prefix of every route.</summary>
    public const string Prefix = "/v1";

    /// <summary>Maps the <c>/v1</c> endpoints.</summary>
    /// <param name="app">The application.</param>
    /// <returns>The write and read groups, to which authorization can be added later.</returns>
    public static MerkleLogRouteGroups MapMerkleLogApi(this IEndpointRouteBuilder app)
    {
        RouteGroupBuilder writes = app.MapGroup(Prefix).WithTags("Entries");
        RouteGroupBuilder reads = app.MapGroup(Prefix);

        writes.MapPost("/entries", AppendEntry)
            .WithName("AppendEntry")
            .WithSummary("Append an entry to the log")
            .WithDescription("Stores the entry durably (on a majority of replicas when the log is replicated), then returns "
                             + "its index and leaf hash. Any replica accepts the request: a follower forwards it to the leader. "
                             + "Retrying with the same client_id returns the existing entry (200) instead of a duplicate. "
                             + "503 when no leader or no majority is available: retry later with the same client_id.");

        reads.MapGet("/cluster", GetCluster)
            .WithTags("Log")
            .WithName("GetCluster")
            .WithSummary("Get the replication state seen by this replica (role, leader, term, members)");

        reads.MapGet("/entries", GetEntries)
            .WithTags("Entries")
            .WithName("GetEntries")
            .WithSummary("Get the entries [start, end] (both included)");

        reads.MapGet("/entries/{index:long}", GetEntry)
            .WithTags("Entries")
            .WithName("GetEntry")
            .WithSummary("Get one entry");

        reads.MapGet("/sth", GetLatestTreeHead)
            .WithTags("Tree heads")
            .WithName("GetLatestTreeHead")
            .WithSummary("Get the signed tree head of the current tree (the root hash)");

        reads.MapGet("/sth/{treeSize:long}", GetTreeHead)
            .WithTags("Tree heads")
            .WithName("GetTreeHead")
            .WithSummary("Get the signed tree head of the tree of a past size");

        reads.MapGet("/proof/inclusion", GetInclusionProof)
            .WithTags("Proofs")
            .WithName("GetInclusionProof")
            .WithSummary("Prove that an entry is in the tree")
            .WithDescription("Identify the entry with leaf_hash (base64) or index. tree_size defaults to the current size.");

        reads.MapGet("/proof/consistency", GetConsistencyProof)
            .WithTags("Proofs")
            .WithName("GetConsistencyProof")
            .WithSummary("Prove that the tree of size first is a prefix of the tree of size second");

        reads.MapGet("/log-info", GetLogInfo)
            .WithTags("Log")
            .WithName("GetLogInfo")
            .WithSummary("Get the log id, public key and algorithms");

        return new MerkleLogRouteGroups(writes, reads);
    }

    internal static async Task<Results<Created<AppendEntryResponse>, Ok<AppendEntryResponse>, ValidationProblem, ProblemHttpResult, ForwardedResult>> AppendEntry(
        AppendEntryRequest request, ILogWriter writer, LeaderForwarder forwarder, IOptions<MerkleLogOptions> options, HttpContext context)
    {
        var errors = new Dictionary<string, string[]>();
        CheckText(errors, "source", request.Source, options.Value.MaxSourceBytes);
        CheckText(errors, "text", request.Text, options.Value.MaxTextBytes);
        if (request.ClientId == Guid.Empty) errors["client_id"] = ["client_id must not be the empty UUID."];
        if (errors.Count > 0) return TypedResults.ValidationProblem(errors);

        AppendResult result;
        try
        {
            result = await writer.AppendAsync(request.Source!, request.Text!, request.ClientId, context.RequestAborted);
        }
        catch (NotLeaderException e)
        {
            // Replicated log, and this replica is a follower: the leader is the only one that appends.
            if (LeaderForwarder.WasForwarded(context))
                return Unavailable(context, "The leader just changed. Retry the request.");

            ForwardedResult? forwarded = await forwarder.ForwardAsync(context, e.LeaderApiUrl, request);
            if (forwarded is null) return Unavailable(context, "The leader cannot be reached. Retry the request.");
            return forwarded;
        }
        catch (LogUnavailableException e)
        {
            return Unavailable(context, e.Message);
        }

        var body = new AppendEntryResponse(
            result.Entry.Index, result.LeafHash, result.Entry.ClientId, result.Entry.ReceivedAt, result.TreeSize);

        return result.Created
            ? TypedResults.Created($"{Prefix}/entries/{result.Entry.Index}", body)
            : TypedResults.Ok(body);
    }

    /// <summary>A 503 with <c>Retry-After</c>: no quorum or no leader for now. Retrying with the same client_id is safe.</summary>
    private static ProblemHttpResult Unavailable(HttpContext context, string detail)
    {
        context.Response.Headers.RetryAfter = "1";
        return Problem(detail, StatusCodes.Status503ServiceUnavailable);
    }

    internal static Results<Ok<EntriesResponse>, ProblemHttpResult> GetEntries(
        long start, long end, MerkleLogService log, IOptions<MerkleLogOptions> options)
    {
        long size = log.TreeSize;
        if (start < 0 || end < start)
            return Problem("start must be >= 0 and end >= start.");
        if (start >= size)
            return Problem($"start must be lower than the tree size ({size}).");

        // Clamp to the tree and to one page, as RFC 9162 allows a log to return fewer entries than asked.
        end = Math.Min(Math.Min(end, size - 1), start + options.Value.MaxEntriesPerPage - 1);
        var entries = log.GetEntries(start, end).Select(e => ToResponse(e.Entry, e.LeafHash)).ToList();
        return TypedResults.Ok(new EntriesResponse(entries));
    }

    internal static Results<Ok<EntryResponse>, ProblemHttpResult> GetEntry(long index, MerkleLogService log)
    {
        if (index < 0 || index >= log.TreeSize)
            return Problem($"No entry at index {index}.", StatusCodes.Status404NotFound);

        (LogEntry entry, byte[] leafHash) = log.GetEntry(index);
        return TypedResults.Ok(ToResponse(entry, leafHash));
    }

    internal static Ok<SignedTreeHeadResponse> GetLatestTreeHead(MerkleLogService log) =>
        TypedResults.Ok(ToResponse(log.GetLatestTreeHead()));

    internal static Results<Ok<SignedTreeHeadResponse>, ProblemHttpResult> GetTreeHead(long treeSize, MerkleLogService log)
    {
        long size = log.TreeSize;
        if (treeSize < 0 || treeSize > size)
            return Problem($"tree_size must be between 0 and the current tree size ({size}).", StatusCodes.Status404NotFound);

        return TypedResults.Ok(ToResponse(log.GetTreeHead(treeSize)));
    }

    internal static Results<Ok<InclusionProofResponse>, ProblemHttpResult> GetInclusionProof(
        MerkleLogService log,
        [FromQuery(Name = "leaf_hash")] string? leafHash,
        [FromQuery(Name = "index")] long? index,
        [FromQuery(Name = "tree_size")] long? treeSize)
    {
        if ((leafHash is null) == (index is null))
            return Problem("Give exactly one of leaf_hash or index.");

        long size = log.TreeSize;
        long n = treeSize ?? size;
        if (n < 1 || n > size)
            return Problem($"tree_size must be between 1 and the current tree size ({size}).");

        if (leafHash is not null)
        {
            if (!TryDecodeHash(leafHash, out byte[] hash))
                return Problem($"leaf_hash must be a base64 (or base64url) encoded {MerkleHasher.HashSize}-byte hash.");

            index = log.FindIndexByLeafHash(hash);
            if (index is null)
                return Problem("No entry has this leaf hash.", StatusCodes.Status404NotFound);
        }

        if (index < 0 || index >= n)
            return Problem($"The entry index ({index}) must be lower than tree_size ({n}).");

        InclusionProof proof = log.GetInclusionProof(index!.Value, n);
        return TypedResults.Ok(new InclusionProofResponse(proof.LeafIndex, proof.TreeSize, proof.AuditPath));
    }

    internal static Results<Ok<ConsistencyProofResponse>, ProblemHttpResult> GetConsistencyProof(
        long first, long second, MerkleLogService log)
    {
        long size = log.TreeSize;
        if (first < 0 || first > second || second > size)
            return Problem($"Sizes must satisfy 0 <= first <= second <= the current tree size ({size}).");

        ConsistencyProof proof = log.GetConsistencyProof(first, second);
        return TypedResults.Ok(new ConsistencyProofResponse(proof.OldSize, proof.NewSize, proof.Path));
    }

    internal static Ok<ClusterResponse> GetCluster(IReplicationStatus status, MerkleLogService log)
    {
        ReplicationSnapshot s = status.GetSnapshot();
        return TypedResults.Ok(new ClusterResponse(
            s.Mode, s.Role, s.Node, s.Leader, s.Term, s.CommitIndex, s.AppliedIndex, log.TreeSize,
            s.Members.Select(m => new ClusterMemberResponse(m.Address, m.Status, m.IsLeader, m.IsLocal)).ToList()));
    }

    internal static Ok<LogInfoResponse> GetLogInfo(MerkleLogService log) =>
        TypedResults.Ok(new LogInfoResponse(log.LogId, log.PublicKey, "SHA-256", "Ed25519", log.TreeSize));

    private static EntryResponse ToResponse(LogEntry entry, byte[] leafHash) =>
        new(entry.Index, entry.ClientId, entry.ReceivedAt, entry.Source, entry.Text, leafHash);

    private static SignedTreeHeadResponse ToResponse(SignedTreeHead head) =>
        new(head.TreeSize, head.Timestamp.ToUnixTimeMilliseconds(), head.RootHash, head.Signature);

    private static ProblemHttpResult Problem(string detail, int status = StatusCodes.Status400BadRequest) =>
        TypedResults.Problem(detail: detail, statusCode: status);

    /// <summary>Checks that a text field is present, not blank, and not longer than <paramref name="maxBytes"/> in UTF-8.</summary>
    private static void CheckText(Dictionary<string, string[]> errors, string field, string? value, int maxBytes)
    {
        if (string.IsNullOrWhiteSpace(value))
            errors[field] = [$"{field} is required."];
        else if (Encoding.UTF8.GetByteCount(value) > maxBytes)
            errors[field] = [$"{field} must not exceed {maxBytes} bytes (UTF-8)."];
    }

    /// <summary>Decodes a hash given in base64 or base64url (which is safer in a query string).</summary>
    private static bool TryDecodeHash(string value, out byte[] hash)
    {
        // A '+' left unencoded in a query string arrives as a space.
        string base64 = value.Trim().Replace(' ', '+').Replace('-', '+').Replace('_', '/');
        base64 = base64.PadRight(base64.Length + (4 - base64.Length % 4) % 4, '=');

        byte[] buffer = new byte[base64.Length];
        if (Convert.TryFromBase64String(base64, buffer, out int written) && written == MerkleHasher.HashSize)
        {
            hash = buffer[..written];
            return true;
        }

        hash = [];
        return false;
    }
}
