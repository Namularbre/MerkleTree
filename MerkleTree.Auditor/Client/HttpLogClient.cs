using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace MerkleTree.Auditor.Client;

/// <summary>
/// <see cref="ILogClient"/> over the HTTP API of a replica (<c>/v1/...</c>, snake_case JSON, base64 hashes).
/// </summary>
/// <remarks>
/// The response shapes are declared here rather than taken from the API project, so the auditor depends only on the
/// wire format, as any third party would.
/// </remarks>
public sealed class HttpLogClient : ILogClient
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private readonly HttpClient _http;

    /// <param name="http">A client whose <see cref="HttpClient.BaseAddress"/> is the replica's base URL.</param>
    /// <param name="name">Name used in reports; defaults to the base address.</param>
    public HttpLogClient(HttpClient http, string? name = null)
    {
        ArgumentNullException.ThrowIfNull(http);
        if (http.BaseAddress is null) throw new ArgumentException("The HttpClient needs a BaseAddress.", nameof(http));
        _http = http;
        Name = name ?? http.BaseAddress.ToString().TrimEnd('/');
    }

    public string Name { get; }

    public async Task<byte[]> GetPublicKeyAsync(CancellationToken cancellationToken)
    {
        LogInfoDto info = await GetAsync<LogInfoDto>("v1/log-info", cancellationToken);
        return info.PublicKey ?? throw new LogProtocolException($"{Name}: /v1/log-info has no public_key.");
    }

    public async Task<SignedTreeHead> GetLatestTreeHeadAsync(CancellationToken cancellationToken)
    {
        SthDto sth = await GetAsync<SthDto>("v1/sth", cancellationToken);
        if (sth.RootHash is null || sth.Signature is null)
            throw new LogProtocolException($"{Name}: the tree head has no root_hash or signature.");
        return new SignedTreeHead(sth.TreeSize, sth.RootHash, DateTimeOffset.FromUnixTimeMilliseconds(sth.Timestamp), sth.Signature);
    }

    public async Task<ConsistencyProof> GetConsistencyProofAsync(long first, long second, CancellationToken cancellationToken)
    {
        ConsistencyDto dto = await GetAsync<ConsistencyDto>(
            Query("v1/proof/consistency", ("first", first), ("second", second)), cancellationToken);
        return new ConsistencyProof(ToInt(dto.First), ToInt(dto.Second), dto.ConsistencyPath ?? []);
    }

    public async Task<InclusionProof> GetInclusionProofAsync(long index, long treeSize, CancellationToken cancellationToken)
    {
        InclusionDto dto = await GetAsync<InclusionDto>(
            Query("v1/proof/inclusion", ("index", index), ("tree_size", treeSize)), cancellationToken);
        return new InclusionProof(ToInt(dto.LeafIndex), ToInt(dto.TreeSize), dto.AuditPath ?? []);
    }

    public async Task<RemoteEntry> GetEntryAsync(long index, CancellationToken cancellationToken) =>
        ToEntry(await GetAsync<EntryDto>($"v1/entries/{index.ToString(CultureInfo.InvariantCulture)}", cancellationToken));

    public async Task<IReadOnlyList<RemoteEntry>> GetEntriesAsync(long start, long end, CancellationToken cancellationToken)
    {
        EntriesDto dto = await GetAsync<EntriesDto>(Query("v1/entries", ("start", start), ("end", end)), cancellationToken);
        return (dto.Entries ?? []).Select(ToEntry).ToList();
    }

    private async Task<T> GetAsync<T>(string path, CancellationToken cancellationToken)
    {
        HttpResponseMessage response;
        try
        {
            response = await _http.GetAsync(path, cancellationToken);
        }
        catch (HttpRequestException e)
        {
            throw new LogUnreachableException($"{Name}: {e.Message}", e);
        }
        catch (TaskCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new LogUnreachableException($"{Name}: timeout on {path}.", e);
        }

        using (response)
        {
            if ((int)response.StatusCode >= 500 || response.StatusCode == HttpStatusCode.TooManyRequests)
                throw new LogUnreachableException($"{Name}: {path} answered {(int)response.StatusCode}.");
            if (!response.IsSuccessStatusCode)
            {
                string detail = await SafeReadAsync(response, cancellationToken);
                throw new LogProtocolException($"{Name}: {path} answered {(int)response.StatusCode}. {detail}".Trim());
            }

            try
            {
                return await response.Content.ReadFromJsonAsync<T>(Json, cancellationToken)
                       ?? throw new LogProtocolException($"{Name}: {path} returned an empty body.");
            }
            catch (JsonException e)
            {
                throw new LogProtocolException($"{Name}: {path} returned malformed JSON ({e.Message}).", e);
            }
            catch (HttpRequestException e)
            {
                throw new LogUnreachableException($"{Name}: {e.Message}", e);
            }
        }
    }

    private static async Task<string> SafeReadAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            string body = await response.Content.ReadAsStringAsync(cancellationToken);
            return body.Length > 300 ? body[..300] : body;
        }
        catch (Exception)
        {
            return "";
        }
    }

    private static string Query(string path, params (string Name, long Value)[] parameters) =>
        path + "?" + string.Join('&', parameters.Select(p => $"{p.Name}={p.Value.ToString(CultureInfo.InvariantCulture)}"));

    private int ToInt(long value) =>
        value is >= 0 and <= int.MaxValue ? (int)value : throw new LogProtocolException($"{Name}: size {value} out of range.");

    private RemoteEntry ToEntry(EntryDto e)
    {
        if (e.Source is null || e.Text is null || e.LeafHash is null)
            throw new LogProtocolException($"{Name}: entry {e.Index} is missing fields.");
        return new RemoteEntry(new LogEntry(e.Index, e.ClientId, e.ReceivedAt, e.Source, e.Text), e.LeafHash);
    }

    private sealed record LogInfoDto(byte[]? LogId, byte[]? PublicKey, string? HashAlgorithm, string? SignatureAlgorithm, long TreeSize);

    private sealed record SthDto(long TreeSize, long Timestamp, byte[]? RootHash, byte[]? Signature);

    private sealed record ConsistencyDto(long First, long Second, List<byte[]>? ConsistencyPath);

    private sealed record InclusionDto(long LeafIndex, long TreeSize, List<byte[]>? AuditPath);

    private sealed record EntryDto(long Index, Guid ClientId, DateTimeOffset ReceivedAt, string? Source, string? Text, byte[]? LeafHash);

    private sealed record EntriesDto(List<EntryDto>? Entries);
}
