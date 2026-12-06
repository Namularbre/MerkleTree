using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using MerkleTree.Api.Contracts;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using NSec.Cryptography;

namespace MerkleTree.Api.Tests;

public class ApiTests : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private readonly TestLog.TempDir _dir = new();
    private readonly WebApplicationFactory<Program> _factory;
    private readonly HttpClient _client;

    public ApiTests()
    {
        _factory = CreateFactory(_dir.Path);
        _client = _factory.CreateClient();
        _client.DefaultRequestHeaders.Add(TestLog.ApiKeyHeader, TestLog.ApiKey);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
        _dir.Dispose();
    }

    private static WebApplicationFactory<Program> CreateFactory(string dataDir) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(TestLog.SigningKey))
            .UseSetting("MerkleLog:DataDir", dataDir)
            .UseSetting("Auth:ApiKeys:test", TestLog.ApiKeyHash)
            .UseSetting("MerkleLog:MaxEntriesPerPage", "3"));

    private async Task<AppendEntryResponse> AppendAsync(string text, Guid? clientId = null)
    {
        HttpResponseMessage response = await _client.PostAsJsonAsync("/v1/entries",
            new AppendEntryRequest("test", text, clientId), Json);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<AppendEntryResponse>(Json))!;
    }

    private async Task<T> GetAsync<T>(string url) => (await _client.GetFromJsonAsync<T>(url, Json))!;

    private static string Url(byte[] hash) => Uri.EscapeDataString(Convert.ToBase64String(hash));

    [Fact]
    public async Task Health_IsUp()
    {
        Assert.True((await GetAsync<HealthResponse>("/health")).Status);
        Assert.Equal(HttpStatusCode.OK, (await _client.GetAsync("/health/ready")).StatusCode);
    }

    [Fact]
    public async Task PostEntry_Returns201WithIndexAndLocation()
    {
        HttpResponseMessage response = await _client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("web-1", "hello", null), Json);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("/v1/entries/0", response.Headers.Location?.ToString());
        AppendEntryResponse body = (await response.Content.ReadFromJsonAsync<AppendEntryResponse>(Json))!;
        Assert.Equal(0, body.Index);
        Assert.Equal(1, body.TreeSize);
        Assert.Equal(MerkleHasher.HashSize, body.LeafHash.Length);

        // The JSON is snake_case.
        string raw = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"leaf_hash\"", raw);
    }

    [Fact]
    public async Task PostEntry_RetryWithSameClientId_Returns200AndTheSameEntry()
    {
        Guid clientId = Guid.CreateVersion7();
        AppendEntryResponse first = await AppendAsync("once", clientId);

        HttpResponseMessage retry = await _client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("test", "once", clientId), Json);

        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
        Assert.Equal(first.Index, (await retry.Content.ReadFromJsonAsync<AppendEntryResponse>(Json))!.Index);
        Assert.Equal(1, (await GetAsync<SignedTreeHeadResponse>("/v1/sth")).TreeSize);
    }

    [Theory]
    [InlineData(null, "text")]
    [InlineData("source", null)]
    [InlineData(" ", "text")]
    public async Task PostEntry_MissingFields_Returns400(string? source, string? text)
    {
        HttpResponseMessage response = await _client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest(source, text, null), Json);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostEntry_TooLongSource_Returns400()
    {
        HttpResponseMessage response = await _client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest(new string('a', 256), "t", null), Json);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Sth_IsSignedWithThePublishedKey()
    {
        await AppendAsync("a");
        await AppendAsync("b");

        LogInfoResponse info = await GetAsync<LogInfoResponse>("/v1/log-info");
        SignedTreeHeadResponse sth = await GetAsync<SignedTreeHeadResponse>("/v1/sth");

        var publicKey = PublicKey.Import(SignatureAlgorithm.Ed25519, info.PublicKey, KeyBlobFormat.RawPublicKey);
        var head = new SignedTreeHead(sth.TreeSize, sth.RootHash, DateTimeOffset.FromUnixTimeMilliseconds(sth.Timestamp), sth.Signature);
        Assert.Equal(2, sth.TreeSize);
        Assert.True(TreeHeadSigner.Verify(publicKey, head));
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(info.PublicKey), info.LogId);
    }

    [Fact]
    public async Task Sth_OfEmptyTree_IsTheHashOfTheEmptyString()
    {
        SignedTreeHeadResponse sth = await GetAsync<SignedTreeHeadResponse>("/v1/sth");

        Assert.Equal(0, sth.TreeSize);
        Assert.Equal(System.Security.Cryptography.SHA256.HashData([]), sth.RootHash);
    }

    [Fact]
    public async Task Sth_OfPastSize_KeepsItsRoot()
    {
        await AppendAsync("a");
        SignedTreeHeadResponse atOne = await GetAsync<SignedTreeHeadResponse>("/v1/sth");
        await AppendAsync("b");

        SignedTreeHeadResponse past = await GetAsync<SignedTreeHeadResponse>("/v1/sth/1");

        Assert.Equal(atOne.RootHash, past.RootHash);
        Assert.Equal(HttpStatusCode.NotFound, (await _client.GetAsync("/v1/sth/3")).StatusCode);
    }

    [Fact]
    public async Task InclusionProof_ByLeafHashOrIndex_VerifiesAgainstTheSth()
    {
        var appended = new List<AppendEntryResponse>();
        for (int i = 0; i < 7; i++) appended.Add(await AppendAsync($"entry {i}"));
        SignedTreeHeadResponse sth = await GetAsync<SignedTreeHeadResponse>("/v1/sth");

        foreach (AppendEntryResponse entry in appended)
        {
            InclusionProofResponse byHash = await GetAsync<InclusionProofResponse>(
                $"/v1/proof/inclusion?leaf_hash={Url(entry.LeafHash)}&tree_size={sth.TreeSize}");
            InclusionProofResponse byIndex = await GetAsync<InclusionProofResponse>($"/v1/proof/inclusion?index={entry.Index}");

            var proof = new InclusionProof((int)byHash.LeafIndex, (int)byHash.TreeSize, [.. byHash.AuditPath]);
            Assert.Equal(entry.Index, byHash.LeafIndex);
            Assert.True(MerkleVerifier.VerifyInclusion(entry.LeafHash, proof, sth.RootHash));
            Assert.Equal(byHash.AuditPath, byIndex.AuditPath);
        }
    }

    [Fact]
    public async Task InclusionProof_AcceptsBase64Url()
    {
        AppendEntryResponse entry = await AppendAsync("a");
        string base64Url = Convert.ToBase64String(entry.LeafHash).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        HttpResponseMessage response = await _client.GetAsync($"/v1/proof/inclusion?leaf_hash={base64Url}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("/v1/proof/inclusion", HttpStatusCode.BadRequest)]                       // neither leaf_hash nor index
    [InlineData("/v1/proof/inclusion?index=0&leaf_hash=AAAA", HttpStatusCode.BadRequest)] // both
    [InlineData("/v1/proof/inclusion?leaf_hash=not-a-hash", HttpStatusCode.BadRequest)]
    [InlineData("/v1/proof/inclusion?index=5", HttpStatusCode.BadRequest)]
    [InlineData("/v1/proof/inclusion?index=0&tree_size=9", HttpStatusCode.BadRequest)]
    [InlineData("/v1/proof/inclusion?leaf_hash=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D", HttpStatusCode.NotFound)]
    public async Task InclusionProof_InvalidRequests(string url, HttpStatusCode expected)
    {
        await AppendAsync("a");

        Assert.Equal(expected, (await _client.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task ConsistencyProof_BetweenEveryPairOfSizes_Verifies()
    {
        var roots = new List<byte[]> { (await GetAsync<SignedTreeHeadResponse>("/v1/sth")).RootHash };
        for (int i = 0; i < 6; i++)
        {
            await AppendAsync($"entry {i}");
            roots.Add((await GetAsync<SignedTreeHeadResponse>("/v1/sth")).RootHash);
        }

        for (int m = 0; m < roots.Count; m++)
        for (int n = m; n < roots.Count; n++)
        {
            ConsistencyProofResponse r = await GetAsync<ConsistencyProofResponse>($"/v1/proof/consistency?first={m}&second={n}");
            var proof = new ConsistencyProof((int)r.First, (int)r.Second, [.. r.ConsistencyPath]);
            Assert.True(MerkleVerifier.VerifyConsistency(roots[m], roots[n], proof), $"m={m}, n={n}");
        }
    }

    [Theory]
    [InlineData("/v1/proof/consistency?first=2&second=1")]
    [InlineData("/v1/proof/consistency?first=0&second=5")]
    [InlineData("/v1/proof/consistency?first=-1&second=1")]
    [InlineData("/v1/proof/consistency?first=0")]
    public async Task ConsistencyProof_InvalidSizes_Return400(string url)
    {
        await AppendAsync("a");

        Assert.Equal(HttpStatusCode.BadRequest, (await _client.GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task Entries_AreReturnedInRangesClampedToOnePage()
    {
        for (int i = 0; i < 5; i++) await AppendAsync($"entry {i}");

        EntriesResponse page = await GetAsync<EntriesResponse>("/v1/entries?start=1&end=100");

        Assert.Equal([1L, 2L, 3L], page.Entries.Select(e => e.Index));
        Assert.Equal("entry 1", page.Entries[0].Text);
        Assert.Equal(HttpStatusCode.BadRequest, (await _client.GetAsync("/v1/entries?start=5&end=6")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _client.GetAsync("/v1/entries?start=2&end=1")).StatusCode);
    }

    [Fact]
    public async Task Entry_ByIndex_MatchesItsLeafHash()
    {
        AppendEntryResponse appended = await AppendAsync("hello");

        EntryResponse entry = await GetAsync<EntryResponse>("/v1/entries/0");

        var logEntry = new LogEntry(entry.Index, entry.ClientId, entry.ReceivedAt, entry.Source, entry.Text);
        Assert.Equal(appended.LeafHash, MerkleHasher.LeafHash(logEntry.ToCanonicalBytes()));
        Assert.Equal(HttpStatusCode.NotFound, (await _client.GetAsync("/v1/entries/1")).StatusCode);
    }

    [Fact]
    public async Task Restart_KeepsTheEntriesAndTheRoot()
    {
        await AppendAsync("a");
        await AppendAsync("b");
        SignedTreeHeadResponse before = await GetAsync<SignedTreeHeadResponse>("/v1/sth");
        _client.Dispose();
        await _factory.DisposeAsync();

        await using WebApplicationFactory<Program> restarted = CreateFactory(_dir.Path);
        using HttpClient client = restarted.CreateClient();
        SignedTreeHeadResponse after = (await client.GetFromJsonAsync<SignedTreeHeadResponse>("/v1/sth", Json))!;

        Assert.Equal(before.TreeSize, after.TreeSize);
        Assert.Equal(before.RootHash, after.RootHash);
    }

    [Fact]
    public void MissingSigningKey_OutsideDevelopment_FailsAtStartup()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", ""));

        Assert.Throws<InvalidOperationException>(() => factory.CreateClient());
    }
}
