using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using MerkleTree.Api.Auth;
using MerkleTree.Api.Contracts;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace MerkleTree.Api.Tests;

/// <summary>Writes need a writer API key; reads and proofs stay public so that anyone can audit the log.</summary>
public class AuthTests : IDisposable
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private const string ShopKey = "shop-key-0123456789";
    private const string AgentKey = "agent-key-9876543210";

    private readonly WebApplicationFactory<Program> _factory;
    private readonly HttpClient _client;

    public AuthTests()
    {
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(TestLog.SigningKey))
            .UseSetting("Auth:ApiKeys:shop", ApiKeyStore.HashKey(ShopKey))
            .UseSetting("Auth:ApiKeys:agent", ApiKeyStore.HashKey(AgentKey).ToUpperInvariant()));
        _client = _factory.CreateClient();
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private Task<HttpResponseMessage> PostAsync(string? key, string text = "hello")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/v1/entries")
        {
            Content = JsonContent.Create(new AppendEntryRequest("web-1", text, null), options: Json),
        };
        if (key is not null) request.Headers.Add(ApiKeyAuthenticationHandler.HeaderName, key);
        return _client.SendAsync(request);
    }

    [Fact]
    public async Task PostEntry_WithoutKey_Returns401AndAppendsNothing()
    {
        HttpResponseMessage response = await PostAsync(key: null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, h => h.Scheme == ApiKeyAuthenticationHandler.SchemeName);
        SignedTreeHeadResponse sth = (await _client.GetFromJsonAsync<SignedTreeHeadResponse>("/v1/sth", Json))!;
        Assert.Equal(0, sth.TreeSize);
    }

    [Theory]
    [InlineData("wrong-key")]
    [InlineData("")]
    [InlineData("shop-key-012345678")] // one character short
    public async Task PostEntry_WithInvalidKey_Returns401(string key)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostAsync(key)).StatusCode);
    }

    [Fact]
    public async Task PostEntry_KeyHashInsteadOfKey_Returns401()
    {
        // Someone who reads the configuration only knows the hash, which is not a valid key.
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostAsync(ApiKeyStore.HashKey(ShopKey))).StatusCode);
    }

    [Theory]
    [InlineData(ShopKey)]
    [InlineData(AgentKey)] // its hash is configured in upper case
    public async Task PostEntry_WithAnyConfiguredKey_Returns201(string key)
    {
        Assert.Equal(HttpStatusCode.Created, (await PostAsync(key)).StatusCode);
    }

    [Fact]
    public async Task Reads_AndProofs_DoNotNeedAKey()
    {
        Assert.Equal(HttpStatusCode.Created, (await PostAsync(ShopKey, "a")).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await PostAsync(ShopKey, "b")).StatusCode);

        string[] urls =
        [
            "/health", "/v1/sth", "/v1/sth/1", "/v1/entries?start=0&end=1", "/v1/entries/0",
            "/v1/proof/inclusion?index=0", "/v1/proof/consistency?first=1&second=2", "/v1/log-info",
        ];
        foreach (string url in urls)
            Assert.True((await _client.GetAsync(url)).StatusCode == HttpStatusCode.OK, url);
    }

    [Fact]
    public void NoApiKey_OutsideDevelopment_FailsAtStartup()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(TestLog.SigningKey)));

        InvalidOperationException e = Assert.Throws<InvalidOperationException>(() => factory.CreateClient());
        Assert.Contains("Auth:ApiKeys", e.Message);
    }

    [Theory]
    [InlineData("not-hex")]
    [InlineData("abcd")] // hex but not 32 bytes
    public void InvalidKeyHash_FailsAtStartup(string hash)
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(TestLog.SigningKey))
            .UseSetting("Auth:ApiKeys:shop", hash));

        Assert.Throws<InvalidOperationException>(() => factory.CreateClient());
    }

    [Fact]
    public async Task Development_WithoutApiKey_StillProtectsWrites()
    {
        // A random key is generated (and logged), it is never "open to everyone".
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.UseEnvironment("Development"));
        using HttpClient client = factory.CreateClient();

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("web-1", "x", null), Json);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task OpenApi_DeclaresTheKeyOnWritesOnly()
    {
        await using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b => b.UseEnvironment("Development"));
        using HttpClient client = factory.CreateClient();

        using JsonDocument doc = JsonDocument.Parse(await client.GetStringAsync("/openapi/v1.json"));
        JsonElement root = doc.RootElement;

        JsonElement scheme = root.GetProperty("components").GetProperty("securitySchemes").GetProperty("ApiKey");
        Assert.Equal("X-Api-Key", scheme.GetProperty("name").GetString());
        Assert.True(root.GetProperty("paths").GetProperty("/v1/entries").GetProperty("post").TryGetProperty("security", out _));
        Assert.False(root.GetProperty("paths").GetProperty("/v1/entries").GetProperty("get").TryGetProperty("security", out _));
    }
}

public class ApiKeyStoreTests
{
    [Fact]
    public void TryFindWriter_ReturnsTheOwnerOfTheKey()
    {
        var store = new ApiKeyStore([new("a", ApiKeyStore.HashKey("key-a")), new("b", ApiKeyStore.HashKey("key-b"))]);

        Assert.True(store.TryFindWriter("key-b", out string name));
        Assert.Equal("b", name);
        Assert.False(store.TryFindWriter("key-c", out _));
        Assert.Equal(2, store.Count);
    }

    [Fact]
    public void HashKey_IsTheHexSha256()
    {
        // printf '%s' abc | sha256sum
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", ApiKeyStore.HashKey("abc"));
    }

    [Fact]
    public void EmptyWriterName_IsRejected()
    {
        Assert.Throws<InvalidOperationException>(() => new ApiKeyStore([new(" ", ApiKeyStore.HashKey("k"))]));
    }
}
