using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using MerkleTree.Api.Contracts;
using MerkleTree.Api.Replication;
using MerkleTree.BLL.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace MerkleTree.Api.Tests;

/// <summary>
/// The HTTP side of replication: a follower forwards writes to the leader, and the API answers 503 without a leader.
/// The Raft writer is replaced by a fake here; the real cluster is tested in MerkleTree.Raft.Tests.
/// </summary>
public class ReplicationApiTests : IDisposable
{
    private readonly List<IDisposable> _disposables = [];

    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private static readonly Uri Leader = new("http://merkle-log-1.merkle-log:8080");

    [Fact]
    public async Task A_follower_forwards_the_write_to_the_leader_with_the_api_key()
    {
        var leader = new StubLeader(HttpStatusCode.Created, """{"index":7}""", "/v1/entries/7");
        using HttpClient client = CreateClient(new ThrowingWriter(new NotLeaderException(Leader)), leader);

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("shop", "paid", null), Json);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("/v1/entries/7", response.Headers.Location?.OriginalString);
        Assert.Equal("""{"index":7}""", await response.Content.ReadAsStringAsync());

        HttpRequestMessage forwarded = Assert.Single(leader.Requests);
        Assert.Equal(new Uri(Leader, "v1/entries"), forwarded.RequestUri);
        Assert.Equal(TestLog.ApiKey, forwarded.Headers.GetValues(TestLog.ApiKeyHeader).Single());
        Assert.True(forwarded.Headers.Contains(LeaderForwarder.ForwardedHeader));
        Assert.Contains("\"text\":\"paid\"", leader.Bodies.Single());
    }

    [Fact]
    public async Task The_leaders_errors_are_passed_back_to_the_client()
    {
        var leader = new StubLeader(HttpStatusCode.Unauthorized, "", null);
        using HttpClient client = CreateClient(new ThrowingWriter(new NotLeaderException(Leader)), leader);

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("shop", "x", null), Json);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_write_is_forwarded_at_most_once()
    {
        var leader = new StubLeader(HttpStatusCode.Created, "{}", null);
        using HttpClient client = CreateClient(new ThrowingWriter(new NotLeaderException(Leader)), leader);
        client.DefaultRequestHeaders.Add(LeaderForwarder.ForwardedHeader, "1");

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("shop", "x", null), Json);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Empty(leader.Requests);
    }

    [Fact]
    public async Task An_unreachable_leader_gives_a_503()
    {
        var leader = new StubLeader(new HttpRequestException("connection refused"));
        using HttpClient client = CreateClient(new ThrowingWriter(new NotLeaderException(Leader)), leader);

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("shop", "x", null), Json);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);
    }

    [Fact]
    public async Task Without_a_quorum_writes_get_a_503_with_retry_after()
    {
        using HttpClient client = CreateClient(new ThrowingWriter(new LogUnavailableException("no majority")), new StubLeader(HttpStatusCode.OK, "", null));

        HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries", new AppendEntryRequest("shop", "x", null), Json);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(1), response.Headers.RetryAfter?.Delta);
        Assert.Contains("no majority", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task A_standalone_log_reports_itself_as_its_own_leader()
    {
        using var dir = new TestLog.TempDir();
        await using WebApplicationFactory<Program> factory = Factory(dir.Path);
        using HttpClient client = factory.CreateClient();

        ClusterResponse cluster = (await client.GetFromJsonAsync<ClusterResponse>("/v1/cluster", Json))!;

        Assert.Equal("standalone", cluster.Mode);
        Assert.Equal("leader", cluster.Role);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/ready")).StatusCode);
    }

    private static WebApplicationFactory<Program> Factory(string dataDir) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(TestLog.SigningKey))
            .UseSetting("MerkleLog:DataDir", dataDir)
            .UseSetting("Auth:ApiKeys:test", TestLog.ApiKeyHash));

    public void Dispose()
    {
        foreach (IDisposable disposable in Enumerable.Reverse(_disposables)) disposable.Dispose();
    }

    private HttpClient CreateClient(ILogWriter writer, StubLeader leader)
    {
        var dir = new TestLog.TempDir();
        _disposables.Add(dir);
        WebApplicationFactory<Program> factory = Factory(dir.Path).WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.AddSingleton(writer);
            services.AddHttpClient(LeaderForwarder.HttpClientName).ConfigurePrimaryHttpMessageHandler(() => leader);
        }));
        _disposables.Add(factory);
        HttpClient client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(TestLog.ApiKeyHeader, TestLog.ApiKey);
        return client;
    }

    private sealed class ThrowingWriter(Exception error) : ILogWriter
    {
        public Task<AppendResult> AppendAsync(string source, string text, Guid? clientId, CancellationToken cancellationToken = default) =>
            Task.FromException<AppendResult>(error);
    }

    /// <summary>Plays the leader's API: records the forwarded requests and returns a fixed answer.</summary>
    private sealed class StubLeader : HttpMessageHandler
    {
        private readonly Func<HttpResponseMessage> _answer;

        public StubLeader(HttpStatusCode status, string body, string? location) =>
            _answer = () =>
            {
                var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
                if (location is not null) response.Headers.Location = new Uri(location, UriKind.Relative);
                return response;
            };

        public StubLeader(Exception error) => _answer = () => throw error;

        public List<HttpRequestMessage> Requests { get; } = [];

        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            Bodies.Add(request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
            return _answer();
        }
    }
}
