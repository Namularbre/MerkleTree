extern alias api;

using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using MerkleTree.Auditor.Auditing;
using MerkleTree.Auditor.Client;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using ApiKeyAuthenticationHandler = api::MerkleTree.Api.Auth.ApiKeyAuthenticationHandler;
using ApiKeyStore = api::MerkleTree.Api.Auth.ApiKeyStore;
using ApiProgram = api::Program;

namespace MerkleTree.Auditor.Tests;

/// <summary>
/// The auditor against the real API (standalone mode, file storage), through HTTP: checks the wire format,
/// and the demo scenario "someone edits the log file on the replica's disk".
/// </summary>
public sealed class EndToEndTests : IDisposable
{
    private const string WriterKey = "test-writer-key";
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private readonly byte[] _signingKey = RandomNumberGenerator.GetBytes(32);
    private readonly TempDir _logDir = new();
    private readonly TempDir _auditorDir = new();

    public void Dispose()
    {
        _logDir.Dispose();
        _auditorDir.Dispose();
    }

    private WebApplicationFactory<ApiProgram> StartLog() =>
        new WebApplicationFactory<ApiProgram>().WithWebHostBuilder(b => b
            .UseEnvironment("Production")
            .UseSetting("MerkleLog:SigningKey", Convert.ToBase64String(_signingKey))
            .UseSetting("MerkleLog:DataDir", _logDir.Path)
            .UseSetting("MerkleLog:MaxEntriesPerPage", "4")
            .UseSetting("Auth:ApiKeys:test", ApiKeyStore.HashKey(WriterKey)));

    private static async Task AppendAsync(WebApplicationFactory<ApiProgram> log, int count, int from = 0)
    {
        using HttpClient client = log.CreateClient();
        client.DefaultRequestHeaders.Add(ApiKeyAuthenticationHandler.HeaderName, WriterKey);
        for (int i = from; i < from + count; i++)
        {
            HttpResponseMessage response = await client.PostAsJsonAsync("/v1/entries",
                new { source = "web-1/MyShop.Web", text = $"POST /cart/checkout 302 order={i}" }, Json);
            response.EnsureSuccessStatusCode();
        }
    }

    private LogAuditor Auditor(WebApplicationFactory<ApiProgram> log, Action<AuditorOptions>? configure = null) =>
        Auditors.Create([new HttpLogClient(log.CreateClient(), "http://replica-0")],
            Auditors.Options(_auditorDir.Path, o => { o.FullAuditEvery = 1; o.InclusionSamples = 5; configure?.Invoke(o); }));

    [Fact]
    public async Task RealApi_IsVerifiedOverHttp()
    {
        await using WebApplicationFactory<ApiProgram> log = StartLog();
        await AppendAsync(log, 9);

        AuditReport report = await Auditor(log).RunRoundAsync(CancellationToken.None);

        Assert.Equal("ok", report.Status);
        Assert.Empty(report.Findings);
        Assert.Equal(9, report.Checkpoint!.TreeSize);
        Assert.True(report.Replicas[0].FullAudit);
    }

    [Fact]
    public async Task RealApi_LogFileEditedOnDisk_IsDetectedAfterTheRestart()
    {
        await using (WebApplicationFactory<ApiProgram> log = StartLog())
        {
            await AppendAsync(log, 6);
            Assert.Equal("ok", (await Auditor(log).RunRoundAsync(CancellationToken.None)).Status);
        }

        // The attacker edits entry 2 in the file, keeping it valid JSON, then the replica restarts and re-signs.
        string file = Path.Combine(_logDir.Path, "entries.jsonl");
        File.WriteAllText(file, File.ReadAllText(file).Replace("order=2", "order=X"));

        await using (WebApplicationFactory<ApiProgram> log = StartLog())
        {
            await AppendAsync(log, 2, from: 6);
            AuditReport report = await Auditor(log).RunRoundAsync(CancellationToken.None);

            Assert.Equal("critical", report.Status);
            Assert.Single(report.Of(FindingKind.InconsistentHistory));
        }
    }

    [Fact]
    public async Task RealApi_LogFileTruncated_IsARollback()
    {
        await using (WebApplicationFactory<ApiProgram> log = StartLog())
        {
            await AppendAsync(log, 5);
            await Auditor(log).RunRoundAsync(CancellationToken.None);
        }

        string file = Path.Combine(_logDir.Path, "entries.jsonl");
        File.WriteAllLines(file, File.ReadAllLines(file).Take(3));

        await using (WebApplicationFactory<ApiProgram> log = StartLog())
        {
            AuditReport report = await Auditor(log).RunRoundAsync(CancellationToken.None);
            Assert.Single(report.Of(FindingKind.Rollback));
        }
    }

    [Fact]
    public async Task UnreachableUrl_IsReportedAsUnreachable()
    {
        var client = new HttpLogClient(new HttpClient { BaseAddress = new Uri("http://127.0.0.1:1/"), Timeout = TimeSpan.FromSeconds(2) });

        await Assert.ThrowsAsync<LogUnreachableException>(() => client.GetLatestTreeHeadAsync(CancellationToken.None));
    }

    [Fact]
    public async Task RefusedProofRequest_IsAProtocolError()
    {
        await using WebApplicationFactory<ApiProgram> log = StartLog();
        await AppendAsync(log, 2);
        var client = new HttpLogClient(log.CreateClient());

        await Assert.ThrowsAsync<LogProtocolException>(() => client.GetConsistencyProofAsync(1, 50, CancellationToken.None));
    }
}
