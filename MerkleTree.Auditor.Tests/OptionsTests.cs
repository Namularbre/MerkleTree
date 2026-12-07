using Microsoft.Extensions.Configuration;

namespace MerkleTree.Auditor.Tests;

public class OptionsTests
{
    [Theory]
    [InlineData("10s", 10_000)]
    [InlineData("500ms", 500)]
    [InlineData("2m", 120_000)]
    [InlineData("1h", 3_600_000)]
    [InlineData("1.5s", 1_500)]
    [InlineData("30", 30_000)]
    [InlineData("00:00:05", 5_000)]
    public void Duration_Parses(string value, double expectedMs) =>
        Assert.Equal(TimeSpan.FromMilliseconds(expectedMs), Duration.Parse(value));

    [Theory]
    [InlineData("")]
    [InlineData("soon")]
    [InlineData("10x")]
    public void Duration_RejectsGarbage(string value) => Assert.False(Duration.TryParse(value, out _));

    [Fact]
    public void FlatEnvironmentVariables_FillTheOptions()
    {
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["LOG_REPLICAS"] = "http://log-replica-0.log-replica:8080, http://log-replica-1.log-replica:8080",
            ["AUDIT_INTERVAL"] = "10s",
            ["DATA_DIR"] = "/data",
            ["ALERT_WEBHOOK_URL"] = "http://hooks/alerts",
        }).Build();

        var options = new AuditorOptions();
        options.ApplyFlatSettings(config);

        Assert.Equal(["http://log-replica-0.log-replica:8080", "http://log-replica-1.log-replica:8080"], options.Replicas);
        Assert.Equal(TimeSpan.FromSeconds(10), options.GetInterval());
        Assert.Equal("/data", options.DataDir);
        Assert.Equal("http://hooks/alerts", options.AlertWebhookUrl);
        Assert.Empty(options.Validate());
    }

    [Fact]
    public void SectionValues_WinOverFlatVariables()
    {
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["LOG_REPLICAS"] = "http://a:8080",
            ["AUDIT_INTERVAL"] = "10s",
            ["Auditor:Interval"] = "3s",
        }).Build();

        var options = new AuditorOptions { Replicas = ["http://b:8080"], Interval = "3s" };
        options.ApplyFlatSettings(config);

        Assert.Equal(["http://b:8080"], options.Replicas);
        Assert.Equal(TimeSpan.FromSeconds(3), options.GetInterval());
    }

    [Fact]
    public void Validate_ReportsEveryProblem()
    {
        var options = new AuditorOptions
        {
            Replicas = ["not-a-url", "http://a", "http://a"],
            Interval = "0s",
            PublicKey = "AAAA",
            InclusionSamples = -1,
        };

        List<string> errors = options.Validate().ToList();

        Assert.Contains(errors, e => e.Contains("not-a-url"));
        Assert.Contains(errors, e => e.Contains("duplicates"));
        Assert.Contains(errors, e => e.StartsWith("Interval"));
        Assert.Contains(errors, e => e.StartsWith("PublicKey"));
        Assert.Contains(errors, e => e.StartsWith("InclusionSamples"));
        Assert.Contains(new AuditorOptions().Validate(), e => e.Contains("No replica"));
    }
}
