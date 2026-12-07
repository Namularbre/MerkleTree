using MerkleTree.Auditor.Auditing;
using MerkleTree.Auditor.Client;
using Microsoft.Extensions.Logging.Abstractions;

namespace MerkleTree.Auditor.Tests;

internal sealed class RecordingAlertSink : IAlertSink
{
    public List<Alert> Alerts { get; } = [];

    public Task RaiseAsync(Alert alert, CancellationToken cancellationToken)
    {
        Alerts.Add(alert);
        return Task.CompletedTask;
    }
}

/// <summary>A new empty directory under the temp folder, deleted when disposed.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("merkle-auditor-tests-").FullName;

    public void Dispose() => Directory.Delete(Path, recursive: true);
}

internal static class Auditors
{
    public static AuditorOptions Options(string dataDir, Action<AuditorOptions>? configure = null)
    {
        var options = new AuditorOptions
        {
            Replicas = ["http://unused"],
            DataDir = dataDir,
            InclusionSamples = 3,
            FullAuditEvery = 0,
            StaleAfterRounds = 2,
        };
        configure?.Invoke(options);
        return options;
    }

    public static LogAuditor Create(
        IEnumerable<ILogClient> replicas, AuditorOptions options, IAlertSink? sink = null) =>
        new([.. replicas], options, new AuditStateStore(options.DataDir), sink ?? new RecordingAlertSink(),
            TimeProvider.System, NullLogger<LogAuditor>.Instance, new Random(42));

    public static IEnumerable<Finding> Of(this AuditReport report, FindingKind kind) =>
        report.Findings.Where(f => f.Kind == kind);
}
