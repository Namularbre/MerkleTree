using System.Globalization;
using System.Text;

namespace MerkleTree.Auditor.Auditing;

/// <summary>Prometheus text exposition of the auditor's state (<c>GET /metrics</c>).</summary>
public static class Metrics
{
    public static string Render(LogAuditor auditor)
    {
        var sb = new StringBuilder();
        AuditReport? report = auditor.LastReport;

        Line(sb, "merkle_auditor_rounds_total", "counter", "Audit rounds completed.", report?.Round ?? 0);
        if (report is not null)
        {
            Line(sb, "merkle_auditor_last_round_timestamp_seconds", "gauge", "Unix time of the last completed round.",
                report.CompletedAt.ToUnixTimeMilliseconds() / 1000.0);
            Line(sb, "merkle_auditor_status", "gauge", "Result of the last round: 0 ok, 1 warning, 2 critical.",
                report.Status switch { "ok" => 0, "warning" => 1, _ => 2 });
            Line(sb, "merkle_auditor_checkpoint_tree_size", "gauge", "Size of the largest verified tree head.",
                report.Checkpoint?.TreeSize ?? 0);

            Header(sb, "merkle_auditor_replica_up", "gauge", "1 if the replica's tree head was fetched and verified.");
            foreach (ReplicaReport r in report.Replicas)
                sb.Append(CultureInfo.InvariantCulture, $"merkle_auditor_replica_up{{replica=\"{Escape(r.Replica)}\"}} {(r.Status is "ok" or "warning" ? 1 : 0)}\n");

            Header(sb, "merkle_auditor_replica_tree_size", "gauge", "Tree size signed by the replica.");
            foreach (ReplicaReport r in report.Replicas.Where(r => r.TreeSize is not null))
                sb.Append(CultureInfo.InvariantCulture, $"merkle_auditor_replica_tree_size{{replica=\"{Escape(r.Replica)}\"}} {r.TreeSize}\n");

            Header(sb, "merkle_auditor_findings", "gauge", "Problems found in the last round, by kind.");
            foreach (var group in report.Findings.GroupBy(f => f.Kind))
                sb.Append(CultureInfo.InvariantCulture, $"merkle_auditor_findings{{kind=\"{group.Key}\"}} {group.Count()}\n");
        }

        Header(sb, "merkle_auditor_alerts_total", "counter", "Alerts raised since the auditor started, by kind.");
        foreach ((FindingKind kind, long count) in auditor.GetAlertCounts())
            sb.Append(CultureInfo.InvariantCulture, $"merkle_auditor_alerts_total{{kind=\"{kind}\"}} {count}\n");

        return sb.ToString();
    }

    private static void Header(StringBuilder sb, string name, string type, string help) =>
        sb.Append($"# HELP {name} {help}\n# TYPE {name} {type}\n");

    private static void Line(StringBuilder sb, string name, string type, string help, double value)
    {
        Header(sb, name, type, help);
        sb.Append(CultureInfo.InvariantCulture, $"{name} {value}\n");
    }

    private static string Escape(string value) => value.Replace("\\", "\\\\").Replace("\"", "\\\"");
}
