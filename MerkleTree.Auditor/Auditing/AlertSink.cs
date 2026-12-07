using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MerkleTree.Auditor.Auditing;

/// <summary>Where new alerts go.</summary>
public interface IAlertSink
{
    Task RaiseAsync(Alert alert, CancellationToken cancellationToken);
}

/// <summary>
/// Writes every alert to the log (Critical or Warning level, so it shows up in <c>kubectl logs</c> and in Loki),
/// and posts it as JSON to <see cref="AuditorOptions.AlertWebhookUrl"/> when one is configured.
/// </summary>
public sealed class AlertDispatcher(ILogger<AlertDispatcher> logger, IHttpClientFactory httpClients, AuditorOptions options)
    : IAlertSink
{
    public const string HttpClientName = "alerts";

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Converters = { new JsonStringEnumConverter() },
    };

    public async Task RaiseAsync(Alert alert, CancellationToken cancellationToken)
    {
        logger.Log(
            alert.Severity == Severity.Critical ? LogLevel.Critical : LogLevel.Warning,
            "AUDIT ALERT [{Severity}] {Kind} on {Replica}: {Message}",
            alert.Severity, alert.Kind, alert.Replica, alert.Message);

        if (string.IsNullOrWhiteSpace(options.AlertWebhookUrl)) return;

        try
        {
            using HttpResponseMessage response = await httpClients.CreateClient(HttpClientName)
                .PostAsJsonAsync(options.AlertWebhookUrl, alert, Json, cancellationToken);
            if (!response.IsSuccessStatusCode)
                logger.LogWarning("The alert webhook answered {Status}", (int)response.StatusCode);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            // The alert is already in the log and in /v1/alerts: a webhook failure must not stop the audit.
            logger.LogWarning("Cannot deliver the alert to the webhook: {Error}", e.Message);
        }
    }
}
