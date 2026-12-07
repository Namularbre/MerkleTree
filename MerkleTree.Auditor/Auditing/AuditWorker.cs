namespace MerkleTree.Auditor.Auditing;

/// <summary>Runs an audit round every <see cref="AuditorOptions.Interval"/>, starting immediately.</summary>
public sealed class AuditWorker(LogAuditor auditor, AuditorOptions options, TimeProvider time, ILogger<AuditWorker> logger)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan interval = options.GetInterval();
        logger.LogInformation("Auditing {Count} replica(s) every {Interval}: {Replicas}",
            auditor.Replicas.Count, interval, string.Join(", ", auditor.Replicas.Select(r => r.Name)));

        using var timer = new PeriodicTimer(interval, time);
        try
        {
            do
            {
                try
                {
                    await auditor.RunRoundAsync(stoppingToken);
                }
                catch (Exception e) when (e is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
                {
                    // A bug or an unexpected answer must not stop the auditor: log it and try again next round.
                    logger.LogError(e, "Audit round failed");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }
}
