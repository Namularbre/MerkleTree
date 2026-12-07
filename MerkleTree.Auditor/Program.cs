using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using MerkleTree.Auditor;
using MerkleTree.Auditor.Auditing;
using MerkleTree.Auditor.Client;

// The independent auditor (witness) of the Merkle log: it reads the replicas' public API, verifies signatures and
// proofs, compares the replicas, remembers the roots it has seen, and raises alerts. It never writes to the log.
var builder = WebApplication.CreateBuilder(args);

var options = new AuditorOptions();
builder.Configuration.GetSection(AuditorOptions.SectionName).Bind(options);
options.ApplyFlatSettings(builder.Configuration);
if (options.Validate().ToList() is { Count: > 0 } errors)
    throw new InvalidOperationException("Invalid auditor configuration:\n- " + string.Join("\n- ", errors));

builder.Services.AddSingleton(options);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower;
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

builder.Services.AddHttpClient(AlertDispatcher.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(5));
builder.Services.AddSingleton<IAlertSink, AlertDispatcher>();

// One HttpClient per replica, sharing a handler that renews connections so DNS changes (rescheduled pods) are seen.
var handler = new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(1) };
IReadOnlyList<ILogClient> replicas = options.Replicas
    .Select(url => (ILogClient)new HttpLogClient(
        new HttpClient(handler, disposeHandler: false)
        {
            BaseAddress = new Uri(url.TrimEnd('/') + "/"),
            Timeout = options.GetRequestTimeout(),
        },
        url.TrimEnd('/')))
    .ToList();

builder.Services.AddSingleton(sp => new LogAuditor(
    replicas,
    options,
    new AuditStateStore(options.DataDir),
    sp.GetRequiredService<IAlertSink>(),
    sp.GetRequiredService<TimeProvider>(),
    sp.GetRequiredService<ILogger<LogAuditor>>()));
builder.Services.AddHostedService<AuditWorker>();

var app = builder.Build();

// Load the state now: an unreadable state file must stop the process, not be silently replaced by an empty memory.
app.Services.GetRequiredService<LogAuditor>();

// Liveness and readiness (contract of the Kubernetes manifest). The process is up; the audit result is in /v1/status.
app.MapGet("/health", () => TypedResults.Ok(new { status = true }));

// The last round: per replica status, sizes, roots, and the current findings.
app.MapGet("/v1/status", (LogAuditor auditor) =>
{
    byte[]? key = auditor.PinnedPublicKey;
    return TypedResults.Ok(new
    {
        status = auditor.LastReport?.Status ?? "starting",
        log_id = key is null ? null : Convert.ToHexStringLower(SHA256.HashData(key)),
        last_round = auditor.LastReport,
    });
});

// Alert history (newest first), kept across restarts.
app.MapGet("/v1/alerts", (LogAuditor auditor) => TypedResults.Ok(new { alerts = auditor.GetAlerts() }));

// Run a round now, e.g. right after a tampering demo, instead of waiting for the next tick.
app.MapPost("/v1/audit", async (LogAuditor auditor, CancellationToken ct) => TypedResults.Ok(await auditor.RunRoundAsync(ct)));

app.MapGet("/metrics", (LogAuditor auditor) => TypedResults.Text(Metrics.Render(auditor), "text/plain; version=0.0.4"));

app.Run();
