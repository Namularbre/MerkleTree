using System.Text.Json;
using Microsoft.AspNetCore.Http.HttpResults;
using MerkleTree.Api;
using MerkleTree.Api.Auth;
using MerkleTree.Api.Contracts;
using MerkleTree.Api.Endpoints;
using MerkleTree.Api.Replication;
using MerkleTree.BLL.Services;
using MerkleTree.Raft;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi(o =>
{
    o.AddDocumentTransformer<ApiKeyOpenApiTransformer>();
    o.AddOperationTransformer<ApiKeyOpenApiTransformer>();
});
builder.Services.AddMerkleLog(builder.Configuration);

// Standalone, or replicated with Raft when Raft:Enabled is true (see MerkleTree.Raft/RaftOptions.cs).
builder.Services.AddMerkleReplication(builder.Configuration);
builder.Services.AddSingleton<LeaderForwarder>();
builder.Services.AddHttpClient(LeaderForwarder.HttpClientName, c => c.Timeout = TimeSpan.FromSeconds(10));

// Writers (the shop, log agents) authenticate with an API key; see Auth/ApiKeyOptions.cs.
builder.Services.AddApiKeyAuth(builder.Configuration);

var app = builder.Build();

// Build the log now (replays the stored entries, checks the signing key) so that a bad configuration or a
// damaged store stops the process at startup instead of failing the first request.
app.Services.GetRequiredService<MerkleLogService>();
app.Services.GetRequiredService<ApiKeyStore>();

app.UseExceptionHandler();
app.UseStatusCodePages();

app.UseAuthentication();
app.UseAuthorization();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

// /health is the contract of the Kubernetes manifests (liveness and readiness).
app.MapGet("/health", () => TypedResults.Ok(new HealthResponse(true)))
    .WithTags("Health")
    .WithName("GetHealth")
    .WithSummary("Get the service status (up or down)");
app.MapGet("/health/live", () => TypedResults.Ok(new HealthResponse(true))).WithTags("Health").ExcludeFromDescription();

// Ready = the replica has replayed its log and joined the Raft cluster (always ready when standalone). It stays ready
// without a leader, so that reads and proofs keep being served when the majority is lost (degraded, read-only mode).
app.MapGet("/health/ready", Results<Ok<HealthResponse>, JsonHttpResult<HealthResponse>> (IReplicationStatus replication) =>
        replication.IsReady
            ? TypedResults.Ok(new HealthResponse(true))
            : TypedResults.Json(new HealthResponse(false), statusCode: StatusCodes.Status503ServiceUnavailable))
    .WithTags("Health")
    .ExcludeFromDescription();

MerkleLogRouteGroups api = app.MapMerkleLogApi();

// Only known writers can append. Reads and proofs stay public on purpose: the point of a transparency log is that
// anyone (auditor, witness, another cluster) can fetch the signed tree heads and check the proofs without trusting us.
api.Writes.RequireAuthorization(AuthServiceCollectionExtensions.WriterPolicy);

app.Run();

/// <summary>Entry point, made public so that integration tests can use <c>WebApplicationFactory&lt;Program&gt;</c>.</summary>
public partial class Program;
