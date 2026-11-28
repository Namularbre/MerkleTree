using System.Text.Json;
using MerkleTree.Api;
using MerkleTree.Api.Contracts;
using MerkleTree.Api.Endpoints;
using MerkleTree.BLL.Services;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower);
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi();
builder.Services.AddMerkleLog(builder.Configuration);

// Authentication goes here later, e.g.:
//   builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(...);
//   builder.Services.AddAuthorization();

var app = builder.Build();

// Build the log now (replays the stored entries, checks the signing key) so that a bad configuration or a
// damaged store stops the process at startup instead of failing the first request.
app.Services.GetRequiredService<MerkleLogService>();

app.UseExceptionHandler();
app.UseStatusCodePages();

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
app.MapGet("/health/ready", () => TypedResults.Ok(new HealthResponse(true))).WithTags("Health").ExcludeFromDescription();

MerkleLogRouteGroups api = app.MapMerkleLogApi();

// No authentication for now. To add it: app.UseAuthentication(); app.UseAuthorization(); then for example
//   api.Writes.RequireAuthorization();   // only writers can append
//   api.Reads.RequireAuthorization();    // if reads must be protected too

app.Run();

/// <summary>Entry point, made public so that integration tests can use <c>WebApplicationFactory&lt;Program&gt;</c>.</summary>
public partial class Program;
