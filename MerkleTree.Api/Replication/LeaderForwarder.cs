using System.Net.Http.Json;
using System.Text.Json;
using MerkleTree.Api.Auth;
using MerkleTree.Api.Contracts;

namespace MerkleTree.Api.Replication;

/// <summary>
/// Forwards a write received by a follower to the leader, and gives the leader's answer back to the client.
/// The client never has to know which replica is the leader: the Kubernetes Service sends its request to any replica.
/// </summary>
/// <remarks>
/// The writer's API key is passed on, and the leader checks it again. A request is forwarded at most once: a request
/// that was already forwarded and reaches a replica that is not the leader (the leader just changed) gets a 503,
/// and the client retries.
/// </remarks>
public sealed class LeaderForwarder(IHttpClientFactory httpClientFactory, ILogger<LeaderForwarder> logger)
{
    /// <summary>Name of the <see cref="HttpClient"/> used to reach the leader.</summary>
    public const string HttpClientName = "merkle-leader";

    /// <summary>Header added to a forwarded request, so that it is not forwarded a second time.</summary>
    public const string ForwardedHeader = "X-Merkle-Forwarded";

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    /// <summary>Gets whether this request was already forwarded by another replica.</summary>
    public static bool WasForwarded(HttpContext context) => context.Request.Headers.ContainsKey(ForwardedHeader);

    /// <summary>Sends <paramref name="request"/> to the leader and returns its response as is.</summary>
    /// <param name="context">The client's request (for its API key).</param>
    /// <param name="leaderApiUrl">The base URL of the leader's API.</param>
    /// <param name="request">The body to send.</param>
    /// <returns>The leader's response, or <see langword="null"/> when the leader could not be reached.</returns>
    public async Task<ForwardedResult?> ForwardAsync(HttpContext context, Uri leaderApiUrl, AppendEntryRequest request)
    {
        var target = new Uri(leaderApiUrl, "v1/entries");
        using var message = new HttpRequestMessage(HttpMethod.Post, target);
        message.Content = JsonContent.Create(request, options: JsonOptions);
        message.Headers.Add(ForwardedHeader, "1");
        if (context.Request.Headers.TryGetValue(ApiKeyAuthenticationHandler.HeaderName, out var apiKey))
            message.Headers.TryAddWithoutValidation(ApiKeyAuthenticationHandler.HeaderName, (IEnumerable<string?>)apiKey);

        try
        {
            HttpClient client = httpClientFactory.CreateClient(HttpClientName);
            using HttpResponseMessage response = await client.SendAsync(message, context.RequestAborted);
            byte[] body = await response.Content.ReadAsByteArrayAsync(context.RequestAborted);
            logger.LogDebug("Forwarded a write to the leader {Leader}: {Status}", target, (int)response.StatusCode);
            return new ForwardedResult(
                (int)response.StatusCode,
                response.Content.Headers.ContentType?.ToString(),
                response.Headers.Location?.ToString(),
                body);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !context.RequestAborted.IsCancellationRequested)
        {
            logger.LogWarning(e, "Cannot forward a write to the leader {Leader}", target);
            return null;
        }
    }
}

/// <summary>The leader's response to a forwarded write, written back to the client unchanged.</summary>
/// <param name="StatusCode">The leader's status code.</param>
/// <param name="ContentType">The leader's content type.</param>
/// <param name="Location">The leader's <c>Location</c> header (for a 201).</param>
/// <param name="Body">The leader's body.</param>
public sealed record ForwardedResult(int StatusCode, string? ContentType, string? Location, byte[] Body) : IResult
{
    /// <inheritdoc />
    public async Task ExecuteAsync(HttpContext httpContext)
    {
        httpContext.Response.StatusCode = StatusCode;
        if (ContentType is not null) httpContext.Response.ContentType = ContentType;
        if (Location is not null) httpContext.Response.Headers.Location = Location;
        await httpContext.Response.Body.WriteAsync(Body, httpContext.RequestAborted);
    }
}
