using System.Text.Json;
using MerkleTree.BLL.Services;

namespace MerkleTree.Raft;

/// <summary>The binary form of an <see cref="AppendCommand"/> in the Raft log (UTF-8 JSON).</summary>
internal static class AppendCommandSerializer
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    /// <summary>Encodes a command.</summary>
    public static byte[] Serialize(AppendCommand command) =>
        JsonSerializer.SerializeToUtf8Bytes(
            new Payload(command.ClientId, command.ReceivedAt.ToUnixTimeMilliseconds(), command.Source, command.Text),
            JsonOptions);

    /// <summary>Decodes a command.</summary>
    /// <exception cref="InvalidDataException">The payload is not a command.</exception>
    public static AppendCommand Deserialize(ReadOnlySpan<byte> payload)
    {
        Payload? p;
        try
        {
            p = JsonSerializer.Deserialize<Payload>(payload, JsonOptions);
        }
        catch (JsonException e)
        {
            throw new InvalidDataException("A Raft log entry is not a valid append command.", e);
        }

        if (p?.Source is null || p.Text is null || p.ClientId == Guid.Empty)
            throw new InvalidDataException("A Raft log entry is missing fields of the append command.");

        return new AppendCommand(p.ClientId, DateTimeOffset.FromUnixTimeMilliseconds(p.ReceivedAtMs), p.Source, p.Text);
    }

    /// <summary>The JSON shape. The timestamp is kept in Unix milliseconds, as it is hashed.</summary>
    private sealed record Payload(Guid ClientId, long ReceivedAtMs, string Source, string Text);
}
