using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace MerkleTree.BLL.Storage;

/// <summary>
/// Stores the entries in an append-only JSON Lines file (<c>entries.jsonl</c>, one entry per line),
/// flushed to disk (fsync) before <see cref="Append"/> returns.
/// </summary>
/// <remarks>
/// <para>A line that was only half written (crash in the middle of an append) can only be the last one and has
/// never been acknowledged: it is dropped at startup, with a warning. Any other unreadable line, or an index out
/// of sequence, stops the startup with an <see cref="InvalidDataException"/>, since the file has been damaged
/// or tampered with.</para>
/// <para>A tampered entry that is still valid JSON is loaded as is: it changes the rebuilt root, which is what
/// consistency proofs against previously published tree heads detect.</para>
/// </remarks>
public sealed class FileEntryStore : IEntryStore
{
    /// <summary>Name of the file holding the entries, inside the data directory.</summary>
    public const string FileName = "entries.jsonl";

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    private readonly ILogger<FileEntryStore> _logger;

    /// <summary>Number of entries in the file, used to check that appends stay in sequence.</summary>
    private long _count;

    /// <summary>
    /// Creates a store in <paramref name="directory"/>, which is created if it does not exist.
    /// </summary>
    /// <param name="directory">The data directory (a persistent volume in Docker or Kubernetes).</param>
    /// <param name="logger">The logger.</param>
    public FileEntryStore(string directory, ILogger<FileEntryStore> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(logger);

        Directory.CreateDirectory(directory);
        FilePath = Path.Combine(directory, FileName);
        _logger = logger;
    }

    /// <summary>Gets the full path of the entries file.</summary>
    public string FilePath { get; }

    /// <inheritdoc />
    public IEnumerable<LogEntry> LoadAll()
    {
        if (!File.Exists(FilePath)) return [];

        byte[] content = File.ReadAllBytes(FilePath);
        var entries = new List<LogEntry>();
        int lineStart = 0;

        while (lineStart < content.Length)
        {
            int newline = Array.IndexOf(content, (byte)'\n', lineStart);
            if (newline < 0)
            {
                // Torn last write: never acknowledged, so it is safe to drop it.
                _logger.LogWarning(
                    "Dropping {Bytes} byte(s) of an incomplete last line in {File} (interrupted write)",
                    content.Length - lineStart, FilePath);
                using var file = new FileStream(FilePath, FileMode.Open, FileAccess.Write);
                file.SetLength(lineStart);
                file.Flush(flushToDisk: true);
                break;
            }

            entries.Add(ParseLine(content.AsSpan(lineStart, newline - lineStart), entries.Count));
            lineStart = newline + 1;
        }

        _count = entries.Count;
        return entries;
    }

    /// <inheritdoc />
    public void Append(LogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Index != _count)
            throw new InvalidOperationException($"Expected the entry at index {_count}, got index {entry.Index}.");

        var line = new StoredEntry(entry.Index, entry.ClientId, entry.ReceivedAt.ToUnixTimeMilliseconds(), entry.Source, entry.Text);
        byte[] bytes = [.. JsonSerializer.SerializeToUtf8Bytes(line, JsonOptions), (byte)'\n'];

        using (var file = new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read))
        {
            file.Write(bytes);
            file.Flush(flushToDisk: true);
        }

        _count++;
    }

    /// <summary>Parses one line and checks that its index is the expected one.</summary>
    private LogEntry ParseLine(ReadOnlySpan<byte> line, int expectedIndex)
    {
        StoredEntry? stored;
        try
        {
            stored = JsonSerializer.Deserialize<StoredEntry>(line, JsonOptions);
        }
        catch (JsonException e)
        {
            throw new InvalidDataException($"{FilePath}: line {expectedIndex + 1} is not a valid entry.", e);
        }

        if (stored?.Source is null || stored.Text is null)
            throw new InvalidDataException($"{FilePath}: line {expectedIndex + 1} is missing fields.");
        if (stored.Index != expectedIndex)
            throw new InvalidDataException(
                $"{FilePath}: line {expectedIndex + 1} holds index {stored.Index}, expected {expectedIndex}.");

        return new LogEntry(
            stored.Index,
            stored.ClientId,
            DateTimeOffset.FromUnixTimeMilliseconds(stored.ReceivedAtMs),
            stored.Source,
            stored.Text);
    }

    /// <summary>The on-disk shape of an entry. <c>ReceivedAt</c> is kept in Unix milliseconds, as it is hashed.</summary>
    private sealed record StoredEntry(long Index, Guid ClientId, long ReceivedAtMs, string Source, string Text);
}
