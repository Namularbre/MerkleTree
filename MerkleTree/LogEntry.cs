using System.Buffers.Binary;
using System.Text;

namespace MerkleTree;

/// <summary>
/// A single entry of the append-only log. Each entry becomes one leaf of the Merkle tree.
/// </summary>
/// <param name="Index">The zero-based, sequential position of the entry in the log.</param>
/// <param name="ClientId">
/// An identifier chosen by the client (a UUID v7, see <see cref="Guid.CreateVersion7()"/>),
/// used to make appends idempotent: the same entry sent twice is only stored once.
/// </param>
/// <param name="ReceivedAt">The moment the log received the entry.</param>
/// <param name="Source">The system or component that produced the entry.</param>
/// <param name="Text">The content of the entry.</param>
public record LogEntry(long Index, Guid ClientId, DateTimeOffset ReceivedAt, string Source, string Text)
{
    /// <summary>Size in bytes of the encoded <see cref="Index"/> (Int64, big-endian).</summary>
    private const int IndexSize = sizeof(long);

    /// <summary>Size in bytes of the encoded <see cref="ReceivedAt"/> (Unix time in milliseconds, Int64, big-endian).</summary>
    private const int TimestampSize = sizeof(long);

    /// <summary>Size in bytes of the length written before each variable-length field (Int32, big-endian).</summary>
    private const int LengthPrefixSize = sizeof(int);

    /// <summary>
    /// Serializes the entry into a deterministic byte representation, which is the data hashed into the leaf.
    /// </summary>
    /// <remarks>
    /// <para>Layout, every integer in big-endian:</para>
    /// <code>
    /// Index (8) || ReceivedAt in Unix ms (8) || len(Source) (4) || UTF-8(Source) || len(Text) (4) || UTF-8(Text)
    /// </code>
    /// <para>Two equal entries always produce the same bytes, whatever the machine, culture or time zone.
    /// Each string is prefixed with its length, so the encoding is unambiguous:
    /// <c>("ab", "c")</c> and <c>("a", "bc")</c> give different bytes.</para>
    /// <para><see cref="ClientId"/> is not encoded: it is only used to deduplicate appends.
    /// <see cref="ReceivedAt"/> is truncated to the millisecond.</para>
    /// </remarks>
    /// <returns>The canonical bytes of the entry.</returns>
    public byte[] ToCanonicalBytes()
    {
        byte[] source = Encoding.UTF8.GetBytes(Source);
        byte[] text = Encoding.UTF8.GetBytes(Text);

        var buf = new byte[IndexSize + TimestampSize
                           + LengthPrefixSize + source.Length
                           + LengthPrefixSize + text.Length];
        Span<byte> span = buf;
        int offset = 0;

        BinaryPrimitives.WriteInt64BigEndian(span[offset..], Index);
        offset += IndexSize;

        BinaryPrimitives.WriteInt64BigEndian(span[offset..], ReceivedAt.ToUnixTimeMilliseconds());
        offset += TimestampSize;

        offset = WriteLengthPrefixed(span, offset, source);
        offset = WriteLengthPrefixed(span, offset, text);

        System.Diagnostics.Debug.Assert(offset == buf.Length);
        return buf;
    }

    /// <summary>
    /// Writes <paramref name="value"/> preceded by its length (Int32, big-endian) at <paramref name="offset"/>.
    /// </summary>
    /// <param name="destination">The buffer to write into.</param>
    /// <param name="offset">The position where the length prefix starts.</param>
    /// <param name="value">The bytes to write.</param>
    /// <returns>The offset just after the written bytes.</returns>
    private static int WriteLengthPrefixed(Span<byte> destination, int offset, byte[] value)
    {
        BinaryPrimitives.WriteInt32BigEndian(destination[offset..], value.Length);
        offset += LengthPrefixSize;

        value.CopyTo(destination[offset..]);
        return offset + value.Length;
    }
}
