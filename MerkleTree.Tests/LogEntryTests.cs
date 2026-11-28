namespace MerkleTree.Tests;

public class LogEntryTests
{
    private static readonly DateTimeOffset ReceivedAt = new(2026, 11, 17, 16, 0, 0, TimeSpan.Zero);

    private static LogEntry Entry(string source = "api", string text = "user logged in", long index = 0)
        => new(index, Guid.CreateVersion7(), ReceivedAt, source, text);

    [Fact]
    public void ToCanonicalBytes_IsDeterministic()
    {
        LogEntry entry = Entry();

        Assert.Equal(entry.ToCanonicalBytes(), entry.ToCanonicalBytes());
    }

    [Fact]
    public void ToCanonicalBytes_EqualEntries_GiveEqualBytes()
    {
        Assert.Equal(Entry().ToCanonicalBytes(), Entry().ToCanonicalBytes());
    }

    [Fact]
    public void ToCanonicalBytes_HasTheExpectedLayout()
    {
        var entry = new LogEntry(1, Guid.Empty, DateTimeOffset.FromUnixTimeMilliseconds(2), "ab", "c");

        byte[] expected =
        [
            0, 0, 0, 0, 0, 0, 0, 1, // Index, Int64 big-endian
            0, 0, 0, 0, 0, 0, 0, 2, // ReceivedAt in Unix ms, Int64 big-endian
            0, 0, 0, 2, (byte)'a', (byte)'b', // len(Source) Int32 big-endian, then UTF-8(Source)
            0, 0, 0, 1, (byte)'c', // len(Text) Int32 big-endian, then UTF-8(Text)
        ];

        Assert.Equal(expected, entry.ToCanonicalBytes());
    }

    [Fact]
    public void ToCanonicalBytes_IsUnambiguous()
    {
        // A plain concatenation would give "abc" for both.
        byte[] abThenC = Entry(source: "ab", text: "c").ToCanonicalBytes();
        byte[] aThenBc = Entry(source: "a", text: "bc").ToCanonicalBytes();

        Assert.NotEqual(abThenC, aThenBc);
    }

    [Fact]
    public void ToCanonicalBytes_EmptyStrings_AreEncoded()
    {
        byte[] bytes = Entry(source: "", text: "").ToCanonicalBytes();

        Assert.Equal(sizeof(long) + sizeof(long) + sizeof(int) + sizeof(int), bytes.Length);
    }

    [Fact]
    public void ToCanonicalBytes_EncodesStringsInUtf8()
    {
        byte[] bytes = Entry(source: "", text: "é").ToCanonicalBytes();

        Assert.Equal([0, 0, 0, 2, 0xC3, 0xA9], bytes[^6..]);
    }

    [Fact]
    public void ToCanonicalBytes_DoesNotDependOnTheTimeZone()
    {
        var utc = Entry() with { ReceivedAt = ReceivedAt };
        var paris = Entry() with { ReceivedAt = ReceivedAt.ToOffset(TimeSpan.FromHours(1)) };

        Assert.Equal(utc.ToCanonicalBytes(), paris.ToCanonicalBytes());
    }

    [Fact]
    public void ToCanonicalBytes_IgnoresClientId()
    {
        var a = new LogEntry(0, Guid.CreateVersion7(), ReceivedAt, "api", "x");
        var b = a with { ClientId = Guid.CreateVersion7() };

        Assert.Equal(a.ToCanonicalBytes(), b.ToCanonicalBytes());
    }

    [Fact]
    public void ToCanonicalBytes_ChangesWithEveryEncodedField()
    {
        LogEntry entry = Entry();
        byte[] original = entry.ToCanonicalBytes();

        Assert.NotEqual(original, (entry with { Index = 1 }).ToCanonicalBytes());
        Assert.NotEqual(original, (entry with { ReceivedAt = ReceivedAt.AddMilliseconds(1) }).ToCanonicalBytes());
        Assert.NotEqual(original, (entry with { Source = "web" }).ToCanonicalBytes());
        Assert.NotEqual(original, (entry with { Text = "user logged out" }).ToCanonicalBytes());
    }
}
