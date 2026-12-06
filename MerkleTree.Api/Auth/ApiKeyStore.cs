using System.Security.Cryptography;
using System.Text;

namespace MerkleTree.Api.Auth;

/// <summary>
/// The known writers and the SHA-256 of their API keys. Built once at startup, so a bad configuration stops the
/// process instead of failing the first write.
/// </summary>
public sealed class ApiKeyStore
{
    private readonly (string Name, byte[] Hash)[] _keys;

    /// <summary>Builds the store from writer names and the hexadecimal SHA-256 of their keys.</summary>
    /// <exception cref="InvalidOperationException">A name is empty or a hash is not 64 hexadecimal characters.</exception>
    public ApiKeyStore(IEnumerable<KeyValuePair<string, string>> keyHashes)
    {
        var keys = new List<(string, byte[])>();
        foreach ((string name, string hex) in keyHashes)
        {
            if (string.IsNullOrWhiteSpace(name))
                throw new InvalidOperationException("Auth:ApiKeys contains an entry without a writer name.");

            byte[] hash;
            try
            {
                hash = Convert.FromHexString(hex?.Trim() ?? "");
            }
            catch (FormatException e)
            {
                throw new InvalidOperationException($"Auth:ApiKeys:{name} is not hexadecimal: it must be the SHA-256 of the key.", e);
            }

            if (hash.Length != SHA256.HashSizeInBytes)
                throw new InvalidOperationException(
                    $"Auth:ApiKeys:{name} must be a SHA-256 ({SHA256.HashSizeInBytes * 2} hexadecimal characters), got {hash.Length} bytes.");

            keys.Add((name, hash));
        }

        _keys = [.. keys];
    }

    /// <summary>Number of writers.</summary>
    public int Count => _keys.Length;

    /// <summary>Returns the hexadecimal SHA-256 of a key, the value to put in <c>Auth:ApiKeys:&lt;name&gt;</c>.</summary>
    public static string HashKey(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    /// <summary>Finds the writer that owns a key.</summary>
    /// <param name="key">The key sent by the client.</param>
    /// <param name="name">The writer name when found.</param>
    /// <returns><c>true</c> when the key belongs to a writer.</returns>
    public bool TryFindWriter(string key, out string name)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(key));
        name = "";
        bool found = false;

        // Constant-time comparison, and no early exit: the time does not tell how close the key was, nor which writer matched.
        foreach ((string writer, byte[] expected) in _keys)
        {
            if (CryptographicOperations.FixedTimeEquals(hash, expected) && !found)
            {
                name = writer;
                found = true;
            }
        }

        return found;
    }
}
