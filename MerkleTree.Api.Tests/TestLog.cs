using MerkleTree.Api.Auth;
using System.Security.Cryptography;
using MerkleTree.BLL.Services;
using MerkleTree.BLL.Storage;
using Microsoft.Extensions.Logging.Abstractions;

namespace MerkleTree.Api.Tests;

/// <summary>Helpers shared by the tests.</summary>
internal static class TestLog
{
    /// <summary>A fixed signing key, so tests can restart a log with the same identity.</summary>
    public static readonly byte[] SigningKey = RandomNumberGenerator.GetBytes(TreeHeadSigner.PrivateKeySize);

    /// <summary>A writer key accepted by the API in the tests, and the SHA-256 to configure for it.</summary>
    public const string ApiKey = "test-writer-key";

    public static readonly string ApiKeyHash = ApiKeyStore.HashKey(ApiKey);

    public const string ApiKeyHeader = ApiKeyAuthenticationHandler.HeaderName;

    public static MerkleLogService Create(IEntryStore? store = null) =>
        new(store ?? new InMemoryEntryStore(),
            new TreeHeadSigner((byte[])SigningKey.Clone()),
            TimeProvider.System,
            NullLogger<MerkleLogService>.Instance);

    public static FileEntryStore FileStore(string directory) =>
        new(directory, NullLogger<FileEntryStore>.Instance);

    /// <summary>A new empty directory under the temp folder, deleted when disposed.</summary>
    public sealed class TempDir : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("merkle-tests-").FullName;

        public string EntriesFile => System.IO.Path.Combine(Path, FileEntryStore.FileName);

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}
