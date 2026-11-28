using System.Security.Cryptography;
using MerkleTree.BLL;
using MerkleTree.BLL.Services;
using MerkleTree.BLL.Storage;
using Microsoft.Extensions.Options;

namespace MerkleTree.Api;

/// <summary>Registers the log service and its dependencies.</summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="MerkleLogService"/> as a singleton, with its store (file or memory) and signing key
    /// read from the <c>MerkleLog</c> configuration section.
    /// </summary>
    public static IServiceCollection AddMerkleLog(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<MerkleLogOptions>()
            .Bind(configuration.GetSection(MerkleLogOptions.SectionName))
            .PostConfigure(o => o.DataDir = string.IsNullOrWhiteSpace(o.DataDir) ? configuration["DATA_DIR"] : o.DataDir)
            .Validate(o => o.MaxSourceBytes > 0 && o.MaxTextBytes > 0 && o.MaxEntriesPerPage > 0,
                "MerkleLog limits must be positive.");

        services.AddSingleton(TimeProvider.System);

        services.AddSingleton<IEntryStore>(sp =>
        {
            MerkleLogOptions options = sp.GetRequiredService<IOptions<MerkleLogOptions>>().Value;
            ILogger logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ServiceCollectionExtensions));

            if (string.IsNullOrWhiteSpace(options.DataDir))
            {
                logger.LogWarning("No MerkleLog:DataDir (or DATA_DIR) configured: entries are kept in memory and lost on restart");
                return new InMemoryEntryStore();
            }

            var store = new FileEntryStore(options.DataDir, sp.GetRequiredService<ILogger<FileEntryStore>>());
            logger.LogInformation("Entries are persisted in {File}", store.FilePath);
            return store;
        });

        services.AddSingleton(sp => new MerkleLogService(
            sp.GetRequiredService<IEntryStore>(),
            CreateSigner(sp),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ILogger<MerkleLogService>>()));

        return services;
    }

    /// <summary>
    /// Builds the tree head signer from <c>MerkleLog:SigningKey</c> (base64, 32 bytes).
    /// In Development only, a missing key is replaced by a random one, valid until the process stops.
    /// </summary>
    private static TreeHeadSigner CreateSigner(IServiceProvider sp)
    {
        MerkleLogOptions options = sp.GetRequiredService<IOptions<MerkleLogOptions>>().Value;
        IHostEnvironment environment = sp.GetRequiredService<IHostEnvironment>();
        TimeProvider timeProvider = sp.GetRequiredService<TimeProvider>();

        if (string.IsNullOrWhiteSpace(options.SigningKey))
        {
            if (!environment.IsDevelopment())
                throw new InvalidOperationException(
                    "MerkleLog:SigningKey is missing. Set it (env MerkleLog__SigningKey) to a base64 32-byte Ed25519 seed, "
                    + "e.g. generated with: openssl rand -base64 32");

            sp.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ServiceCollectionExtensions))
                .LogWarning("No MerkleLog:SigningKey configured: using a random key. Tree heads will not verify after a restart");
            return new TreeHeadSigner(RandomNumberGenerator.GetBytes(TreeHeadSigner.PrivateKeySize), timeProvider);
        }

        byte[] key;
        try
        {
            key = Convert.FromBase64String(options.SigningKey.Trim());
        }
        catch (FormatException e)
        {
            throw new InvalidOperationException("MerkleLog:SigningKey is not valid base64.", e);
        }

        if (key.Length != TreeHeadSigner.PrivateKeySize)
            throw new InvalidOperationException(
                $"MerkleLog:SigningKey must decode to {TreeHeadSigner.PrivateKeySize} bytes, got {key.Length}.");

        // TreeHeadSigner wipes the array once the key is imported.
        return new TreeHeadSigner(key, timeProvider);
    }
}
