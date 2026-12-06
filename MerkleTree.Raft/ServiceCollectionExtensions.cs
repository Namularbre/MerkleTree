using MerkleTree.BLL;
using MerkleTree.BLL.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace MerkleTree.Raft;

/// <summary>Registers the writer of the log: standalone, or replicated with Raft when <c>Raft:Enabled</c> is true.</summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="ILogWriter"/> and <see cref="IReplicationStatus"/>. With <c>Raft:Enabled</c>, also registers
    /// the <see cref="RaftNode"/>, started and stopped with the host. Requires <see cref="MerkleLogService"/>.
    /// </summary>
    public static IServiceCollection AddMerkleReplication(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<RaftOptions>()
            .Bind(configuration.GetSection(RaftOptions.SectionName))
            .PostConfigure<IOptions<MerkleLogOptions>>((raft, log) =>
            {
                if (string.IsNullOrWhiteSpace(raft.WalDir) && !string.IsNullOrWhiteSpace(log.Value.DataDir))
                    raft.WalDir = Path.Combine(log.Value.DataDir, "raft");
            });

        bool enabled = configuration.GetSection(RaftOptions.SectionName).GetValue<bool>(nameof(RaftOptions.Enabled));
        if (!enabled)
        {
            services.AddSingleton<ILogWriter, LocalLogWriter>();
            services.AddSingleton<IReplicationStatus, StandaloneReplicationStatus>();
            return services;
        }

        services.AddSingleton(sp => new RaftNode(
            sp.GetRequiredService<IOptions<RaftOptions>>().Value,
            sp.GetRequiredService<MerkleLogService>(),
            sp.GetRequiredService<ILoggerFactory>()));
        services.AddHostedService(sp => sp.GetRequiredService<RaftNode>());
        services.AddSingleton<IReplicationStatus>(sp => sp.GetRequiredService<RaftNode>());
        services.AddSingleton<ILogWriter, RaftLogWriter>();
        return services;
    }
}
