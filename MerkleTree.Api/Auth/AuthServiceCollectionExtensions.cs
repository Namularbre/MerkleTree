using System.Security.Cryptography;

namespace MerkleTree.Api.Auth;

/// <summary>Registers the API key authentication used to protect the write endpoints.</summary>
public static class AuthServiceCollectionExtensions
{
    /// <summary>Name of the authorization policy that only lets known writers append entries.</summary>
    public const string WriterPolicy = "LogWriter";

    /// <summary>
    /// Registers the <see cref="ApiKeyAuthenticationHandler"/>, the <see cref="WriterPolicy"/> policy and the
    /// <see cref="ApiKeyStore"/> read from the <c>Auth</c> section. Outside Development at least one key is required.
    /// In Development only, a missing configuration is replaced by one random key, written to the log at startup.
    /// </summary>
    public static IServiceCollection AddApiKeyAuth(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<ApiKeyOptions>().Bind(configuration.GetSection(ApiKeyOptions.SectionName));

        services.AddSingleton(sp =>
        {
            ApiKeyOptions options = sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<ApiKeyOptions>>().Value;
            if (options.ApiKeys.Count > 0)
                return new ApiKeyStore(options.ApiKeys);

            if (!sp.GetRequiredService<IHostEnvironment>().IsDevelopment())
                throw new InvalidOperationException(
                    "No API key configured: nobody could write to the log. Set Auth:ApiKeys:<writer> "
                    + "(env Auth__ApiKeys__<writer>) to the SHA-256 of the writer's key, e.g. "
                    + "printf '%s' \"$KEY\" | sha256sum");

            string key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            sp.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AuthServiceCollectionExtensions))
                .LogWarning("No Auth:ApiKeys configured: using a random development key. Send it as {Header}: {Key}",
                    ApiKeyAuthenticationHandler.HeaderName, key);
            return new ApiKeyStore([new("dev", ApiKeyStore.HashKey(key))]);
        });

        services.AddAuthentication(ApiKeyAuthenticationHandler.SchemeName)
            .AddScheme<Microsoft.AspNetCore.Authentication.AuthenticationSchemeOptions, ApiKeyAuthenticationHandler>(
                ApiKeyAuthenticationHandler.SchemeName, null);

        services.AddAuthorizationBuilder()
            .AddPolicy(WriterPolicy, p => p
                .AddAuthenticationSchemes(ApiKeyAuthenticationHandler.SchemeName)
                .RequireAuthenticatedUser());

        return services;
    }
}
