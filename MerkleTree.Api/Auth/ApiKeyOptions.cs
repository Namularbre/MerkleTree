namespace MerkleTree.Api.Auth;

/// <summary>
/// Settings of the API key authentication, bound from the <c>Auth</c> configuration section.
/// </summary>
/// <remarks>
/// Each writer (a shop, a log agent) gets its own key. The server only stores the SHA-256 of each key, so a leaked
/// configuration or Kubernetes secret does not give write access. Example with environment variables:
/// <code>
/// Auth__ApiKeys__shop=$(printf '%s' "$SHOP_KEY" | sha256sum | cut -d' ' -f1)
/// </code>
/// </remarks>
public sealed class ApiKeyOptions
{
    /// <summary>Name of the configuration section.</summary>
    public const string SectionName = "Auth";

    /// <summary>Writer name to SHA-256 of its key, in hexadecimal (64 characters).</summary>
    public Dictionary<string, string> ApiKeys { get; set; } = new(StringComparer.Ordinal);
}
