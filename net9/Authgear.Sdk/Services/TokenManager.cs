using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;
using Authgear.Sdk.Models;

namespace Authgear.Sdk.Services;

public sealed class TokenManager
{
    private readonly ISecureStorage _secure;
    private const string TokenKey = "authgear.tokenset";

    public TokenManager(ISecureStorage secure) => _secure = secure;

    public async ValueTask SaveAsync(TokenSet set, CancellationToken ct = default)
    {
        var bytes = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(set);
        await _secure.SetAsync(TokenKey, bytes, ct);
    }

    public async ValueTask<TokenSet?> LoadAsync(CancellationToken ct = default)
    {
        var bytes = await _secure.GetAsync(TokenKey, ct);
        if (bytes is null) return null;
      
        return System.Text.Json.JsonSerializer.Deserialize<TokenSet>(bytes);
    }

    public ValueTask DeleteAsync(CancellationToken ct = default)
    {
        return _secure.DeleteAsync(TokenKey, ct);
    }
}
