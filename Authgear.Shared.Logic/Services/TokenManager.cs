using System.Threading;
using System.Threading.Tasks;
using Authgear.Shared.Logic.Abstractions;
using Authgear.Shared.Logic.Models;

namespace Authgear.Shared.Logic.Services;

public sealed class TokenManager
{
    private const string Key = "authgear.tokenset";
    private readonly ISecureStorage _store;
    public TokenManager(ISecureStorage store) => _store = store;

    public async ValueTask SaveAsync(TokenSet set, CancellationToken ct = default)
    {
        var data = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(set);
        await _store.SetAsync(Key, data, ct);
    }

    public async ValueTask<TokenSet?> LoadAsync(CancellationToken ct = default)
    {
        var data = await _store.GetAsync(Key, ct);
        return data is null ? null : System.Text.Json.JsonSerializer.Deserialize<TokenSet>(data);
    }

    public ValueTask DeleteAsync(CancellationToken ct = default) => _store.DeleteAsync(Key, ct);
}
