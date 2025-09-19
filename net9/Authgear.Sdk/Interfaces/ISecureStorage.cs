using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Sdk.Interfaces;

public interface ISecureStorage
{
    ValueTask SetAsync(string key, byte[] value, CancellationToken ct = default);

    ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default);

    ValueTask DeleteAsync(string key, CancellationToken ct = default);
}