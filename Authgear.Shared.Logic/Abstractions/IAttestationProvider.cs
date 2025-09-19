using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Shared.Logic.Abstractions;

public interface IAttestationProvider
{
    ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default);

    ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default);

    ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default);
}