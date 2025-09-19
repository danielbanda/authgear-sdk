using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Net9.Attestation;

public interface IAttestationProvider
{
    ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default);

    ValueTask<byte[]> SignAsync(byte[] n, string alg = "ES256", CancellationToken ct = default);

    ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default);
}