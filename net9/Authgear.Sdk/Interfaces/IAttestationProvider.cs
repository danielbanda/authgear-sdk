using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Sdk.Interfaces;

public interface IAttestationProvider
{
    /// Ensures a device-bound asymmetric key exists and returns a stable key id (kid).
    ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default);

    /// Signs the nonce with the device key. 'alg' examples: ES256.
    ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default);

    /// Returns platform-specific evidence / metadata (JSON).
    ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default);
}
