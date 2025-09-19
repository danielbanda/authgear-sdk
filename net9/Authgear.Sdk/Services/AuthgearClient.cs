using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;
using Authgear.Sdk.Models;

namespace Authgear.Sdk.Services;

public sealed class AuthgearClient
{
    private readonly ISecureStorage _secure;
    private readonly IAttestationProvider _att;
    private readonly IDeviceInfoProvider _infoProvider;

    public AuthgearClient(ISecureStorage secure, IAttestationProvider attestation, IDeviceInfoProvider deviceInfo)
    {
        _secure = secure;
        _att = attestation;
        _infoProvider = deviceInfo;
    }

    // TODO: Integrate with actual Authgear login/refresh flows in your fork.
    public async ValueTask<AttestationResult> ProveDeviceAsync(byte[] nonce, CancellationToken ct = default)
    {
        var kid = await _att.EnsureDeviceKeyAsync(ct);
        var sig = await _att.SignAsync(nonce, "ES256", ct);
        var evidence = await _att.GetEvidenceJsonAsync(ct);

        // TODO: Emit JWK for public key (platform implementations should store/export pubkey JWK somewhere)
        return new AttestationResult
        {
            Alg = "ES256",
            Kid = kid,
            Signature = sig,
            EvidenceJson = evidence,
            Platform = _infoProvider.Platform,
            PublicKeyJwk = "" // filled by platform via secure storage or another call
        };
    }
}
