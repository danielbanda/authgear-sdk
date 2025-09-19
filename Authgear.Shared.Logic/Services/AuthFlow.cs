using System;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Shared.Logic.Services;

public sealed class AuthFlow
{
    private readonly IAttestationProvider _attestation;
    public AuthFlow(IAttestationProvider attestation) => _attestation = attestation;

    /// <summary>
    /// Example hook to prove device during sign-in.
    /// </summary>
    public async ValueTask<string> ProveDeviceAsync(byte[] nonce, CancellationToken ct = default)
    {
        var kid = await _attestation.EnsureDeviceKeyAsync(ct);
        var sig = await _attestation.SignAsync(nonce, "ES256", ct);
        var ev = await _attestation.GetEvidenceJsonAsync(ct);
        var payload = new { alg = "ES256", kid, signature = Convert.ToBase64String(sig), evidence = System.Text.Json.JsonSerializer.Deserialize<object>(ev) };

        return System.Text.Json.JsonSerializer.Serialize(payload);
    }
}
