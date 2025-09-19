using System;
using Authgear.Shared.Logic.Abstractions;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Net9.Core.Attestation;

public static class AttestationClientExtensions
{
    public static async ValueTask<string> ProveDeviceAsync(this IAttestationProvider provider, byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        var kid = await provider.EnsureDeviceKeyAsync(ct);
        var sig = await provider.SignAsync(nonce, alg, ct);
        var evidence = await provider.GetEvidenceJsonAsync(ct);
        var payload = new { alg, kid, signature = Convert.ToBase64String(sig), evidence = JsonSerializer.Deserialize<object>(evidence) };

        return JsonSerializer.Serialize(payload);
    }
}