using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.MacOS;

public sealed class AttestationMacOS : IAttestationProvider
{
    private const string KidKey = "device.kid";
    private const string PubKey = "device.pub";
    private readonly ISecureStorage _secure;

    public AttestationMacOS(ISecureStorage s)
    {
        _secure = s;
    }

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        var e = await _secure.GetAsync(KidKey, ct);
        if (e is not null) return Encoding.UTF8.GetString(e);
        var kid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        await _secure.SetAsync(KidKey, Encoding.UTF8.GetBytes(kid), ct);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = ecdsa.ExportSubjectPublicKeyInfo();
        await _secure.SetAsync(PubKey, pub, ct);

        return kid;
    }

    public async ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        // TODO: Replace with Secure Enclave-backed persistent key + SecKeyCreateSignature
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        return ecdsa.SignData(nonce, HashAlgorithmName.SHA256);
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync(PubKey, ct);
        var obj = new { platform = "macos", secure_enclave = false, ec_curve = "P-256", pubkey_spki = pub is null ? "" : Convert.ToBase64String(pub) };

        return JsonSerializer.Serialize(obj);
    }
}