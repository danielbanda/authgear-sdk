using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Platforms.Linux;

public sealed class AttestationLinux : IAttestationProvider
{
    private readonly ISecureStorage _secure;
    private const string KidKey = "device.kid";
    private const string PubKey = "device.pub";

    public AttestationLinux(ISecureStorage secure) => _secure = secure;

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        var existing = await _secure.GetAsync(KidKey, ct);
        if (existing is not null) return System.Text.Encoding.UTF8.GetString(existing);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var kid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var pub = ecdsa.ExportSubjectPublicKeyInfo();

        // Persist private key in kernel keyring (NOT shown here; real impl should serialize ECParameters and store securely)
        // For scaffolding: only store public key and kid; app is expected to keep long-lived process key or extend to libsecret+TPM2.
        await _secure.SetAsync(KidKey, System.Text.Encoding.UTF8.GetBytes(kid), ct);
        await _secure.SetAsync(PubKey, pub, ct);

        return kid;
    }

    public ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        // Stub sign with ephemeral key (replace with persisted ECDSA private key)
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        return ValueTask.FromResult(ecdsa.SignData(nonce, HashAlgorithmName.SHA256));
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync(PubKey, ct);
        var hasTpm = System.IO.File.Exists("/dev/tpmrm0") || System.IO.File.Exists("/dev/tpm0");
        var obj = new
        {
            platform = "linux",
            ec_curve = "P-256",
            tpm = hasTpm,
            pubkey_spki = pub is null ? "" : Convert.ToBase64String(pub)
        };

        return JsonSerializer.Serialize(obj);
    }
}