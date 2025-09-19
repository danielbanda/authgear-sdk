using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.Linux;

public sealed class AttestationLinux : IAttestationProvider
{
    private readonly ISecureStorage _secure;
    private const string KidKey = "device.kid";
    private const string PrivKey = "device.priv";
    private const string PubKey = "device.pub";

    public AttestationLinux(ISecureStorage secure) => _secure = secure;

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        var existing = await _secure.GetAsync(KidKey, ct);
        if (existing is not null) return System.Text.Encoding.UTF8.GetString(existing);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var kid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        var pkcs8 = ecdsa.ExportPkcs8PrivateKey();

        await _secure.SetAsync(KidKey, System.Text.Encoding.UTF8.GetBytes(kid), ct);
        await _secure.SetAsync(PubKey, spki, ct);
        await _secure.SetAsync(PrivKey, pkcs8, ct);
        return kid;
    }

    public async ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        var pkcs8 = await _secure.GetAsync(PrivKey, ct);
        if (pkcs8 is null) await EnsureDeviceKeyAsync(ct);
        var pkcs8b = await _secure.GetAsync(PrivKey, ct);
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(pkcs8b!, out _);
        return ecdsa.SignData(nonce, HashAlgorithmName.SHA256);
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync(PubKey, ct);
        var hasTpm = System.IO.File.Exists("/dev/tpmrm0") || System.IO.File.Exists("/dev/tpm0");
        var obj = new { platform = "linux", ec_curve = "P-256", tpm = hasTpm, pubkey_spki = pub is null ? "" : Convert.ToBase64String(pub) };
        return System.Text.Json.JsonSerializer.Serialize(obj);
    }
}
