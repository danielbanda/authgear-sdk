using System;
using System.Security.Cryptography;
using Authgear.Shared.Logic.Abstractions;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Net9.Windows;

public sealed class AttestationWindows : IAttestationProvider
{
    private const string KeyName = "AuthgearSdkDeviceKey";
    private readonly ISecureStorage _secure;
    public AttestationWindows(ISecureStorage secure) => _secure = secure;

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        CngKey? key = null;
        try
        {
            var prov = new CngProvider("Microsoft Platform Crypto Provider");
            key = CngKey.Exists(KeyName, prov) ? CngKey.Open(KeyName, prov)
                 : CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters { Provider = prov, KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey, ExportPolicy = CngExportPolicies.None });
        }
        catch
        {
            key = CngKey.Exists(KeyName) ? CngKey.Open(KeyName)
                 : CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters { KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey, ExportPolicy = CngExportPolicies.None });
        }

        var kid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        await _secure.SetAsync("device.kid", System.Text.Encoding.UTF8.GetBytes(kid), ct);

        using var ecdsa = new ECDsaCng(key);
        var pub = ecdsa.ExportSubjectPublicKeyInfo();
        await _secure.SetAsync("device.pub", pub, ct);

        return kid;
    }

    public ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        CngKey key = CngKey.Exists(KeyName, new CngProvider("Microsoft Platform Crypto Provider"))
            ? CngKey.Open(KeyName, new CngProvider("Microsoft Platform Crypto Provider"))
            : CngKey.Open(KeyName);

        using var ecdsa = new ECDsaCng(key);
        return ValueTask.FromResult(ecdsa.SignData(nonce, HashAlgorithmName.SHA256));
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync("device.pub", ct);
        var provider = CngKey.Exists(KeyName, new CngProvider("Microsoft Platform Crypto Provider")) ? "tpm" : "software";
        var obj = new { platform = "windows", provider, ec_curve = "P-256", pubkey_spki = pub is null ? "" : Convert.ToBase64String(pub) };
        return JsonSerializer.Serialize(obj);
    }
}
