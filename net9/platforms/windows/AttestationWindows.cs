using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Windows;

// Uses CNG Platform Crypto Provider (TPM) if present; else falls back to software key (still ECC P-256).
public sealed class AttestationWindows : IAttestationProvider
{
    private const string KeyName = "AuthgearSdkDeviceKey";
    private readonly ISecureStorage _secure;

    public AttestationWindows(ISecureStorage secure) => _secure = secure;

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        // Try open existing
        try
        {
            using var existing = ECDsa.Create(new ECParameters());
            // If we get here, we will just proceed to ensure/create below.
        }
        catch
        {
            /* ignore */
        }

        // Create or open named key under Platform Crypto Provider (TPM) if available
        CngKey? key = null;
        try
        {
            var name = new CngProvider("Microsoft Platform Crypto Provider");
            var lengthProperty = new CngProperty("Length", System.BitConverter.GetBytes(256), CngPropertyOptions.Persist);
            var parms = new CngKeyCreationParameters
            {
                Provider = name,
                KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
                ExportPolicy = CngExportPolicies.None,
                Parameters = { lengthProperty },
            };
            if (CngKey.Exists(KeyName, name)) key = CngKey.Open(KeyName, name);
            else key = CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, parms);
        }
        catch
        {
            // Fallback: software key provider
            if (CngKey.Exists(KeyName)) key = CngKey.Open(KeyName);
            else
                key = CngKey.Create(CngAlgorithm.ECDsaP256, KeyName, new CngKeyCreationParameters
                {
                    ExportPolicy = CngExportPolicies.None,
                    KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey
                });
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
        // The key is stored by name; open it and sign
        CngKey key;
        if (CngKey.Exists(KeyName, new CngProvider("Microsoft Platform Crypto Provider")))
            key = CngKey.Open(KeyName, new CngProvider("Microsoft Platform Crypto Provider"));
        else
            key = CngKey.Open(KeyName);

        using var ecdsa = new ECDsaCng(key);

        return ValueTask.FromResult(ecdsa.SignData(nonce, HashAlgorithmName.SHA256));
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync("device.pub", ct);
        var obj = new
        {
            platform = "windows",
            provider = (CngKey.Exists(KeyName, new CngProvider("Microsoft Platform Crypto Provider")) ? "tpm" : "software"),
            ec_curve = "P-256",
            pubkey_spki = pub is null ? "" : Convert.ToBase64String(pub)
        };

        return JsonSerializer.Serialize(obj);
    }
}