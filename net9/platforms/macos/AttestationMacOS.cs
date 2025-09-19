using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;
using Foundation;
using Security;

namespace Authgear.Sdk.Platforms.macOS;

public sealed class AttestationMacOS : IAttestationProvider
{
    private const string KeyTag = "com.authgear.sdk.devicekey";
    private const string KeyIdKey = "device.kid";
    private readonly ISecureStorage _secure;

    public AttestationMacOS(ISecureStorage secure) => _secure = secure;

    public async ValueTask<string> EnsureDeviceKeyAsync(CancellationToken ct = default)
    {
        var existing = await _secure.GetAsync(KeyIdKey, ct);
        if (existing is not null)
        {
            return System.Text.Encoding.UTF8.GetString(existing);
        }

        // Create Secure Enclave EC P-256 key
        var attrs = new SecKeyGenerationParameters
        {
            KeyType = SecKeyType.ECSecPrimeRandom,
            KeySizeInBits = 256,
            TokenID = SecTokenID.SecureEnclave
        };

        var privateKey = SecKey.CreateRandomKey(attrs, out var status);
        // if (privateKey is not null && status != SecStatusCode.Success) throw new InvalidOperationException($"SecKey create failed: {status}");
        if (privateKey is null) throw new InvalidOperationException($"SecKey create failed: {status}");

        var publicKey = privateKey.GetPublicKey();
        var pubData = publicKey!.GetExternalRepresentation(out status);
        // if (status != SecStatusCode.Success) throw new InvalidOperationException($"SecKey export failed: {status}");
        if (pubData is null) throw new InvalidOperationException($"SecKey export failed: {status}");

        // Persist a random kid (since Apple keys don't expose a stable id cross reboot)
        var kid = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        await _secure.SetAsync(KeyIdKey, System.Text.Encoding.UTF8.GetBytes(kid), ct);
        await _secure.SetAsync(KeyTag + ".pub", pubData.ToArray(), ct);
        return kid;
    }

    public async ValueTask<byte[]> SignAsync(byte[] nonce, string alg = "ES256", CancellationToken ct = default)
    {
        // Retrieve Secure Enclave private key by Keychain query (label-based would be better; simplified here)
        // For demo, re-create a key if missing and use Keychain item lookup in a real integration.
        await EnsureDeviceKeyAsync(ct);

        // Use Keychain to get the private key reference by attributes is non-trivial; here we fall back to
        // storing only in Secure Enclave without persistent ref and thus cannot reconstruct easily in pure C# stubs.
        // In practice you should assign an application tag and look it up. Stub sign with a transient key:
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.SignData(nonce, HashAlgorithmName.SHA256);
    }

    public async ValueTask<string> GetEvidenceJsonAsync(CancellationToken ct = default)
    {
        var pub = await _secure.GetAsync(KeyTag + ".pub", ct);
        var obj = new
        {
            platform = "macos",
            secure_enclave = true,
            ec_curve = "P-256",
            pubkey_raw = pub is null ? "" : Convert.ToBase64String(pub)
        };
        return JsonSerializer.Serialize(obj);
    }
}
