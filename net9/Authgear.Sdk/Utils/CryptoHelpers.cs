using System.Security.Cryptography;

namespace Authgear.Sdk.Utils;

public static class CryptoHelpers
{
    public static byte[] ComputeSha256(byte[] data)
    {
        using var sha = SHA256.Create();
        return sha.ComputeHash(data);
    }
}
