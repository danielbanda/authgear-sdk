using Authgear.Sdk.Interfaces;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Authgear.Sdk.Platforms.Windows;

public sealed class SecureStorageWindows : ISecureStorage
{
    private const string Scope = "Authgear.Sdk";
    private static byte[] Protect(byte[] data) => ProtectedData.Protect(data, null, DataProtectionScope.CurrentUser);
    private static byte[] Unprotect(byte[] data) => ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);

    public ValueTask DeleteAsync(string key, CancellationToken ct = default)
    {
        var path = GetPath(key);
        if (System.IO.File.Exists(path)) System.IO.File.Delete(path);
        return ValueTask.CompletedTask;
    }

    public async ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var path = GetPath(key);
        if (!System.IO.File.Exists(path)) return null;
        var enc = await System.IO.File.ReadAllBytesAsync(path, ct);
        return Unprotect(enc);
    }

    public async ValueTask SetAsync(string key, byte[] value, CancellationToken ct = default)
    {
        var dir = System.IO.Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), Scope);
        System.IO.Directory.CreateDirectory(dir);
        var path = GetPath(key);
        var enc = Protect(value);
        await System.IO.File.WriteAllBytesAsync(path, enc, ct);
    }

    private static string GetPath(string key)
    {
        var dir = System.IO.Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), Scope);
        return System.IO.Path.Combine(dir, key + ".bin");
    }
}
