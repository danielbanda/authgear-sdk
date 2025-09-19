using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.Windows;

public sealed class SecureStorageWindows : ISecureStorage
{
    private const string Scope = "Authgear.Net9";
    private static byte[] Protect(byte[] d) => ProtectedData.Protect(d, null, DataProtectionScope.CurrentUser);
    private static byte[] Unprotect(byte[] d) => ProtectedData.Unprotect(d, null, DataProtectionScope.CurrentUser);

    public ValueTask DeleteAsync(string key, CancellationToken ct = default)
    {
        var p = Path(key);
        if (File.Exists(p)) File.Delete(p);

        return ValueTask.CompletedTask;
    }

    public async ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var p = Path(key);
        if (!File.Exists(p)) return null;
        var enc = await File.ReadAllBytesAsync(p, ct);

        return Unprotect(enc);
    }

    public async ValueTask SetAsync(string key, byte[] v, CancellationToken ct = default)
    {
        Directory.CreateDirectory(Dir());
        var p = Path(key);
        var enc = Protect(v);
        await File.WriteAllBytesAsync(p, enc, ct);
    }

    private static string Dir() => System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Scope);

    private static string Path(string key) => System.IO.Path.Combine(Dir(), key + ".bin");
}