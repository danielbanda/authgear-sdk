using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Platforms.Linux;

// Minimal kernel keyring wrapper using keyutils (libkeyutils).
// Stores small blobs under user keyring.
public sealed class SecureStorageLinux : ISecureStorage
{
    private const int KEY_SPEC_USER_KEYRING = -4;

    [DllImport("libkeyutils.so.1", SetLastError = true)]
    private static extern int add_key(string type, string description, byte[] payload, nuint plen, int keyring);

    [DllImport("libkeyutils.so.1", SetLastError = true)]
    private static extern int keyctl_search(int keyring, string type, string description, int dest);

    [DllImport("libkeyutils.so.1", SetLastError = true)]
    private static extern int keyctl_read(int key, byte[] buffer, nuint buflen);

    [DllImport("libkeyutils.so.1", SetLastError = true)]
    private static extern int keyctl_unlink(int key, int keyring);

    public ValueTask DeleteAsync(string key, CancellationToken ct = default)
    {
        var id = keyctl_search(KEY_SPEC_USER_KEYRING, "user", key, 0);
        if (id >= 0) keyctl_unlink(id, KEY_SPEC_USER_KEYRING);

        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var id = keyctl_search(KEY_SPEC_USER_KEYRING, "user", key, 0);
        if (id < 0) return ValueTask.FromResult<byte[]?>(null);
        var buf = new byte[65536];
        var n = keyctl_read(id, buf, (nuint)buf.Length);
        if (n < 0) return ValueTask.FromResult<byte[]?>(null);
        Array.Resize(ref buf, n);

        return ValueTask.FromResult<byte[]?>(buf);
    }

    public ValueTask SetAsync(string key, byte[] value, CancellationToken ct = default)
    {
        // Replace by unlinking first if it exists
        _ = DeleteAsync(key, ct);
        var rc = add_key("user", key, value, (nuint)value.Length, KEY_SPEC_USER_KEYRING);
        if (rc < 0) throw new InvalidOperationException("add_key failed");

        return ValueTask.CompletedTask;
    }
}