using Authgear.Sdk.Interfaces;
using System.Threading;
using System.Threading.Tasks;
using Foundation;
using Security;

namespace Authgear.Sdk.Platforms.macOS;

public sealed class SecureStorageMacOS : ISecureStorage
{
    private const string Service = "com.authgear.sdk";

    public ValueTask DeleteAsync(string key, CancellationToken ct = default)
    {
        var query = new SecRecord(SecKind.GenericPassword)
        {
            Service = Service,
            Account = key
        };
        SecKeyChain.Remove(query);
        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var query = new SecRecord(SecKind.GenericPassword)
        {
            Service = Service,
            Account = key,
            // MatchLimit = SecMatchLimit.One,
            // ReturnData = true
        };
        var record = SecKeyChain.QueryAsRecord(query, out var code);
        if (code == SecStatusCode.Success && record?.ValueData is { } data)
        {
            return ValueTask.FromResult<byte[]?>(data.ToArray());
        }

        return ValueTask.FromResult<byte[]?>(null);
    }

    public ValueTask SetAsync(string key, byte[] value, CancellationToken ct = default)
    {
        // Remove then add (upsert)
        _ = DeleteAsync(key, ct);
        var rec = new SecRecord(SecKind.GenericPassword)
        {
            Service = Service,
            Account = key,
            ValueData = NSData.FromArray(value)
        };
        SecKeyChain.Add(rec);

        return ValueTask.CompletedTask;
    }
}