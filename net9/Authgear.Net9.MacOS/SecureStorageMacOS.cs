using System.Threading;
using System.Threading.Tasks;
using Foundation;
using Security;
using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.MacOS;

public sealed class SecureStorageMacOS : ISecureStorage
{
    private const string Service = "com.authgear.sdk";

    public ValueTask DeleteAsync(string key, CancellationToken ct = default)
    {
        var q = new SecRecord(SecKind.GenericPassword) { Service = Service, Account = key };
        SecKeyChain.Remove(q);

        return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> GetAsync(string key, CancellationToken ct = default)
    {
        var q = new SecRecord(SecKind.GenericPassword)
        {
            Service = Service,
            Account = key,
            // MatchLimit = SecMatchLimit.One, # TODO
            // ReturnData = true
        };
        var rec = SecKeyChain.QueryAsRecord(q, out var code);

        return ValueTask.FromResult(code == SecStatusCode.Success && rec?.ValueData is NSData d ? d.ToArray() : null);
    }

    public async ValueTask SetAsync(string key, byte[] value, CancellationToken ct = default)
    {
        await DeleteAsync(key, ct);
        var rec = new SecRecord(SecKind.GenericPassword) { Service = Service, Account = key, ValueData = NSData.FromArray(value) };
        SecKeyChain.Add(rec);

        await ValueTask.CompletedTask;
    }
}