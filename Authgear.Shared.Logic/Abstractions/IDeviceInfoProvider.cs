namespace Authgear.Shared.Logic.Abstractions;
public interface IDeviceInfoProvider
{
    string Platform { get; }
    string Model { get; }
    string OsVersion { get; }
}
