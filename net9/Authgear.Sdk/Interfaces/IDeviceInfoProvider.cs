namespace Authgear.Sdk.Interfaces;

public interface IDeviceInfoProvider
{
    string Platform { get; }

    string Model { get; }

    string OsVersion { get; }
}