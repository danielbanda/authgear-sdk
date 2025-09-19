using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Platforms.Linux;

public sealed class DeviceInfoLinux : IDeviceInfoProvider
{
    public string Platform => "linux";
    public string Model => "PC";
    public string OsVersion => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}
