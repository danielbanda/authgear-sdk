using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.Linux;

public sealed class DeviceInfoLinux : IDeviceInfoProvider
{
    public string Platform => "linux";

    public string Model => "PC";

    public string OsVersion => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}