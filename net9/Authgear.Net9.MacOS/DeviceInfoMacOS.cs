using Authgear.Shared.Logic.Abstractions;

namespace Authgear.Net9.MacOS;

public sealed class DeviceInfoMacOS : IDeviceInfoProvider
{
    public string Platform => "macos";

    public string Model => "Mac";

    public string OsVersion => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}