using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Platforms.macOS;

public sealed class DeviceInfoMacOS : IDeviceInfoProvider
{
    public string Platform => "macos";
    public string Model => "Mac"; // refine with sysctl if desired
    public string OsVersion => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}
