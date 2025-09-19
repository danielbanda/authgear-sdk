using Authgear.Sdk.Interfaces;

namespace Authgear.Sdk.Windows;

public sealed class DeviceInfoWindows : IDeviceInfoProvider
{
    public string Platform => "windows";
    public string Model => "PC";
    public string OsVersion => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
}
