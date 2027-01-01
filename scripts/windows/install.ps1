[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{64}$')][string]$ExpectedManifestSHA256,
    [ValidateSet('verify','install','uninstall')][string]$Action = 'verify',
    [string]$InstallDirectory = '',
    [string]$ExpectedExecutableSHA256 = ''
)
# Run this script from trusted source. The manifest hash must come from verified
# build evidence, not a checksum downloaded beside an untrusted executable.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Windows is required.' }
if (!('C6S.Windows.InstallBootstrap' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace C6S.Windows {
    public sealed class InstallBootstrap : IDisposable {
        private readonly List<SafeFileHandle> handles = new List<SafeFileHandle>();
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
        [StructLayout(LayoutKind.Sequential)] private struct AttributeTag { public uint Attributes; public uint ReparseTag; }
        [DllImport("kernel32.dll", SetLastError=true)] private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, out AttributeTag info, uint size);
        [DllImport("kernel32.dll", SetLastError=true)] private static extern uint GetFileType(SafeFileHandle handle);
        public static FileStream OpenRegular(string path) {
            SafeFileHandle handle = CreateFileW(path, 0x80020000, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            AttributeTag info;
            if (handle.IsInvalid || GetFileType(handle) != 1 || !GetFileInformationByHandleEx(handle, 9, out info, 8) || (info.Attributes & 0x410) != 0) {
                handle.Dispose(); throw new IOException("Package file was unsafe.");
            }
            try { return new FileStream(handle, FileAccess.Read); } catch { handle.Dispose(); throw; }
        }
        public InstallBootstrap(string directory) {
            try {
                string root = Path.GetPathRoot(directory);
                string current = root;
                Hold(current);
                foreach (string part in directory.Substring(root.Length).Split(new char[]{'\\'}, StringSplitOptions.RemoveEmptyEntries)) {
                    current = Path.Combine(current, part); Hold(current);
                }
            } catch { Dispose(); throw new IOException("Package directory was unsafe."); }
        }
        private void Hold(string path) {
            // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, share READ|WRITE but
            // no DELETE; open the reparse point itself with directory semantics.
            SafeFileHandle handle = CreateFileW(path, 0x81, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (handle.IsInvalid) { handle.Dispose(); throw new IOException(); }
            handles.Add(handle);
            AttributeTag info;
            if (!GetFileInformationByHandleEx(handle, 9, out info, 8) || (info.Attributes & 0x10) == 0 || (info.Attributes & 0x400) != 0) { throw new IOException(); }
        }
        public void Dispose() { foreach (SafeFileHandle handle in handles) { handle.Dispose(); } handles.Clear(); }
    }
}
'@
}
$fence = $null
$manifestStream = $null
$installerStream = $null
$sha = $null
try {
    if ($PackageDirectory -notmatch '^[a-zA-Z]:[\\/]' -or $PackageDirectory.Substring(2).Contains(':') -or $PackageDirectory.Contains([char]0)) { throw 'Invalid package directory.' }
    $package = [IO.Path]::GetFullPath($PackageDirectory)
    $fence = New-Object C6S.Windows.InstallBootstrap($package)
    $manifestPath = Join-Path $package 'manifest.json'
    $manifestStream = [C6S.Windows.InstallBootstrap]::OpenRegular($manifestPath)
    if ($manifestStream.Length -gt 65536) { throw 'Invalid manifest.' }
    $sha = [Security.Cryptography.SHA256]::Create()
    $actualHash = [BitConverter]::ToString($sha.ComputeHash($manifestStream)).Replace('-','').ToLowerInvariant()
    if ($actualHash -cne $ExpectedManifestSHA256) { throw 'Manifest hash mismatch.' }
    $manifestStream.Position = 0
    $reader = New-Object IO.StreamReader($manifestStream, (New-Object Text.UTF8Encoding($false,$true)), $true, 1024, $true)
    try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    $row = @($manifest.files | Where-Object { $_.name -ceq 'c6s-install.exe' })
    if ($row.Count -ne 1 -or $row[0].sha256 -cnotmatch '^[0-9a-f]{64}$' -or $row[0].size -lt 1 -or $row[0].size -gt 67108864) { throw 'Invalid installer evidence.' }
    $installerPath = Join-Path $package 'c6s-install.exe'
    $installerStream = [C6S.Windows.InstallBootstrap]::OpenRegular($installerPath)
    if ($installerStream.Length -ne $row[0].size) { throw 'Invalid installer file.' }
    $installerHash = [BitConverter]::ToString($sha.ComputeHash($installerStream)).Replace('-','').ToLowerInvariant()
    if ($installerHash -cne $row[0].sha256) { throw 'Installer hash mismatch.' }
    $arguments = @($Action)
    if ($InstallDirectory) { $arguments += @('--directory', $InstallDirectory) }
    if ($Action -eq 'uninstall') {
        if ($ExpectedExecutableSHA256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Expected installed hash is required.' }
        $arguments += @('--executable-sha256',$ExpectedExecutableSHA256)
    } else { $arguments += @('--package',$package,'--manifest-sha256',$ExpectedManifestSHA256) }
    # Hold both the installer and every parent against replacement until exit.
    & $installerPath @arguments
    if ($LASTEXITCODE -ne 0) { throw 'Native package verification or installation failed.' }
} finally {
    if ($sha) { $sha.Dispose() }
    if ($installerStream) { $installerStream.Dispose() }
    if ($manifestStream) { $manifestStream.Dispose() }
    if ($fence) { $fence.Dispose() }
}
