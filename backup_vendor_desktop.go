//go:build desktop

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/earendel-dev/guard/core/process"
)

const appleBackupLauncher = `
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name 'AppleInc.AppleDevices' | Where-Object {
    $_.PackageFamilyName -ceq 'AppleInc.AppleDevices_nzyj5cx40ttqa' -and $_.SignatureKind -eq 'Store'
})
if ($packages.Count -eq 0) { exit 3 }
if ($packages.Count -ne 1) { exit 4 }
Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList (
    'shell:AppsFolder\AppleInc.AppleDevices_nzyj5cx40ttqa!App'
)
`

const samsungBackupLauncher = `
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name 'SAMSUNGELECTRONICSCO.LTD.SamsungSmartSwitch' | Where-Object {
    $_.PackageFamilyName -ceq 'SAMSUNGELECTRONICSCO.LTD.SamsungSmartSwitch_3c1yjt4zspk6g' -and
    $_.SignatureKind -eq 'Store'
})
if ($packages.Count -gt 1) { exit 4 }
if ($packages.Count -eq 1) {
    Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList (
        'shell:AppsFolder\SAMSUNGELECTRONICSCO.LTD.SamsungSmartSwitch_3c1yjt4zspk6g!App'
    )
    exit 0
}
$roots = @(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
) | Where-Object { $_ } | Select-Object -Unique
foreach ($root in $roots) {
    $path = Join-Path $root 'Samsung\Smart Switch PC\SmartSwitchPC.exe'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) { exit 4 }
    $name = $signature.SignerCertificate.GetNameInfo(
        [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false
    )
    if ($name -ine 'Samsung Electronics Co., Ltd.' -and $name -ine 'Samsung Electronics Co., Ltd') { exit 4 }
    Start-Process -FilePath $path -WorkingDirectory ([Environment]::SystemDirectory)
    exit 0
}
exit 3
`

const backupStoreInstaller = `
$ErrorActionPreference = 'Stop'
$packages = @(Get-AppxPackage -Name 'Microsoft.DesktopAppInstaller' | Where-Object {
    $_.PackageFamilyName -ceq 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' -and $_.SignatureKind -in @('Store', 'System')
})
if ($packages.Count -eq 0) { exit 3 }
if ($packages.Count -ne 1) { exit 4 }
$winget = Join-Path $packages[0].InstallLocation 'winget.exe'
if (-not (Test-Path -LiteralPath $winget -PathType Leaf)) { exit 3 }
& $winget install --exact --source msstore --id $product --silent --disable-interactivity --accept-source-agreements --accept-package-agreements
# WinGet: APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE.
if ($LASTEXITCODE -notin @(0, -1978335189)) { exit 4 }
$installed = @(Get-AppxPackage -Name $packageName | Where-Object {
    $_.PackageFamilyName -ceq $family -and $_.SignatureKind -eq 'Store'
})
if ($installed.Count -ne 1) { exit 4 }
exit 0
`

const applePhoneProbe = `
$ErrorActionPreference = 'Stop'
$phone = Get-PnpDevice -PresentOnly | Where-Object {
    $_.InstanceId -match '^USB\\VID_05AC&PID_' -and $_.FriendlyName -in @('Apple iPhone', 'Apple iPad')
} | Select-Object -First 1
if ($null -eq $phone) { exit 3 }
`

// ApplePhonePresent checks USB metadata and issues no device commands.
func (d *Desktop) ApplePhonePresent() bool {
	if powershell := backupProviderPowerShell(); powershell != "" {
		out := process.Run(d.ctx, powershell, []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", applePhoneProbe}, nil, 4096, 8*time.Second)
		if out.Err == nil && !out.Truncated {
			return true
		}
	}
	if runtime.GOOS != "linux" {
		return false
	}
	const usbRoot = "/sys/bus/usb/devices"
	devices, err := os.ReadDir(usbRoot)
	if err != nil {
		return false
	}
	for _, device := range devices {
		root := filepath.Join(usbRoot, device.Name())
		vendor, err := os.ReadFile(filepath.Join(root, "idVendor"))
		if err != nil || strings.TrimSpace(string(vendor)) != "05ac" {
			continue
		}
		product, err := os.ReadFile(filepath.Join(root, "product"))
		switch strings.TrimSpace(string(product)) {
		case "iPhone", "iPad":
			return err == nil
		}
	}
	return false
}

// InstallPhoneBackup requests installation of one fixed publisher package.
// The Store owns package verification and installation.
func (d *Desktop) InstallPhoneBackup(provider string) string {
	var scope string
	switch provider {
	case "ios":
		scope = "$product = '9NP83LWLPZ9K'; $packageName = 'AppleInc.AppleDevices'; $family = 'AppleInc.AppleDevices_nzyj5cx40ttqa'\n"
	case "samsung":
		scope = "$product = '9NH4F7J77CPD'; $packageName = 'SAMSUNGELECTRONICSCO.LTD.SamsungSmartSwitch'; $family = 'SAMSUNGELECTRONICSCO.LTD.SamsungSmartSwitch_3c1yjt4zspk6g'\n"
	default:
		return "FAILED"
	}
	return d.runBackupProvider(scope+backupStoreInstaller, 4*time.Minute, "INSTALLED")
}

// StartPhoneBackup opens a verified, already-installed vendor UI. The
// manufacturer handles device selection, trust prompts and copying.
func (d *Desktop) StartPhoneBackup(provider string, consent bool) string {
	if !consent {
		return "FAILED"
	}
	var script string
	switch provider {
	case "ios":
		script = appleBackupLauncher
	case "samsung":
		script = samsungBackupLauncher
	default:
		return "FAILED"
	}
	return d.runBackupProvider(script, 15*time.Second, "OPENED")
}

func (d *Desktop) runBackupProvider(script string, timeout time.Duration, success string) string {
	if d.service == nil {
		return "FAILED"
	}
	state := d.service.StateSince("")
	if state["integrity_blocked"] == true || state["running"] == true {
		return "FAILED"
	}
	powershell := backupProviderPowerShell()
	if powershell == "" {
		return "UNAVAILABLE"
	}
	out := process.Run(d.ctx, powershell, []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script}, nil, 64<<10, timeout)
	var exit *exec.ExitError
	switch {
	case out.Err == nil && !out.Truncated:
		return success
	case errors.As(out.Err, &exit) && exit.ExitCode() == 3, errors.Is(out.Err, os.ErrNotExist):
		return "UNAVAILABLE"
	default:
		return "FAILED"
	}
}

func backupProviderPowerShell() string {
	switch runtime.GOOS {
	case "windows":
		root := os.Getenv("SystemRoot")
		if !filepath.IsAbs(root) {
			return ""
		}
		return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	case "linux":
		release, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil || !strings.Contains(strings.ToLower(string(release)), "wsl2") {
			return ""
		}
		return "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
	default:
		return ""
	}
}
