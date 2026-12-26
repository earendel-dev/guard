param(
    [string]$Distribution = 'Ubuntu-24.04',
    [Parameter(Mandatory=$true)][string]$Launcher,
    [string]$DesktopLauncher = (Join-Path $PSScriptRoot '../work/guard-wsl-launch.exe'),
    [switch]$UseSystemWsl
)

$ErrorActionPreference = 'Stop'
$launcherFile = Get-Item -LiteralPath $Launcher
if ($launcherFile.PSIsContainer) { throw 'Select an existing Bash launcher file.' }
$wslExecutable = Join-Path $env:WINDIR 'System32/wsl.exe'
$desktopLauncher = [IO.Path]::GetFullPath($DesktopLauncher)
$previousDesktopLauncher = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../work/guard-wsl-launch.exe'))
$linuxLauncher = & $wslExecutable -d $Distribution --exec wslpath -a -u $launcherFile.FullName
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($linuxLauncher)) {
    throw 'Cannot resolve the launcher inside the selected WSL distribution.'
}
if ($Distribution.Contains('"') -or $linuxLauncher.Contains('"') -or $linuxLauncher.Contains("`n")) {
    throw 'Unsupported quote or newline in shortcut arguments.'
}
$quotedSystemArguments = '-d "{0}" --exec bash "{1}"' -f $Distribution, $linuxLauncher.Trim()
$systemArguments = '-d {0} --exec bash {1}' -f $Distribution, $linuxLauncher.Trim()
$helperArguments = '-distribution "{0}" -launcher "{1}"' -f $Distribution, $linuxLauncher.Trim()
$shortcutPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Guard - WSL2.lnk'
$shortcutShell = New-Object -ComObject WScript.Shell
$shortcut = $shortcutShell.CreateShortcut($shortcutPath)
$existingManaged = ($shortcut.TargetPath -eq $wslExecutable -and $shortcut.Arguments -in @($systemArguments, $quotedSystemArguments)) -or
    (($shortcut.TargetPath -eq $desktopLauncher -or $shortcut.TargetPath -eq $previousDesktopLauncher) -and $shortcut.Arguments -eq $helperArguments)
if ((Test-Path -LiteralPath $shortcutPath) -and !$existingManaged) {
    throw 'A different shortcut already uses Guard - WSL2. Keep it or rename it before retrying.'
}
if ($UseSystemWsl) {
    if ($Distribution -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $linuxLauncher.Trim() -notmatch '^/[^\s"]+$') {
        throw 'Use the helper shortcut for WSL distribution names or launcher paths with spaces.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $wslExecutable
    if ($signature.Status -ne 'Valid' -or !$signature.IsOSBinary) {
        throw 'The Windows WSL launcher could not be verified as a signed system binary.'
    }
    $shortcut.TargetPath = $wslExecutable
    $shortcut.Arguments = $systemArguments
    $shortcut.WindowStyle = 1
} else {
    $shortcut.TargetPath = (Get-Item -LiteralPath $desktopLauncher).FullName
    $shortcut.Arguments = $helperArguments
    $shortcut.WindowStyle = 1
}
$shortcut.WorkingDirectory = $launcherFile.Directory.Parent.FullName
$shortcut.Description = 'Guard development desktop in WSL2'
$shortcut.IconLocation = "$wslExecutable,0"
$shortcut.Save()
Write-Output "Created: $shortcutPath"
