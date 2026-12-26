param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[A-Fa-f0-9]{64}$')]
    [string]$PublisherFingerprint,

    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]*$')]
    [string]$Distribution = 'Ubuntu-24.04',

    [ValidateSet('en', 'ru', 'fa', 'zh')]
    [string]$Language = 'en',

    [switch]$Install
)

$ErrorActionPreference = 'Stop'
$messages = @{
    en = @(
        'The signed Windows WSL launcher was not found.',
        'A configured WSL 2 Ubuntu distribution is required. See https://learn.microsoft.com/windows/wsl/install.',
        'Guard is installed. Open Guard (Ubuntu) from the desktop.',
        'The existing Guard (Ubuntu) shortcut was kept. Start Guard from Ubuntu.'
    )
    fa = @(
        'راه‌انداز امضاشدهٔ WSL در ویندوز پیدا نشد.',
        'Ubuntu باید در WSL 2 آماده شده باشد. راهنما https://learn.microsoft.com/windows/wsl/install.',
        'Guard نصب شد. میان‌بر Guard (Ubuntu) را روی میزکار باز کنید.',
        'میان‌بر قبلی Guard (Ubuntu) حفظ شد. Guard را از Ubuntu اجرا کنید.'
    )
    zh = @(
        '未找到签名有效的 Windows WSL 启动程序。',
        '需要已配置的 WSL 2 Ubuntu。请参阅 https://learn.microsoft.com/windows/wsl/install。',
        'Guard 已安装。请从桌面打开 Guard (Ubuntu)。',
        '已保留现有的 Guard (Ubuntu) 快捷方式。请从 Ubuntu 启动 Guard。'
    )
}
$message = $messages[$Language]
if (!$message) { $message = $messages['en'] }
$wsl = Join-Path $env:WINDIR 'System32/wsl.exe'
if (!(Test-Path -LiteralPath $wsl -PathType Leaf)) { throw $message[0] }
$signature = Get-AuthenticodeSignature -LiteralPath $wsl
if ($signature.Status -ne 'Valid' -or !$signature.IsOSBinary) { throw $message[0] }

$versions = ((& $wsl --list --verbose) -join "`n").Replace([string][char]0, '')
if ($LASTEXITCODE -ne 0 -or $versions -notmatch ('(?m)^\s*\*?\s*' + [regex]::Escape($Distribution) + '\s+[^\r\n]+\s2\s*$')) {
    throw $message[1]
}
$location = ((& $wsl -d $Distribution --exec /usr/bin/wslpath -a -u $PSScriptRoot) -join "`n").Trim()
if ($LASTEXITCODE -ne 0 -or !$location.StartsWith('/') -or $location -match '[\r\n"]') { throw $message[1] }

$installer = @('-d', $Distribution, '--exec', '/usr/bin/python3', "$location/install-guard.py", $location,
    '--publisher-fingerprint', $PublisherFingerprint, '--language', $Language)
if ($Install) { $installer += '--install' }
& $wsl @installer
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (!$Install) { return }

$linkPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Guard (Ubuntu).lnk'
$shortcutShell = New-Object -ComObject WScript.Shell
$link = $shortcutShell.CreateShortcut($linkPath)
$launchArguments = '-d "{0}" --exec /usr/bin/guard' -f $Distribution
if ((Test-Path -LiteralPath $linkPath) -and ($link.TargetPath -ne $wsl -or $link.Arguments -ne $launchArguments)) {
    Write-Output $message[3]
    return
}
$link.TargetPath = $wsl
$link.Arguments = $launchArguments
$link.WindowStyle = 7
$link.IconLocation = "$wsl,0"
$link.Save()
Write-Output $message[2]
