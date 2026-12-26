$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Observe($Id, [scriptblock]$Query) {
    try {
        $items = @(& $Query | Select-Object -First 257)
        $status = 'OBSERVED'
        if ($items.Count -gt 256) { $status = 'PARTIAL'; $items = @($items | Select-Object -First 256) }
        $row = @{id=$Id;status=$status;value=$items}
        $json = ConvertTo-Json -InputObject $row -Depth 6 -Compress
        if ([Text.Encoding]::UTF8.GetByteCount($json) -gt 32768) {
            $json = ConvertTo-Json -InputObject @{id=$Id;status='LIMIT_EXCEEDED';value=@()} -Compress
        }
    } catch {
        $json = ConvertTo-Json -InputObject @{id=$Id;status='NOT_AVAILABLE';value=@()} -Compress
    }
    [Console]::Out.WriteLine($json)
    [Console]::Out.Flush()
}
Observe 'secure_boot' { Confirm-SecureBootUEFI }
Observe 'tpm' { Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated }
Observe 'defender' { Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated,AntivirusSignatureVersion,IsTamperProtected }
Observe 'firewall' { Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction }
Observe 'device_guard' { Get-CimInstance -OperationTimeoutSec 5 -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,CodeIntegrityPolicyEnforcementStatus }
Observe 'operating_system' { Get-CimInstance -OperationTimeoutSec 5 Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,LastBootUpTime }
Observe 'security_services' { Get-CimInstance -OperationTimeoutSec 5 Win32_Service -Filter "Name='WinDefend' OR Name='mpssvc' OR Name='EventLog' OR Name='Schedule' OR Name='sshd' OR Name='TermService' OR Name='Sysmon' OR Name='Sysmon64'" | Select-Object Name,State,StartMode }
Observe 'services' { Get-CimInstance -OperationTimeoutSec 5 Win32_Service | Select-Object Name,State,StartMode,ServiceType }
Observe 'drivers' { Get-CimInstance -OperationTimeoutSec 5 Win32_SystemDriver | Select-Object Name,State,StartMode,ServiceType }
Observe 'scheduled_tasks' { Get-ScheduledTask | Select-Object TaskName,TaskPath,State }
Observe 'startup_entries' { Get-CimInstance -OperationTimeoutSec 5 Win32_StartupCommand | Select-Object Name,Location }
Observe 'administrators' { Get-LocalGroup -SID 'S-1-5-32-544' | Get-LocalGroupMember | Select-Object Name,ObjectClass,PrincipalSource }
Observe 'rdp_policy' { Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections }
Observe 'security_logs' { Get-WinEvent -ListLog Security,System,'Microsoft-Windows-CodeIntegrity/Operational' | Select-Object LogName,IsEnabled,RecordCount,LogMode,MaximumSizeInBytes }
