# Windows Firewall operations.
#
# Safety model for every change:
#  1. Refuse changes Group Policy/MDM owns and changes to non-local rules.
#  2. Refuse rules or profile settings that would block MeshAgent's own
#     outbound connection to the MeshCentral server (block rules always win
#     over allow rules in Windows Firewall).
#  3. Export the complete firewall policy, then register a SYSTEM scheduled
#     task that re-imports it after a short window. The agent module then
#     opens a NEW connection to the server (existing sockets survive new
#     rules, so the live control channel proves nothing) and the server
#     commits the change, which deletes the task. No commit means rollback.

$script:EsKeywords = @('LocalSubnet', 'LocalSubnet4', 'LocalSubnet6', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice', 'Ply2Renders', 'CaptivePortal')
$script:EsRemoteAccessPattern = 'Remote Desktop|Windows Remote Management|OpenSSH|Remote Assistance|Remotedesktop'
$script:EsRemoteAccessPorts = @('22', '3389', '5985', '5986')

function Es-Ipv4ToUInt([string]$Value) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Value, [ref]$ip)) { return $null }
    if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $null }
    $b = $ip.GetAddressBytes()
    return ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
}

# Returns $true when the address specification could match one of the IPs.
# Default (block detection): keywords, IPv6 ranges and unresolved server
# addresses count as matching. -Strict (allow coverage): only provable
# matches count, so an allow rule is never assumed to cover the agent.
function Es-AddressSpecMatches($Spec, [string[]]$Ips, [switch]$Strict) {
    $unknown = -not $Strict
    foreach ($item in @($Spec)) {
        $s = [string]$item
        if ($s -eq '' -or $s -eq 'Any' -or $s -eq '*') { return $true }
        if ($script:EsKeywords -contains $s) { if ($unknown) { return $true } else { continue } }
        if ($null -eq $Ips -or $Ips.Count -eq 0) { if ($unknown) { return $true } else { continue } }
        foreach ($ip in $Ips) {
            $target = Es-Ipv4ToUInt $ip
            if ($s -match '^([^/]+)/(\d+)$') {
                $net = Es-Ipv4ToUInt $Matches[1]
                if ($null -eq $net -or $null -eq $target) { if ($unknown) { return $true } else { continue } }
                $bits = [int]$Matches[2]
                $mask = $(if ($bits -eq 0) { [uint32]0 } else { [uint32]([uint64]0xFFFFFFFF -shl (32 - $bits) -band 0xFFFFFFFF) })
                if (($net -band $mask) -eq ($target -band $mask)) { return $true }
            } elseif ($s -match '^([^-]+)-([^-]+)$') {
                $lo = Es-Ipv4ToUInt $Matches[1]; $hi = Es-Ipv4ToUInt $Matches[2]
                if ($null -eq $lo -or $null -eq $hi -or $null -eq $target) { if ($unknown) { return $true } else { continue } }
                if ($target -ge $lo -and $target -le $hi) { return $true }
            } else {
                $a = $null; $b = $null
                if ([System.Net.IPAddress]::TryParse($s, [ref]$a) -and [System.Net.IPAddress]::TryParse($ip, [ref]$b) -and $a.Equals($b)) { return $true }
            }
        }
    }
    return $false
}

function Es-PortSpecMatches($Spec, [int]$Port) {
    foreach ($item in @($Spec)) {
        $s = [string]$item
        if ($s -eq '' -or $s -eq 'Any') { return $true }
        if ($s -match '^(\d+)-(\d+)$') { if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true } }
        elseif ($s -match '^\d+$') { if ([int]$s -eq $Port) { return $true } }
    }
    return $false
}

function Es-SameProgram([string]$RuleProgram, [string]$AgentProgram) {
    if (-not $RuleProgram -or $RuleProgram -eq 'Any') { return $true }
    $expanded = [Environment]::ExpandEnvironmentVariables($RuleProgram)
    return ($expanded.ToLowerInvariant() -eq $AgentProgram.ToLowerInvariant())
}

# A normalized rule: hashtable with Direction, Action, Enabled, Profile,
# Protocol, RemotePort, RemoteAddress, Program, Service.
function Es-RuleTouchesAgent($Rule, $Agent, [switch]$Strict) {
    if ([string]$Rule.Direction -ne 'Outbound') { return $false }
    if ([string]$Rule.Enabled -ne 'True') { return $false }
    # Store-app rules read "any program" but apply only to one app package
    # (and sometimes one user); they neither block nor allow MeshAgent.
    if ([string]$Rule.Package -or [string]$Rule.Owner) { return $false }
    $protocol = [string]$Rule.Protocol
    if ($protocol -and $protocol -ne 'Any' -and $protocol -ne 'TCP' -and $protocol -ne '6') { return $false }
    if (-not (Es-SameProgram ([string]$Rule.Program) $Agent.program)) { return $false }
    $service = [string]$Rule.Service
    if ($service -and $service -ne 'Any' -and $service -ne '*' -and $service -ne $Agent.service) { return $false }
    if (-not (Es-PortSpecMatches $Rule.RemotePort $Agent.serverPort)) { return $false }
    return (Es-AddressSpecMatches $Rule.RemoteAddress $Agent.serverIps -Strict:$Strict)
}

function Es-RuleHasProfile($Rule, [string]$ProfileName) {
    $p = [string]$Rule.Profile
    return ($p -eq '' -or $p -eq 'Any' -or $p -match $ProfileName)
}

function Es-AgentContext {
    $agent = Es-Param 'agent' $null
    if ($null -eq $agent -or -not $agent.program -or -not $agent.serverHost) { Es-Fail 'Agent connection details are missing.' 'invalid-params' }
    $ips = @()
    $hostName = [string]$agent.serverHost
    try { $ips = @([System.Net.Dns]::GetHostAddresses($hostName) | ForEach-Object { $_.IPAddressToString }) } catch { $ips = @() }
    return @{ program = [string]$agent.program; service = $(if ($agent.service) { [string]$agent.service } else { 'Mesh Agent' }); serverHost = $hostName; serverPort = [int]$agent.serverPort; serverIps = $ips }
}

function Es-RuleRecord($Rule, $Ports, $Addresses, $Apps, $Services) {
    $id = [string]$Rule.InstanceID
    $port = $Ports[$id]; $addr = $Addresses[$id]; $app = $Apps[$id]; $svc = $Services[$id]
    if ($null -eq $port) { $port = $Rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue }
    if ($null -eq $addr) { $addr = $Rule | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue }
    if ($null -eq $app) { $app = $Rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue }
    if ($null -eq $svc) { $svc = $Rule | Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue }
    return @{
        Name = [string]$Rule.Name
        DisplayName = Es-Str $Rule.DisplayName 260
        Description = Es-Str $Rule.Description 400
        Group = Es-Str $Rule.DisplayGroup 200
        Enabled = [string]$Rule.Enabled
        Direction = [string]$Rule.Direction
        Action = [string]$Rule.Action
        Profile = [string]$Rule.Profile
        PolicyStoreSourceType = [string]$Rule.PolicyStoreSourceType
        PolicyStoreSource = Es-Str $Rule.PolicyStoreSource 200
        Protocol = $(if ($port) { [string]$port.Protocol } else { 'Any' })
        LocalPort = $(if ($port) { @($port.LocalPort | ForEach-Object { [string]$_ }) } else { @('Any') })
        RemotePort = $(if ($port) { @($port.RemotePort | ForEach-Object { [string]$_ }) } else { @('Any') })
        LocalAddress = $(if ($addr) { @($addr.LocalAddress | ForEach-Object { [string]$_ }) } else { @('Any') })
        RemoteAddress = $(if ($addr) { @($addr.RemoteAddress | ForEach-Object { [string]$_ }) } else { @('Any') })
        Program = $(if ($app) { Es-Str $app.Program 400 } else { 'Any' })
        Package = $(if ($app -and $app.Package) { Es-Str $app.Package 200 } else { '' })
        Owner = $(if ($Rule.Owner) { Es-Str $Rule.Owner 200 } else { '' })
        Service = $(if ($svc) { Es-Str $svc.Service 200 } else { 'Any' })
    }
}

function Es-IndexById($Items) {
    $map = @{}
    foreach ($i in @($Items)) { if ($i -and $i.InstanceID) { $map[[string]$i.InstanceID] = $i } }
    return $map
}

function Es-AllRules([string]$Store) {
    $rules = @(Get-NetFirewallRule -PolicyStore $Store -ErrorAction Stop)
    $ports = Es-IndexById (Get-NetFirewallPortFilter -All -PolicyStore $Store -ErrorAction SilentlyContinue)
    $addresses = Es-IndexById (Get-NetFirewallAddressFilter -All -PolicyStore $Store -ErrorAction SilentlyContinue)
    $apps = Es-IndexById (Get-NetFirewallApplicationFilter -All -PolicyStore $Store -ErrorAction SilentlyContinue)
    $services = Es-IndexById (Get-NetFirewallServiceFilter -All -PolicyStore $Store -ErrorAction SilentlyContinue)
    $list = @()
    foreach ($r in $rules) { $list += (Es-RuleRecord $r $ports $addresses $apps $services) }
    return ,$list
}

function Es-FirewallRules {
    $direction = [string](Es-Param 'direction' '')
    $search = ([string](Es-Param 'search' '')).ToLowerInvariant()
    $limit = [int](Es-Param 'limit' 3000)
    $all = Es-AllRules 'ActiveStore'
    $rows = @()
    foreach ($r in $all) {
        if ($direction -and $r.Direction -ne $direction) { continue }
        if ($search -and -not ((([string]$r.DisplayName) + ' ' + ([string]$r.Group) + ' ' + ([string]$r.Program)).ToLowerInvariant().Contains($search))) { continue }
        $rows += $r
        if ($rows.Count -ge $limit) { break }
    }
    return @{ ok = $true; total = $all.Count; truncated = ($rows.Count -ge $limit); rules = $rows }
}

function Es-WorkPaths([string]$Token) {
    if ($Token -notmatch '^[0-9a-f]{16,64}$') { Es-Fail 'Invalid change token.' 'invalid-params' }
    $workDir = [string](Es-Param 'workDir' '')
    if (-not $workDir -or $workDir -match "['`"]" -or -not [System.IO.Path]::IsPathRooted($workDir)) { Es-Fail 'Invalid work directory.' 'invalid-params' }
    if (-not (Test-Path -LiteralPath $workDir)) { New-Item -ItemType Directory -Path $workDir -Force | Out-Null }
    return @{ file = (Join-Path $workDir ('fw-' + $Token + '.wfw')); task = ('FirewallRollback-' + $Token) }
}

function Es-RegisterRollback($Paths, [int]$Seconds) {
    # Plain system tools only. A SYSTEM task running encoded PowerShell is a
    # pattern Defender flags (Trojan:Win32/Ceprolad.A was observed for that
    # shape), and a blocked rollback would fail exactly when it is needed.
    # Actions run in order: restore the policy, delete the snapshot, delete the task.
    $sys = Join-Path $env:windir 'System32'
    $action = @(
        (New-ScheduledTaskAction -Execute (Join-Path $sys 'netsh.exe') -Argument ('advfirewall import "' + $Paths.file + '"')),
        (New-ScheduledTaskAction -Execute (Join-Path $sys 'cmd.exe') -Argument ('/d /c del /f /q "' + $Paths.file + '"')),
        (New-ScheduledTaskAction -Execute (Join-Path $sys 'schtasks.exe') -Argument ('/Delete /TN "\EndpointSecurity\' + $Paths.task + '" /F'))
    )
    $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddSeconds($Seconds))
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskPath '\EndpointSecurity\' -TaskName $Paths.task -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
}

function Es-ImportSnapshot($Paths) {
    $r = Es-RunNative (Join-Path $env:windir 'System32\netsh.exe') @('advfirewall', 'import', $Paths.file)
    return $r.exitCode -eq 0
}

function Es-ClearRollback($Paths) {
    Unregister-ScheduledTask -TaskPath '\EndpointSecurity\' -TaskName $Paths.task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Paths.file -Force -ErrorAction SilentlyContinue
}

function Es-NormalizeList($Value) {
    $list = @(@($Value) | Where-Object { $null -ne $_ -and [string]$_ -ne '' } | ForEach-Object { [string]$_ })
    if ($list.Count -eq 0) { return @('Any') }
    return $list
}

function Es-ProposedRule($Spec, $Current) {
    $rule = @{}
    if ($Current) { foreach ($k in $Current.Keys) { $rule[$k] = $Current[$k] } }
    $map = @{ direction = 'Direction'; action = 'Action'; profiles = 'Profile'; protocol = 'Protocol'; localPorts = 'LocalPort'; remotePorts = 'RemotePort'; localAddresses = 'LocalAddress'; remoteAddresses = 'RemoteAddress'; program = 'Program'; service = 'Service'; displayName = 'DisplayName'; description = 'Description' }
    foreach ($key in $map.Keys) {
        if ($Spec.PSObject.Properties.Name -contains $key -and $null -ne $Spec.$key) {
            $value = $Spec.$key
            if ($key -eq 'profiles') { $value = (@($value) -join ', ') }
            elseif ($key -in @('localPorts', 'remotePorts', 'localAddresses', 'remoteAddresses')) { $value = Es-NormalizeList $value }
            $rule[$map[$key]] = $value
        }
    }
    if ($Spec.PSObject.Properties.Name -contains 'enabled' -and $null -ne $Spec.enabled) { $rule['Enabled'] = $(if ([bool]$Spec.enabled) { 'True' } else { 'False' }) }
    foreach ($k in @('Protocol', 'Program', 'Service')) { if (-not $rule[$k]) { $rule[$k] = 'Any' } }
    foreach ($k in @('LocalPort', 'RemotePort', 'LocalAddress', 'RemoteAddress')) { if (-not $rule[$k]) { $rule[$k] = @('Any') } }
    if (-not $rule['Profile']) { $rule['Profile'] = 'Any' }
    if (-not $rule['Enabled']) { $rule['Enabled'] = 'True' }
    return $rule
}

function Es-IsRemoteAccessRule($Rule) {
    if ([string]$Rule.Direction -ne 'Inbound') { return $false }
    if ([string]$Rule.Group -match $script:EsRemoteAccessPattern -or [string]$Rule.DisplayName -match $script:EsRemoteAccessPattern) { return $true }
    foreach ($p in @($Rule.LocalPort)) { if ($script:EsRemoteAccessPorts -contains [string]$p) { return $true } }
    return $false
}

function Es-OutboundBlockProfiles {
    $names = @()
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
        if ([string]$p.Enabled -eq 'True' -and [string]$p.DefaultOutboundAction -eq 'Block') { $names += [string]$p.Name }
    }
    return ,$names
}

function Es-AgentCovered($Rules, $Agent, [string]$ProfileName, [string]$ExcludeName) {
    foreach ($r in $Rules) {
        if ($ExcludeName -and $r.Name -eq $ExcludeName) { continue }
        if ([string]$r.Action -ne 'Allow') { continue }
        if (-not (Es-RuleHasProfile $r $ProfileName)) { continue }
        if (Es-RuleTouchesAgent $r $Agent -Strict) { return $true }
    }
    return $false
}

function Es-PortArgument($List) {
    $l = @($List)
    if ($l.Count -eq 1 -and $l[0] -eq 'Any') { return 'Any' }
    return [string[]]$l
}

function Es-RuleParameters($Rule, [switch]$ForUpdate) {
    $p = @{}
    if (-not $ForUpdate) { $p.DisplayName = [string]$Rule.DisplayName; $p.Direction = [string]$Rule.Direction; $p.Group = 'Endpoint Security' }
    elseif ($Rule.DisplayName) { $p.NewDisplayName = [string]$Rule.DisplayName }
    $p.Action = [string]$Rule.Action
    $p.Enabled = [string]$Rule.Enabled
    $p.Profile = [string]$Rule.Profile
    $p.Protocol = [string]$Rule.Protocol
    if ([string]$Rule.Protocol -in @('TCP', 'UDP', '6', '17')) {
        $p.LocalPort = Es-PortArgument $Rule.LocalPort
        $p.RemotePort = Es-PortArgument $Rule.RemotePort
    }
    $p.LocalAddress = Es-PortArgument $Rule.LocalAddress
    $p.RemoteAddress = Es-PortArgument $Rule.RemoteAddress
    $p.Program = [string]$Rule.Program
    $p.Service = [string]$Rule.Service
    if ($null -ne $Rule.Description) { $p.Description = [string]$Rule.Description }
    return $p
}

function Es-FirewallApply {
    $token = [string](Es-Param 'token' '')
    $paths = Es-WorkPaths $token
    $seconds = [int](Es-Param 'rollbackSeconds' 180)
    if ($seconds -lt 60 -or $seconds -gt 1800) { Es-Fail 'The rollback window must be between 60 and 1800 seconds.' 'invalid-params' }
    $change = Es-Param 'change' $null
    if ($null -eq $change -or -not $change.kind) { Es-Fail 'No change was supplied.' 'invalid-params' }
    $agent = Es-AgentContext
    $ackRemote = [bool](Es-Param 'acknowledgeRemoteAccess' $false)
    $warnings = @()
    $prepared = $null

    # ---- Validation (no changes yet) ----
    switch ([string]$change.kind) {
        'profile' {
            $profiles = @(@($change.profiles) | ForEach-Object { [string]$_ })
            if ($profiles.Count -eq 0) { Es-Fail 'Select at least one profile.' 'invalid-params' }
            foreach ($name in $profiles) { if ($name -notin @('Domain', 'Private', 'Public')) { Es-Fail 'Unknown firewall profile.' 'invalid-params' } }
            $settings = @{}
            if ($null -ne $change.enabled) { $settings.Enabled = $(if ([bool]$change.enabled) { 'True' } else { 'False' }) }
            foreach ($pair in @(@('defaultInboundAction', 'DefaultInboundAction'), @('defaultOutboundAction', 'DefaultOutboundAction'))) {
                $v = $change.($pair[0])
                if ($null -ne $v) { if ([string]$v -notin @('Block', 'Allow', 'NotConfigured')) { Es-Fail 'Invalid default action.' 'invalid-params' }; $settings[$pair[1]] = [string]$v }
            }
            foreach ($pair in @(@('notifyOnListen', 'NotifyOnListen'), @('logBlocked', 'LogBlocked'), @('logAllowed', 'LogAllowed'))) {
                $v = $change.($pair[0])
                if ($null -ne $v) { $settings[$pair[1]] = $(if ([bool]$v) { 'True' } else { 'False' }) }
            }
            if ($settings.Count -eq 0) { Es-Fail 'No profile setting was changed.' 'invalid-params' }
            $gpo = @{}
            foreach ($p in @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction SilentlyContinue)) { $gpo[[string]$p.Name] = $p }
            foreach ($name in $profiles) {
                $g = $gpo[$name]
                if ($g) { foreach ($k in $settings.Keys) { if ([string]$g.$k -and [string]$g.$k -ne 'NotConfigured') { Es-Fail ("Group Policy configures $k for the $name profile. Change it in Group Policy.") 'policy-managed' } } }
            }
            if ($settings.DefaultOutboundAction -eq 'Block') {
                $rules = Es-AllRules 'ActiveStore'
                $missing = @($profiles | Where-Object { -not (Es-AgentCovered $rules $agent $_ $null) })
                if ($missing.Count -gt 0) {
                    if (-not [bool](Es-Param 'ensureAgentRule' $false)) { Es-Fail ('Blocking outbound traffic would disconnect MeshAgent on the ' + ($missing -join ', ') + ' profile(s). No enabled rule allows MeshAgent to reach the server. Allow Endpoint Security to create one, then retry.') 'agent-lockout' }
                    $prepared = @{ ensureAgentRule = $true }
                }
            }
            if ($prepared -eq $null) { $prepared = @{} }
            $prepared.profiles = $profiles; $prepared.settings = $settings
        }
        'createRule' {
            $rule = Es-ProposedRule $change.rule $null
            if (-not $rule.DisplayName) { Es-Fail 'A rule name is required.' 'invalid-params' }
            if ([string]$rule.Action -eq 'Block' -and (Es-RuleTouchesAgent $rule $agent)) { Es-Fail 'This block rule would stop MeshAgent from reaching the MeshCentral server. Narrow the program, port or address.' 'agent-lockout' }
            if ([string]$rule.Action -eq 'Block' -and (Es-IsRemoteAccessRule $rule) -and [string]$rule.Enabled -eq 'True' -and -not $ackRemote) { Es-Fail 'This rule blocks a remote administration port. Confirm remote access impact and retry.' 'remote-access' }
            foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) { if ([string]$p.AllowLocalFirewallRules -eq 'False' -and (Es-RuleHasProfile $rule ([string]$p.Name))) { $warnings += ('Group Policy ignores local rules on the ' + [string]$p.Name + ' profile; this rule will have no effect there.') } }
            $prepared = @{ rule = $rule }
        }
        { $_ -in @('updateRule', 'deleteRule') } {
            $name = [string]$change.name
            if (-not $name) { Es-Fail 'A rule is required.' 'invalid-params' }
            $rules = Es-AllRules 'ActiveStore'
            $current = $null
            foreach ($r in $rules) { if ($r.Name -eq $name) { $current = $r } }
            if ($null -eq $current) { Es-Fail 'The rule was not found.' 'not-found' }
            if ($current.PolicyStoreSourceType -ne 'Local') { Es-Fail ('This rule comes from ' + $current.PolicyStoreSourceType + ' and cannot be changed locally.') 'policy-managed' }
            $blockedProfiles = Es-OutboundBlockProfiles
            $proposed = $null
            if ($change.kind -eq 'updateRule') {
                $proposed = Es-ProposedRule $change.rule $current
                if ([string]$proposed.Action -eq 'Block' -and (Es-RuleTouchesAgent $proposed $agent)) { Es-Fail 'This change would block MeshAgent from reaching the MeshCentral server.' 'agent-lockout' }
            }
            $losesCoverage = ([string]$current.Action -eq 'Allow' -and (Es-RuleTouchesAgent $current $agent -Strict) -and ($null -eq $proposed -or -not (Es-RuleTouchesAgent $proposed $agent -Strict) -or [string]$proposed.Action -ne 'Allow'))
            if ($losesCoverage) {
                foreach ($profileName in $blockedProfiles) {
                    if ((Es-RuleHasProfile $current $profileName) -and -not (Es-AgentCovered $rules $agent $profileName $name)) { Es-Fail ('MeshAgent depends on this rule to reach the server on the ' + $profileName + ' profile.') 'agent-lockout' }
                }
            }
            $touchesRemote = (Es-IsRemoteAccessRule $current) -and ($change.kind -eq 'deleteRule' -or [string]$proposed.Enabled -eq 'False' -or [string]$proposed.Action -eq 'Block')
            if ($touchesRemote -and [string]$current.Action -eq 'Allow' -and -not $ackRemote) { Es-Fail 'This change affects a remote administration rule. Confirm remote access impact and retry.' 'remote-access' }
            $prepared = @{ name = $name; rule = $proposed }
        }
        default { Es-Fail 'Unknown firewall change.' 'invalid-params' }
    }

    # ---- Snapshot and dead-man rollback ----
    $export = Es-RunNative (Join-Path $env:windir 'System32\netsh.exe') @('advfirewall', 'export', $paths.file)
    if ($export.exitCode -ne 0 -or -not (Test-Path -LiteralPath $paths.file)) { Es-Fail ('Could not snapshot the firewall policy: ' + $export.output) 'snapshot-failed' }
    try { Es-RegisterRollback $paths $seconds } catch {
        Remove-Item -LiteralPath $paths.file -Force -ErrorAction SilentlyContinue
        Es-Fail ('Could not schedule the automatic rollback, so nothing was changed: ' + $_.Exception.Message) 'snapshot-failed'
    }

    # ---- Apply ----
    try {
        switch ([string]$change.kind) {
            'profile' {
                if ($prepared.ensureAgentRule) {
                    New-NetFirewallRule -Name ('ES-MeshAgent-' + $token.Substring(0, 8)) -DisplayName 'Endpoint Security - MeshAgent to MeshCentral' -Group 'Endpoint Security' -Direction Outbound -Action Allow -Program $agent.program -Protocol TCP -RemotePort ([string]$agent.serverPort) -Profile Any -Enabled True -Description 'Keeps MeshAgent connected to the MeshCentral server when outbound traffic is blocked by default.' | Out-Null
                }
                $splat = @{}
                foreach ($k in $prepared.settings.Keys) { $splat[$k] = $prepared.settings[$k] }
                Set-NetFirewallProfile -Profile $prepared.profiles @splat -ErrorAction Stop
            }
            'createRule' {
                $splat = Es-RuleParameters $prepared.rule
                $splat.Name = 'ES-' + $token.Substring(0, 16)
                New-NetFirewallRule @splat -ErrorAction Stop | Out-Null
                $prepared.name = $splat.Name
            }
            'updateRule' {
                $splat = Es-RuleParameters $prepared.rule -ForUpdate
                Set-NetFirewallRule -Name $prepared.name @splat -ErrorAction Stop
            }
            'deleteRule' { Remove-NetFirewallRule -Name $prepared.name -ErrorAction Stop }
        }
    } catch {
        $message = Es-Str $_.Exception.Message 400
        $restored = Es-ImportSnapshot $paths
        Es-ClearRollback $paths
        Es-Fail ('The change failed and the previous firewall policy was ' + $(if ($restored) { 'restored' } else { 'NOT restored; check the device' }) + ': ' + $message) 'apply-failed'
    }
    return @{ ok = $true; token = $token; pending = $true; rollbackSeconds = $seconds; ruleName = $prepared.name; warnings = $warnings }
}

function Es-FirewallCommit {
    $paths = Es-WorkPaths ([string](Es-Param 'token' ''))
    $exists = Test-Path -LiteralPath $paths.file
    Es-ClearRollback $paths
    return @{ ok = $true; committed = $exists }
}

function Es-FirewallRollback {
    $paths = Es-WorkPaths ([string](Es-Param 'token' ''))
    if (-not (Test-Path -LiteralPath $paths.file)) { return @{ ok = $true; rolledBack = $false; reason = 'No pending change.' } }
    $restored = Es-ImportSnapshot $paths
    if ($restored) { Es-ClearRollback $paths }
    return @{ ok = $restored; rolledBack = $restored; error = $(if ($restored) { $null } else { 'netsh import failed; the scheduled rollback remains armed.' }) }
}

switch ($EsOp) {
    'firewall.rules' { Es-Out (Es-FirewallRules) }
    'firewall.apply' { Es-Out (Es-FirewallApply) }
    'firewall.commit' { Es-Out (Es-FirewallCommit) }
    'firewall.rollback' { Es-Out (Es-FirewallRollback) }
    default { Es-Fail 'Unknown firewall operation.' 'unknown-op' }
}
