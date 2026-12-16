# Read-only security collection. Never returns recovery passwords.

function Es-CollectBitLocker {
    $result = @{ available = $false }
    $result.policy = Es-Try { Es-FvePolicy }
    try { $volumes = Es-EncryptableVolumes } catch {
        $result.reason = 'BitLocker is not available on this device (' + (Es-Str $_.Exception.Message 200) + ').'
        return $result
    }
    $result.available = $true
    $result.moduleAvailable = [bool](Get-Module -ListAvailable -Name BitLocker)
    $result.volumes = @()
    foreach ($v in $volumes) { $result.volumes += (Es-VolumeInfo $v) }
    $winre = Es-Try {
        $out = (& (Join-Path $env:windir 'System32\reagentc.exe') /info 2>&1 | Out-String)
        @{ exitCode = $LASTEXITCODE; enabled = [bool]($out -match '(?im)^\s*Windows RE status:\s*Enabled') ; raw = (Es-Str ($out.Trim()) 600) }
    }
    $result.winre = $winre
    return $result
}

function Es-CollectSecureBoot {
    $result = @{}
    $result.firmwareType = Es-FirmwareType
    $result.uefi = ($result.firmwareType -eq 'UEFI')
    try {
        $result.enabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
        $result.supported = $true
        $result.uefi = $true
    } catch {
        $message = $_.Exception.Message
        if ($_.Exception -is [System.PlatformNotSupportedException] -or $message -match 'not supported') {
            $result.supported = $false; $result.enabled = $false
        } else { $result.error = Es-Str $message 300 }
    }
    $servicing = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
    $result.ca2023Status = Es-Str (Es-RegValue $servicing 'UEFICA2023Status') 40
    $result.ca2023Error = Es-RegValue $servicing 'UEFICA2023Error'
    $result.availableUpdates = Es-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot' 'AvailableUpdates'
    if ($result.enabled) {
        $db = Es-Try { Get-SecureBootUEFI -Name db -ErrorAction Stop }
        if ($db -and $null -eq $db.error -and $db.Bytes) {
            $text = [Text.Encoding]::ASCII.GetString($db.Bytes)
            $result.dbHasWindowsUefiCa2023 = ($text -match 'Windows UEFI CA 2023')
            $result.dbHasMicrosoftUefiCa2023 = ($text -match 'Microsoft UEFI CA 2023')
        }
    }
    return $result
}

$script:EsDefenderPrefNames = @('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning',
    'DisableBlockAtFirstSeen', 'MAPSReporting', 'SubmitSamplesConsent', 'CloudBlockLevel', 'PUAProtection',
    'EnableNetworkProtection', 'EnableControlledFolderAccess', 'SignatureUpdateInterval')

function Es-DefenderPolicyState {
    $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    $map = @{
        DisableRealtimeMonitoring = @("$base\Real-Time Protection", 'DisableRealtimeMonitoring')
        DisableBehaviorMonitoring = @("$base\Real-Time Protection", 'DisableBehaviorMonitoring')
        DisableIOAVProtection = @("$base\Real-Time Protection", 'DisableIOAVProtection')
        DisableScriptScanning = @("$base\Real-Time Protection", 'DisableScriptScanning')
        DisableBlockAtFirstSeen = @("$base\Spynet", 'DisableBlockAtFirstSeen')
        MAPSReporting = @("$base\Spynet", 'SpynetReporting')
        SubmitSamplesConsent = @("$base\Spynet", 'SubmitSamplesConsent')
        CloudBlockLevel = @("$base\MpEngine", 'MpCloudBlockLevel')
        PUAProtection = @($base, 'PUAProtection')
        EnableNetworkProtection = @("$base\Windows Defender Exploit Guard\Network Protection", 'EnableNetworkProtection')
        EnableControlledFolderAccess = @("$base\Windows Defender Exploit Guard\Controlled Folder Access", 'EnableControlledFolderAccess')
        SignatureUpdateInterval = @("$base\Signature Updates", 'SignatureUpdateInterval')
    }
    $mdm = Es-RegValues 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Defender'
    $mdmMap = @{
        DisableRealtimeMonitoring = 'AllowRealtimeMonitoring'; DisableBehaviorMonitoring = 'AllowBehaviorMonitoring'
        DisableIOAVProtection = 'AllowIOAVProtection'; DisableScriptScanning = 'AllowScriptScanning'
        MAPSReporting = 'AllowCloudProtection'; SubmitSamplesConsent = 'SubmitSamplesConsent'; CloudBlockLevel = 'CloudBlockLevel'
        PUAProtection = 'PUAProtection'; EnableNetworkProtection = 'EnableNetworkProtection'
        EnableControlledFolderAccess = 'EnableControlledFolderAccess'; SignatureUpdateInterval = 'SignatureUpdateInterval'
    }
    $managed = @{}
    foreach ($name in $map.Keys) {
        if ($null -ne (Es-RegValue $map[$name][0] $map[$name][1])) { $managed[$name] = 'GroupPolicy' }
        elseif ($mdmMap.ContainsKey($name) -and $mdm.ContainsKey($mdmMap[$name])) { $managed[$name] = 'MDM' }
    }
    $asrRules = Es-RegValues "$base\Windows Defender Exploit Guard\ASR\Rules"
    $asrManaged = @()
    foreach ($id in $asrRules.Keys) { $asrManaged += $id.ToLowerInvariant() }
    $exclusionsManaged = @{}
    foreach ($kind in @('Paths', 'Extensions', 'Processes', 'IpAddresses')) {
        if ((Es-RegValues "$base\Exclusions\$kind").Count -gt 0) { $exclusionsManaged[$kind] = $true }
    }
    return @{
        settings = $managed
        asrRules = $asrManaged
        asrMdm = $mdm.ContainsKey('AttackSurfaceReductionRules')
        exclusions = $exclusionsManaged
        exclusionsMdm = ($mdm.ContainsKey('ExcludedPaths') -or $mdm.ContainsKey('ExcludedExtensions') -or $mdm.ContainsKey('ExcludedProcesses'))
        disableLocalAdminMerge = ((Es-RegValue $base 'DisableLocalAdminMerge') -eq 1)
        tamperProtectedExclusions = ((Es-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' 'TPExclusions') -eq 1)
    }
}

function Es-ExclusionList($Value) {
    $list = @()
    foreach ($item in @($Value)) {
        if ($null -ne $item -and [string]$item -ne '') { $list += (Es-Str $item 400) }
    }
    if ($list.Count -eq 1 -and $list[0] -match '^N/A') { return @{ hidden = $true; items = @() } }
    return @{ hidden = $false; items = $list }
}

function Es-CollectDefender {
    $result = @{ available = $false }
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        $result.reason = 'The Microsoft Defender PowerShell module is not available.'
    } else {
        try {
            $s = Get-MpComputerStatus -ErrorAction Stop
            $result.available = $true
            $result.status = @{
                amRunningMode = Es-Str $s.AMRunningMode 40
                amServiceEnabled = [bool]$s.AMServiceEnabled
                antivirusEnabled = [bool]$s.AntivirusEnabled
                antispywareEnabled = [bool]$s.AntispywareEnabled
                realTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
                behaviorMonitorEnabled = [bool]$s.BehaviorMonitorEnabled
                ioavProtectionEnabled = [bool]$s.IoavProtectionEnabled
                onAccessProtectionEnabled = [bool]$s.OnAccessProtectionEnabled
                nisEnabled = [bool]$s.NISEnabled
                isTamperProtected = [bool]$s.IsTamperProtected
                tamperProtectionSource = Es-Str $s.TamperProtectionSource 40
                signatureVersion = Es-Str $s.AntivirusSignatureVersion 40
                signatureLastUpdated = Es-Date $s.AntivirusSignatureLastUpdated
                signatureAgeDays = $s.AntivirusSignatureAge
                signaturesOutOfDate = [bool]$s.DefenderSignaturesOutOfDate
                productVersion = Es-Str $s.AMProductVersion 40
                engineVersion = Es-Str $s.AMEngineVersion 40
                quickScanEnd = Es-Date $s.QuickScanEndTime
                fullScanEnd = Es-Date $s.FullScanEndTime
                quickScanAgeDays = $s.QuickScanAge
                fullScanAgeDays = $s.FullScanAge
                computerState = $s.ComputerState
                isVirtualMachine = [bool]$s.IsVirtualMachine
            }
        } catch { $result.reason = 'Microsoft Defender status is unavailable: ' + (Es-Str $_.Exception.Message 300) }
    }
    if ($result.available) {
        $prefs = Es-Try {
            $p = Get-MpPreference -ErrorAction Stop
            $values = @{}
            foreach ($name in $script:EsDefenderPrefNames) {
                $v = $p.$name
                if ($v -is [bool]) { $values[$name] = $v } elseif ($null -ne $v) { $values[$name] = [int64]$v } else { $values[$name] = $null }
            }
            $asr = @()
            $ids = @($p.AttackSurfaceReductionRules_Ids)
            $actions = @($p.AttackSurfaceReductionRules_Actions)
            for ($i = 0; $i -lt $ids.Count; $i++) {
                if ($ids[$i]) { $asr += @{ id = ([string]$ids[$i]).ToLowerInvariant(); action = $(if ($i -lt $actions.Count) { [int]$actions[$i] } else { $null }) } }
            }
            @{
                values = $values
                asr = $asr
                exclusions = @{
                    path = Es-ExclusionList $p.ExclusionPath
                    extension = Es-ExclusionList $p.ExclusionExtension
                    process = Es-ExclusionList $p.ExclusionProcess
                    ip = Es-ExclusionList $p.ExclusionIpAddress
                }
            }
        }
        $result.preferences = $prefs
        $result.policy = Es-Try { Es-DefenderPolicyState }
        $result.threats = Es-Try {
            $catalog = @{}
            foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $catalog[[string]$t.ThreatID] = $t }
            $active = @($catalog.Values | Where-Object { $_.IsActive })
            $detections = @()
            foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
                $t = $catalog[[string]$d.ThreatID]
                $detections += @{
                    threatId = [string]$d.ThreatID
                    name = Es-Str $(if ($t) { $t.ThreatName } else { $null }) 200
                    severityId = $(if ($t) { [int]$t.SeverityID } else { $null })
                    active = $(if ($t) { [bool]$t.IsActive } else { $null })
                    detected = Es-Date $d.InitialDetectionTime
                    statusChanged = Es-Date $d.LastThreatStatusChangeTime
                    statusId = [int]$d.ThreatStatusID
                    actionSuccess = [bool]$d.ActionSuccess
                    process = Es-Str $d.ProcessName 260
                    user = Es-Str $d.DomainUser 120
                    resources = @(@($d.Resources) | Select-Object -First 5 | ForEach-Object { Es-Str $_ 300 })
                }
            }
            @{ activeCount = $active.Count; detections = $detections }
        }
    }
    $result.securityCenter = Es-Try {
        $products = @()
        foreach ($av in @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
            $state = [int]$av.productState
            $products += @{
                name = Es-Str $av.displayName 120
                enabled = ((($state -shr 12) -band 0xF) -eq 1)
                upToDate = ((($state -shr 4) -band 0xF) -eq 0)
                isDefender = ([string]$av.displayName -match 'Windows Defender|Microsoft Defender')
            }
        }
        @{ antivirus = $products }
    }
    return $result
}

function Es-CollectFirewall {
    $result = @{ available = $false }
    if (-not (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
        $result.reason = 'The NetSecurity PowerShell module is not available.'
        return $result
    }
    $svc = Get-Service -Name mpssvc -ErrorAction SilentlyContinue
    $result.serviceStatus = Es-Str $(if ($svc) { $svc.Status } else { 'Missing' }) 30
    try {
        $active = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        $gpo = @{}
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore RSOP -ErrorAction SilentlyContinue)) { $gpo[[string]$p.Name] = $p }
        $local = @{}
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore PersistentStore -ErrorAction SilentlyContinue)) { $local[[string]$p.Name] = $p }
        $result.available = $true
        $result.profiles = @()
        foreach ($p in $active) {
            $g = $gpo[[string]$p.Name]
            $result.profiles += @{
                name = [string]$p.Name
                enabled = [string]$p.Enabled
                defaultInboundAction = [string]$p.DefaultInboundAction
                defaultOutboundAction = [string]$p.DefaultOutboundAction
                allowLocalFirewallRules = [string]$p.AllowLocalFirewallRules
                notifyOnListen = [string]$p.NotifyOnListen
                logAllowed = [string]$p.LogAllowed
                logBlocked = [string]$p.LogBlocked
                logFileName = Es-Str $p.LogFileName 260
                gpo = $(if ($g) { @{ enabled = [string]$g.Enabled; defaultInboundAction = [string]$g.DefaultInboundAction; defaultOutboundAction = [string]$g.DefaultOutboundAction; allowLocalFirewallRules = [string]$g.AllowLocalFirewallRules } } else { $null })
            }
        }
        $profileNames = Es-Try { @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { @{ name = Es-Str $_.Name 120; category = [string]$_.NetworkCategory; interface = Es-Str $_.InterfaceAlias 120 } }) }
        $result.connections = $profileNames
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)
        $counts = @{ total = $rules.Count; enabled = 0; inboundAllow = 0; inboundBlock = 0; outboundAllow = 0; outboundBlock = 0; local = 0; policy = 0 }
        foreach ($r in $rules) {
            if ([string]$r.Enabled -eq 'True') {
                $counts.enabled++
                $key = $(if ([string]$r.Direction -eq 'Inbound') { 'inbound' } else { 'outbound' }) + $(if ([string]$r.Action -eq 'Block') { 'Block' } else { 'Allow' })
                $counts[$key]++
            }
            if ([string]$r.PolicyStoreSourceType -eq 'Local') { $counts.local++ } elseif ([string]$r.PolicyStoreSourceType -in @('GroupPolicy', 'MDM')) { $counts.policy++ }
        }
        $result.ruleCounts = $counts
    } catch { $result.reason = 'Windows Firewall status is unavailable: ' + (Es-Str $_.Exception.Message 300) }
    $result.securityCenter = Es-Try {
        @(@(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop) | ForEach-Object {
            @{ name = Es-Str $_.displayName 120; enabled = (((([int]$_.productState) -shr 12) -band 0xF) -eq 1) }
        })
    }
    return $result
}

$output = @{ ok = $true; collectedAt = (Get-Date).ToUniversalTime().ToString('o') }
$output.platform = Es-Try { Es-Platform }
$output.bitlocker = Es-Try { Es-CollectBitLocker }
$output.tpm = Es-Try { Es-Tpm }
$output.secureBoot = Es-Try { Es-CollectSecureBoot }
$output.defender = Es-Try { Es-CollectDefender }
$output.firewall = Es-Try { Es-CollectFirewall }
Es-Out $output
