# Microsoft Defender operations. Changes are refused when another product
# owns protection (passive mode), when Group Policy or MDM manages the
# setting, or when Tamper Protection would silently discard the change.

$script:EsPrefRules = @{
    DisableRealtimeMonitoring = @{ kind = 'bool'; tamper = $true; policyPath = 'Real-Time Protection'; policyName = 'DisableRealtimeMonitoring'; mdm = 'AllowRealtimeMonitoring' }
    DisableBehaviorMonitoring = @{ kind = 'bool'; tamper = $true; policyPath = 'Real-Time Protection'; policyName = 'DisableBehaviorMonitoring'; mdm = 'AllowBehaviorMonitoring' }
    DisableIOAVProtection = @{ kind = 'bool'; tamper = $true; policyPath = 'Real-Time Protection'; policyName = 'DisableIOAVProtection'; mdm = 'AllowIOAVProtection' }
    DisableScriptScanning = @{ kind = 'bool'; tamper = $true; policyPath = 'Real-Time Protection'; policyName = 'DisableScriptScanning'; mdm = 'AllowScriptScanning' }
    DisableBlockAtFirstSeen = @{ kind = 'bool'; tamper = $true; policyPath = 'Spynet'; policyName = 'DisableBlockAtFirstSeen'; mdm = $null }
    MAPSReporting = @{ kind = 'enum'; values = @(0, 1, 2); tamper = $true; policyPath = 'Spynet'; policyName = 'SpynetReporting'; mdm = 'AllowCloudProtection' }
    SubmitSamplesConsent = @{ kind = 'enum'; values = @(0, 1, 2, 3); tamper = $false; policyPath = 'Spynet'; policyName = 'SubmitSamplesConsent'; mdm = 'SubmitSamplesConsent' }
    CloudBlockLevel = @{ kind = 'enum'; values = @(0, 2, 4, 6); tamper = $false; policyPath = 'MpEngine'; policyName = 'MpCloudBlockLevel'; mdm = 'CloudBlockLevel' }
    PUAProtection = @{ kind = 'enum'; values = @(0, 1, 2); tamper = $false; policyPath = ''; policyName = 'PUAProtection'; mdm = 'PUAProtection' }
    EnableNetworkProtection = @{ kind = 'enum'; values = @(0, 1, 2); tamper = $false; policyPath = 'Windows Defender Exploit Guard\Network Protection'; policyName = 'EnableNetworkProtection'; mdm = 'EnableNetworkProtection' }
    EnableControlledFolderAccess = @{ kind = 'enum'; values = @(0, 1, 2); tamper = $false; policyPath = 'Windows Defender Exploit Guard\Controlled Folder Access'; policyName = 'EnableControlledFolderAccess'; mdm = 'EnableControlledFolderAccess' }
    SignatureUpdateInterval = @{ kind = 'int'; min = 0; max = 24; tamper = $false; policyPath = 'Signature Updates'; policyName = 'SignatureUpdateInterval'; mdm = 'SignatureUpdateInterval' }
}
$script:EsDefenderPolicyBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
$script:EsDefenderMdm = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Defender'

function Es-RequireDefender([switch]$ActiveOnly) {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) { Es-Fail 'Microsoft Defender is not available on this device.' 'unsupported' }
    $s = Get-MpComputerStatus -ErrorAction Stop
    $mode = [string]$s.AMRunningMode
    if ($ActiveOnly -and $mode -ne 'Normal') {
        # "Not running" is also reported for a few seconds while Defender
        # restarts itself during platform or signature updates.
        if ($mode -eq 'Not running' -or -not $s.AMServiceEnabled) { Es-Fail 'The Microsoft Defender antimalware service is not running right now (it restarts briefly during updates). Nothing was changed; try again in a few minutes.' 'defender-unavailable' }
        Es-Fail ('Microsoft Defender is running in "' + $mode + '" mode because another product provides protection. Configuration changes are not enforced in this mode and were not applied.') 'passive-mode'
    }
    return $s
}

function Es-PolicyManaged([string]$Path, [string]$Name, [string]$MdmName) {
    $full = $(if ($Path) { Join-Path $script:EsDefenderPolicyBase $Path } else { $script:EsDefenderPolicyBase })
    if ($null -ne (Es-RegValue $full $Name)) { return 'Group Policy' }
    if ($MdmName -and $null -ne (Es-RegValue $script:EsDefenderMdm $MdmName)) { return 'MDM' }
    return $null
}

function Es-MpCmdRun {
    $location = Es-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender' 'InstallLocation'
    $exe = $null
    if ($location) { $exe = Join-Path $location 'MpCmdRun.exe' }
    if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe' }
    if (-not (Test-Path -LiteralPath $exe)) { Es-Fail 'MpCmdRun.exe was not found.' 'unsupported' }
    return $exe
}

function Es-DefenderUpdateSignatures {
    $before = Es-RequireDefender
    $method = 'Update-MpSignature'
    try { Update-MpSignature -ErrorAction Stop }
    catch {
        # Update-MpSignature fails with an RPC error when Defender restarts
        # itself mid-update; MpCmdRun does not depend on that RPC session.
        $first = Es-Str $_.Exception.Message 300
        $method = 'MpCmdRun'
        $r = Es-RunNative (Es-MpCmdRun) @('-SignatureUpdate')
        if ($r.exitCode -ne 0) { Es-Fail ('Signature update failed: ' + $first + ' / MpCmdRun exit ' + $r.exitCode + ': ' + $r.output) 'update-failed' }
    }
    $after = $null
    for ($i = 0; $i -lt 6 -and $null -eq $after; $i++) { try { $after = Get-MpComputerStatus -ErrorAction Stop } catch { Start-Sleep -Seconds 5 } }
    if ($null -eq $after) { return @{ ok = $true; method = $method; before = Es-Str $before.AntivirusSignatureVersion 40; after = $null; lastUpdated = $null } }
    return @{ ok = $true; method = $method; before = Es-Str $before.AntivirusSignatureVersion 40; after = Es-Str $after.AntivirusSignatureVersion 40; lastUpdated = Es-Date $after.AntivirusSignatureLastUpdated }
}

function Es-DefenderScan {
    Es-RequireDefender | Out-Null
    $type = [string](Es-Param 'scanType' 'QuickScan')
    $codes = @{ QuickScan = '1'; FullScan = '2'; CustomScan = '3' }
    if (-not $codes.ContainsKey($type)) { Es-Fail 'Unsupported scan type.' 'invalid-params' }
    $exe = Es-MpCmdRun
    $arguments = @('-Scan', '-ScanType', $codes[$type])
    if ($type -eq 'CustomScan') {
        $path = [string](Es-Param 'path' '')
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { Es-Fail 'The custom scan path does not exist on the device.' 'invalid-params' }
        $arguments += @('-File', ('"' + $path + '"'))
    }
    # The scan runs detached; results appear in the next status refresh.
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru
    return @{ ok = $true; started = $true; processId = $p.Id; scanType = $type }
}

function Es-DefenderSetPreference {
    $status = Es-RequireDefender -ActiveOnly
    $name = [string](Es-Param 'name' '')
    if (-not $script:EsPrefRules.ContainsKey($name)) { Es-Fail 'That Defender preference is not managed by Endpoint Security.' 'invalid-params' }
    $rule = $script:EsPrefRules[$name]
    $raw = Es-Param 'value' $null
    if ($rule.kind -eq 'bool') { if ($raw -isnot [bool]) { Es-Fail 'A true or false value is required.' 'invalid-params' }; $value = [bool]$raw }
    elseif ($rule.kind -eq 'enum') { $value = [int]$raw; if (-not ($rule.values -contains $value)) { Es-Fail 'Unsupported value.' 'invalid-params' } }
    else { $value = [int]$raw; if ($value -lt $rule.min -or $value -gt $rule.max) { Es-Fail 'Value out of range.' 'invalid-params' } }
    $managed = Es-PolicyManaged $rule.policyPath $rule.policyName $rule.mdm
    if ($managed) { Es-Fail ('This setting is managed by ' + $managed + '. Change it there; a local change would be overridden.') 'policy-managed' }
    $weakening = ($rule.tamper -and (($rule.kind -eq 'bool' -and $value -eq $true) -or ($name -eq 'MAPSReporting' -and $value -eq 0)))
    if ($weakening -and [bool]$status.IsTamperProtected) { Es-Fail 'Tamper Protection is on. Windows discards changes that weaken this protection.' 'tamper-protected' }
    $splat = @{}; $splat[$name] = $value
    Set-MpPreference @splat -ErrorAction Stop
    $effective = (Get-MpPreference).$name
    $applied = $(if ($rule.kind -eq 'bool') { [bool]$effective -eq $value } else { [int]$effective -eq $value })
    if (-not $applied) { Es-Fail ('Windows did not apply the change (effective value: ' + [string]$effective + '). Tamper Protection or another management tool may own this setting.') 'not-applied' }
    return @{ ok = $true; name = $name; value = $value }
}

function Es-DefenderExclusion {
    $status = Es-RequireDefender -ActiveOnly
    $action = [string](Es-Param 'action' '')
    $kind = [string](Es-Param 'kind' '')
    $value = [string](Es-Param 'value' '')
    $kinds = @{ path = @('ExclusionPath', 'Paths', 'ExcludedPaths'); extension = @('ExclusionExtension', 'Extensions', 'ExcludedExtensions'); process = @('ExclusionProcess', 'Processes', 'ExcludedProcesses'); ip = @('ExclusionIpAddress', 'IpAddresses', $null) }
    if ($action -notin @('add', 'remove') -or -not $kinds.ContainsKey($kind) -or -not $value -or $value.Length -gt 400) { Es-Fail 'Invalid exclusion request.' 'invalid-params' }
    $policyValues = Es-RegValues (Join-Path $script:EsDefenderPolicyBase ('Exclusions\' + $kinds[$kind][1]))
    $merge = ((Es-RegValue $script:EsDefenderPolicyBase 'DisableLocalAdminMerge') -eq 1)
    if ($policyValues.Count -gt 0 -and $merge) { Es-Fail 'Exclusions of this type are managed by Group Policy and local exclusions are not merged.' 'policy-managed' }
    if ($kinds[$kind][2] -and $null -ne (Es-RegValue $script:EsDefenderMdm $kinds[$kind][2]) -and $merge) { Es-Fail 'Exclusions of this type are managed by MDM and local exclusions are not merged.' 'policy-managed' }
    if ((Es-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' 'TPExclusions') -eq 1 -and [bool]$status.IsTamperProtected) { Es-Fail 'Exclusions are protected by Tamper Protection on this device.' 'tamper-protected' }
    $splat = @{}; $splat[$kinds[$kind][0]] = $value
    if ($action -eq 'add') { Add-MpPreference @splat -ErrorAction Stop } else { Remove-MpPreference @splat -ErrorAction Stop }
    return @{ ok = $true; action = $action; kind = $kind; value = $value }
}

function Es-DefenderAsr {
    Es-RequireDefender -ActiveOnly | Out-Null
    $id = ([string](Es-Param 'ruleId' '')).ToLowerInvariant()
    $action = [string](Es-Param 'action' '')
    if ($id -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or $action -notin @('Disabled', 'Enabled', 'AuditMode', 'Warn')) { Es-Fail 'Invalid ASR rule request.' 'invalid-params' }
    $policyRules = Es-RegValues (Join-Path $script:EsDefenderPolicyBase 'Windows Defender Exploit Guard\ASR\Rules')
    foreach ($name in $policyRules.Keys) { if ($name.ToLowerInvariant() -eq $id) { Es-Fail 'This ASR rule is managed by Group Policy.' 'policy-managed' } }
    if ($null -ne (Es-RegValue $script:EsDefenderMdm 'AttackSurfaceReductionRules')) { Es-Fail 'ASR rules on this device are managed by MDM.' 'policy-managed' }
    Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $action -ErrorAction Stop
    return @{ ok = $true; ruleId = $id; action = $action }
}

function Es-DefenderRemoveThreats {
    Es-RequireDefender | Out-Null
    $before = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive }).Count
    Remove-MpThreat -ErrorAction Stop
    $after = @(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object { $_.IsActive }).Count
    return @{ ok = $true; activeBefore = $before; activeAfter = $after }
}

switch ($EsOp) {
    'defender.updateSignatures' { Es-Out (Es-DefenderUpdateSignatures) }
    'defender.scan' { Es-Out (Es-DefenderScan) }
    'defender.setPreference' { Es-Out (Es-DefenderSetPreference) }
    'defender.exclusion' { Es-Out (Es-DefenderExclusion) }
    'defender.asr' { Es-Out (Es-DefenderAsr) }
    'defender.removeThreats' { Es-Out (Es-DefenderRemoveThreats) }
    default { Es-Fail 'Unknown Defender operation.' 'unknown-op' }
}
