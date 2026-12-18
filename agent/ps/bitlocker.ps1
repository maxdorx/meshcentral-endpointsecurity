# BitLocker operations. Every mutating operation re-validates its own
# preconditions on the device; the server performs the same checks first.

function Es-RequireVolume {
    $mp = [string](Es-Param 'mountPoint' '')
    if ($mp -notmatch '^[A-Z]:$' -and $mp -notmatch '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\$') { Es-Fail 'Invalid drive.' 'invalid-params' }
    try { $v = Es-FindVolume $mp } catch { Es-Fail ('BitLocker is not available: ' + $_.Exception.Message) 'unsupported' }
    if ($null -eq $v) { Es-Fail ('Drive ' + $mp + ' was not found.') 'not-found' }
    return $v
}

function Es-RecoveryProtectorIds($Volume) {
    return @((Es-Protectors $Volume) | Where-Object { $_.type -eq 3 } | ForEach-Object { $_.id })
}

function Es-ReadRecoveryPasswords {
    $filter = [string](Es-Param 'mountPoint' '')
    $items = @()
    foreach ($v in (Es-EncryptableVolumes)) {
        $mp = Es-VolumeMountPoint $v
        if ($filter -and $mp -ne $filter) { continue }
        $info = Es-VolumeInfo $v
        foreach ($p in @($info.keyProtectors)) {
            if ($p.type -ne 3) { continue }
            $password = $null
            $errorText = $null
            try { $password = Es-NumericalPassword $v $p.id } catch { $errorText = Es-Str $_.Exception.Message 200 }
            $items += @{
                mountPoint = $mp; deviceId = $info.deviceId; persistentVolumeId = $info.persistentVolumeId
                volumeType = $info.volumeType; protectorId = $p.id; password = $password; error = $errorText
            }
        }
    }
    return @{ ok = $true; keys = $items }
}

function Es-AddRecoveryPassword {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    if ($info.lockStatus -eq 1) { Es-Fail 'The drive is locked.' 'locked' }
    $existing = @($info.keyProtectors | Where-Object { $_.type -eq 3 })
    if ($existing.Count -ge 4) { Es-Fail 'The drive already has 4 or more recovery passwords. Rotate instead.' 'too-many-protectors' }
    $r = Invoke-CimMethod -InputObject $v -MethodName ProtectKeyWithNumericalPassword -Arguments @{}
    if ($r.ReturnValue -ne 0) { Es-Fail ('Adding a recovery password failed (0x{0:X8}).' -f [uint32]$r.ReturnValue) 'bitlocker-error' }
    $id = [string]$r.VolumeKeyProtectorID
    $password = Es-NumericalPassword $v $id
    if (-not $password) { Es-Fail 'The new recovery password could not be read back.' 'bitlocker-error' }
    return @{ ok = $true; mountPoint = $info.mountPoint; deviceId = $info.deviceId; persistentVolumeId = $info.persistentVolumeId; volumeType = $info.volumeType; protectorId = $id; password = $password }
}

function Es-VerifyRecoveryPassword {
    $v = Es-RequireVolume
    $id = [string](Es-Param 'protectorId' '')
    $expected = ([string](Es-Param 'sha256' '')).ToLowerInvariant()
    if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$' -or $expected -notmatch '^[0-9a-f]{64}$') { Es-Fail 'Invalid verification request.' 'invalid-params' }
    if (-not ((Es-RecoveryProtectorIds $v) -contains $id)) { return @{ ok = $true; present = $false; match = $false } }
    $password = Es-NumericalPassword $v $id
    return @{ ok = $true; present = $true; match = ($password -and ((Es-Sha256Hex $password) -eq $expected)) }
}

function Es-EnableBitLocker {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    $method = [string](Es-Param 'encryptionMethod' 'XtsAes128')
    $methods = @{ XtsAes128 = 'xts_aes128'; XtsAes256 = 'xts_aes256'; Aes128 = 'aes128'; Aes256 = 'aes256' }
    if (-not $methods.ContainsKey($method)) { Es-Fail 'Unsupported encryption method.' 'invalid-params' }
    if ($info.volumeType -eq 2) { Es-Fail 'Removable drives are not supported.' 'unsupported' }
    # Waiting for activation: encrypted with a clear key and no protector other
    # than recovery passwords (Windows automatic device encryption).
    $realProtectors = @($info.keyProtectors | Where-Object { $_.type -ne 3 })
    $activate = ($info.protectionStatus -eq 0 -and @(1, 2, 4) -contains $info.conversionStatus -and $realProtectors.Count -eq 0)
    if ($info.conversionStatus -ne 0 -and -not $activate) { Es-Fail 'The drive is not fully decrypted.' 'state' }
    $required = @(Es-Param 'requiredRecoveryProtectorIds' @())
    if ($required.Count -lt 1) { Es-Fail 'An escrowed recovery password is required before encryption.' 'escrow-required' }
    $present = Es-RecoveryProtectorIds $v
    foreach ($id in $required) { if (-not ($present -contains [string]$id)) { Es-Fail 'The escrowed recovery password is no longer on the drive.' 'escrow-required' } }
    $policy = Es-FvePolicy
    $steps = @()
    if ($info.volumeType -eq 0) {
        if ($policy.prebootAuthRequired) { Es-Fail 'Group Policy requires a startup PIN or key. Enable BitLocker on the device itself.' 'preboot-required' }
        $tpm = Es-Tpm
        if (-not $tpm.present -or -not $tpm.ready) { Es-Fail 'The TPM is not present or not ready.' 'tpm-not-ready' }
        if ($tpm.restartPending -and $tpm.ppi -and $tpm.ppi.unreliable -and $tpm.ppi.confirmation -eq 4) {
            if (Es-CancelFalseTpmRequest) { $tpm.restartPending = $false; $steps += @{ step = 'cancel-false-tpm-request'; exitCode = 0 } }
        }
        if ($tpm.restartPending) { Es-Fail 'The TPM has a pending restart. Restart the device first.' 'tpm-not-ready' }
        $types = @($info.keyProtectors | ForEach-Object { $_.type })
        foreach ($t in $types) { if ($t -in @(2, 4, 5, 6, 8)) { Es-Fail 'The drive has a PIN, password or startup key protector.' 'preboot-required' } }
        if (-not ($types -contains 1)) {
            $add = Es-ManageBde @('-protectors', '-add', $info.mountPoint, '-tpm')
            $steps += @{ step = 'add-tpm-protector'; exitCode = $add.exitCode }
            if ($add.exitCode -ne 0) { Es-Fail ('Adding the TPM protector failed: ' + $add.output) 'bitlocker-error' }
        }
    } else {
        $os = $null
        foreach ($candidate in (Es-EncryptableVolumes)) { if ($candidate.VolumeType -eq 0) { $os = $candidate } }
        if ($null -eq $os -or [int]$os.ProtectionStatus -ne 1) { Es-Fail 'Turn on BitLocker for the OS drive first.' 'os-not-protected' }
    }
    if ($activate) {
        if ($info.volumeType -ne 0) {
            $au = Es-ManageBde @('-autounlock', '-enable', $info.mountPoint)
            $steps += @{ step = 'auto-unlock'; exitCode = $au.exitCode }
            if ($au.exitCode -ne 0) { Es-Fail ('Automatic unlock could not be enabled: ' + $au.output) 'auto-unlock-failed' }
        }
        $en = Es-ManageBde @('-protectors', '-enable', $info.mountPoint)
        $steps += @{ step = 'protectors-enable'; exitCode = $en.exitCode }
        $after = Es-VolumeInfo (Es-FindVolume $info.mountPoint)
        if ($en.exitCode -ne 0 -or $after.protectionStatus -ne 1) { Es-Fail ('Activating protection failed: ' + $en.output) 'bitlocker-error' }
        return @{ ok = $true; activated = $true; volume = $after; steps = $steps; restartRequired = $false; output = $en.output }
    }
    $arguments = @('-on', $info.mountPoint, '-em', $methods[$method])
    if ([bool](Es-Param 'usedSpaceOnly' $true)) { $arguments += '-used' }
    # The hardware test is never skipped: encryption starts only after a
    # restart proves the TPM can unlock the volume without a person.
    $on = Es-ManageBde $arguments
    $steps += @{ step = 'manage-bde-on'; exitCode = $on.exitCode }
    if ($on.exitCode -ne 0) { Es-Fail ('Enabling BitLocker failed: ' + $on.output) 'bitlocker-error' }
    if ($info.volumeType -ne 0) {
        $au = Es-ManageBde @('-autounlock', '-enable', $info.mountPoint)
        $steps += @{ step = 'auto-unlock'; exitCode = $au.exitCode }
        if ($au.exitCode -ne 0) { Es-Fail ('Encryption started but automatic unlock could not be enabled: ' + $au.output) 'auto-unlock-failed' }
    }
    $after = Es-VolumeInfo (Es-FindVolume $info.mountPoint)
    return @{ ok = $true; volume = $after; steps = $steps; restartRequired = ($info.volumeType -eq 0); output = $on.output }
}

function Es-SimpleBde([string[]]$Arguments, [string]$Label) {
    $r = Es-ManageBde $Arguments
    if ($r.exitCode -ne 0) { Es-Fail ($Label + ' failed: ' + $r.output) 'bitlocker-error' }
    return $r
}

function Es-DisableBitLocker {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    if ($info.conversionStatus -eq 0) { Es-Fail 'The drive is already fully decrypted.' 'state' }
    $r = Es-SimpleBde @('-off', $info.mountPoint) 'Disabling BitLocker'
    return @{ ok = $true; volume = (Es-VolumeInfo (Es-FindVolume $info.mountPoint)); output = $r.output }
}

function Es-SuspendBitLocker {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    $count = [int](Es-Param 'rebootCount' 1)
    if ($count -lt 0 -or $count -gt 15) { Es-Fail 'Restart count must be between 0 and 15.' 'invalid-params' }
    if ($info.protectionStatus -ne 1) { Es-Fail 'Protection is not on for this drive.' 'state' }
    $r = Es-SimpleBde @('-protectors', '-disable', $info.mountPoint, '-rebootcount', [string]$count) 'Suspending BitLocker'
    return @{ ok = $true; volume = (Es-VolumeInfo (Es-FindVolume $info.mountPoint)); output = $r.output }
}

function Es-ResumeBitLocker {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    if ($info.conversionStatus -eq 0) { Es-Fail 'The drive is not encrypted.' 'state' }
    $r = Es-SimpleBde @('-protectors', '-enable', $info.mountPoint) 'Resuming BitLocker'
    return @{ ok = $true; volume = (Es-VolumeInfo (Es-FindVolume $info.mountPoint)); output = $r.output }
}

function Es-RemoveRecoveryProtector {
    $v = Es-RequireVolume
    $id = [string](Es-Param 'protectorId' '')
    $keep = [string](Es-Param 'keepProtectorId' '')
    if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$' -or $keep -notmatch '^\{[0-9A-Fa-f-]{36}\}$' -or $id -eq $keep) { Es-Fail 'Invalid protector removal request.' 'invalid-params' }
    $ids = Es-RecoveryProtectorIds $v
    if (-not ($ids -contains $id)) { return @{ ok = $true; removed = $false; reason = 'not-present' } }
    # Never remove the last recovery password, and only remove one when the
    # replacement the server escrowed and verified is still present.
    if (-not ($ids -contains $keep)) { Es-Fail 'The new recovery password is not on the drive. The old one was not removed.' 'escrow-required' }
    $r = Invoke-CimMethod -InputObject $v -MethodName DeleteKeyProtector -Arguments @{ VolumeKeyProtectorID = $id }
    if ($r.ReturnValue -ne 0) { Es-Fail ('Removing the recovery password failed (0x{0:X8}).' -f [uint32]$r.ReturnValue) 'bitlocker-error' }
    return @{ ok = $true; removed = $true }
}

function Es-EnableAutoUnlock {
    $v = Es-RequireVolume
    $info = Es-VolumeInfo $v
    if ($info.volumeType -eq 0) { Es-Fail 'Automatic unlock applies only to data drives.' 'invalid-params' }
    $r = Es-SimpleBde @('-autounlock', '-enable', $info.mountPoint) 'Enabling automatic unlock'
    return @{ ok = $true; volume = (Es-VolumeInfo (Es-FindVolume $info.mountPoint)); output = $r.output }
}

function Es-DomainControllerReachable([string]$Domain) {
    $nltest = Join-Path $env:windir 'System32\nltest.exe'
    if (-not (Test-Path -LiteralPath $nltest)) { return $true }
    # nltest reports "not found" on stderr, which must not stop the script.
    $ErrorActionPreference = 'Continue'
    $r = Es-RunNative $nltest @(('/dsgetdc:' + $Domain), '/force')
    return ($r.exitCode -eq 0)
}

function Es-BackupToAd {
    $v = Es-RequireVolume
    $id = [string](Es-Param 'protectorId' '')
    if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { Es-Fail 'Invalid protector.' 'invalid-params' }
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if (-not $cs.PartOfDomain) { Es-Fail 'The device is not joined to an Active Directory domain.' 'not-domain-joined' }
    if (-not (Es-DomainControllerReachable $cs.Domain)) { Es-Fail 'No domain controller is reachable. Connect the device to the company network or VPN.' 'ad-unreachable' }
    # The WMI method is used because it reports "Group Policy does not permit
    # this, nothing was attempted" as its own return value (1).
    $r = Invoke-CimMethod -InputObject $v -MethodName BackupRecoveryInformationToActiveDirectory -Arguments @{ VolumeKeyProtectorID = $id }
    $code = [int64]$r.ReturnValue
    if ($code -eq 1) { Es-Fail 'Group Policy on the device does not allow saving recovery keys to Active Directory.' 'ad-policy' }
    if ($code -ne 0) { Es-Fail ('Active Directory backup failed (0x{0:X8}).' -f $code) 'ad-failed' }
    return @{ ok = $true; saved = $true }
}

switch ($EsOp) {
    'bitlocker.readRecoveryPasswords' { Es-Out (Es-ReadRecoveryPasswords) }
    'bitlocker.addRecoveryPassword' { Es-Out (Es-AddRecoveryPassword) }
    'bitlocker.verifyRecoveryPassword' { Es-Out (Es-VerifyRecoveryPassword) }
    'bitlocker.enable' { Es-Out (Es-EnableBitLocker) }
    'bitlocker.disable' { Es-Out (Es-DisableBitLocker) }
    'bitlocker.suspend' { Es-Out (Es-SuspendBitLocker) }
    'bitlocker.resume' { Es-Out (Es-ResumeBitLocker) }
    'bitlocker.removeRecoveryProtector' { Es-Out (Es-RemoveRecoveryProtector) }
    'bitlocker.enableAutoUnlock' { Es-Out (Es-EnableAutoUnlock) }
    'bitlocker.backupToAD' { Es-Out (Es-BackupToAd) }
    default { Es-Fail 'Unknown BitLocker operation.' 'unknown-op' }
}
