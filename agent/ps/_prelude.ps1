# Endpoint Security agent prelude. Prepended to every operation script.
# The agent module defines $EsParamsB64 and $EsOp before this text runs.
# Output contract: exactly one JSON document between @@ESJSON@@ markers.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$script:EsParams = $null
if ($EsParamsB64) {
    $script:EsParams = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EsParamsB64)) | ConvertFrom-Json
}

function Es-Param([string]$Name, $Default = $null) {
    if ($null -ne $script:EsParams -and ($script:EsParams.PSObject.Properties.Name -contains $Name)) {
        $value = $script:EsParams.$Name
        if ($null -ne $value) { return $value }
    }
    return $Default
}

function Es-Out($Object) {
    $json = ConvertTo-Json -InputObject $Object -Depth 12 -Compress
    # Escape everything outside printable ASCII so console code pages
    # cannot corrupt non-English names in transit.
    $json = [regex]::Replace($json, '[^\x20-\x7E]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
    [Console]::Out.Write('@@ESJSON@@' + $json + '@@ESJSON@@')
}

function Es-Fail([string]$Message, [string]$Code = 'error') {
    Es-Out @{ ok = $false; error = $Message; code = $Code }
    exit 0
}

function Es-Date($Value) {
    if ($Value -is [datetime] -and $Value.Year -gt 1601) { return $Value.ToUniversalTime().ToString('o') }
    return $null
}

function Es-Str($Value, [int]$Max = 512) {
    if ($null -eq $Value) { return $null }
    $s = [string]$Value
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) }
    return $s
}

function Es-Try([scriptblock]$Block) {
    try { return & $Block } catch { return @{ error = (Es-Str $_.Exception.Message 400) } }
}

function Es-RegValue([string]$Path, [string]$Name) {
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch { return $null }
}

function Es-RegValues([string]$Path) {
    $result = @{}
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        foreach ($name in $item.GetValueNames()) {
            if ($name -ne '') { $result[$name] = $item.GetValue($name) }
        }
    } catch { }
    return $result
}

function Es-FirmwareType {
    $fw = Es-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
    if ($fw -eq 2) { return 'UEFI' }
    if ($fw -eq 1) { return 'BIOS' }
    # Windows 8+ exposes the boot firmware type to every process.
    $env = [string]$env:firmware_type
    if ($env -eq 'UEFI') { return 'UEFI' }
    if ($env -eq 'Legacy') { return 'BIOS' }
    return 'Unknown'
}

function Es-Platform {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $fw = Es-FirmwareType
    return @{
        caption = Es-Str $os.Caption 200
        version = Es-Str $os.Version 40
        build = Es-Str $os.BuildNumber 20
        ubr = Es-RegValue $cv 'UBR'
        displayVersion = Es-Str (Es-RegValue $cv 'DisplayVersion') 20
        editionId = Es-Str (Es-RegValue $cv 'EditionID') 60
        installationType = Es-Str (Es-RegValue $cv 'InstallationType') 40
        sku = [int]$os.OperatingSystemSKU
        productType = [int]$os.ProductType
        domainJoined = [bool]$cs.PartOfDomain
        domain = Es-Str $cs.Domain 200
        model = Es-Str $cs.Model 120
        manufacturer = Es-Str $cs.Manufacturer 120
        hypervisor = [bool]$cs.HypervisorPresent
        firmwareType = $fw
        psVersion = Es-Str $PSVersionTable.PSVersion.ToString() 20
        languageMode = Es-Str $ExecutionContext.SessionState.LanguageMode.ToString() 40
        lastBoot = Es-Date $os.LastBootUpTime
    }
}

$script:EsFveNames = @('UseAdvancedStartup', 'EnableBDEWithNoTPM', 'UseTPM', 'UseTPMPIN', 'UseTPMKey', 'UseTPMKeyPIN',
    'EncryptionMethodWithXtsOs', 'EncryptionMethodWithXtsFdv', 'EncryptionMethodWithXtsRdv', 'EncryptionMethod',
    'OSRecovery', 'OSRequireActiveDirectoryBackup', 'OSActiveDirectoryBackup', 'OSManageDRA', 'OSHideRecoveryPage',
    'FDVRecovery', 'FDVRequireActiveDirectoryBackup', 'FDVActiveDirectoryBackup', 'OSEncryptionType', 'FDVEncryptionType', 'RDVDenyWriteAccess', 'FDVDenyWriteAccess')

function Es-FvePolicy {
    $values = Es-RegValues 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
    $policy = @{}
    foreach ($name in $script:EsFveNames) { if ($values.ContainsKey($name)) { $policy[$name] = [int]$values[$name] } }
    $advanced = ($policy['UseAdvancedStartup'] -eq 1)
    $tpmOnlyAllowed = $true
    if ($advanced) {
        if ($policy.ContainsKey('UseTPM') -and $policy['UseTPM'] -eq 0) { $tpmOnlyAllowed = $false }
        foreach ($name in @('UseTPMPIN', 'UseTPMKey', 'UseTPMKeyPIN')) {
            if ($policy.ContainsKey($name) -and $policy[$name] -eq 1) { $tpmOnlyAllowed = $false }
        }
    }
    return @{
        configured = ($policy.Count -gt 0)
        values = $policy
        tpmOnlyAllowed = $tpmOnlyAllowed
        prebootAuthRequired = (-not $tpmOnlyAllowed)
        noTpmAllowed = ($advanced -and $policy['EnableBDEWithNoTPM'] -eq 1)
        requiresAdBackup = ($policy['OSRequireActiveDirectoryBackup'] -eq 1)
        osMethodPolicy = $policy['EncryptionMethodWithXtsOs']
        fdvMethodPolicy = $policy['EncryptionMethodWithXtsFdv']
    }
}

$script:EsBitLockerNs = 'root\cimv2\Security\MicrosoftVolumeEncryption'

function Es-EncryptableVolumes {
    return @(Get-CimInstance -Namespace $script:EsBitLockerNs -ClassName Win32_EncryptableVolume -ErrorAction Stop)
}

function Es-FindVolume([string]$MountPoint) {
    foreach ($v in (Es-EncryptableVolumes)) {
        if (($v.DriveLetter -and ($v.DriveLetter.ToUpper() -eq $MountPoint.ToUpper())) -or ($v.DeviceID -eq $MountPoint)) { return $v }
    }
    return $null
}

function Es-VolumeMountPoint($Volume) {
    if ($Volume.DriveLetter) { return [string]$Volume.DriveLetter }
    return [string]$Volume.DeviceID
}

function Es-Protectors($Volume) {
    $list = @()
    $r = Invoke-CimMethod -InputObject $Volume -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = [uint32]0 }
    if ($r.ReturnValue -ne 0 -or $null -eq $r.VolumeKeyProtectorID) { return ,$list }
    foreach ($id in @($r.VolumeKeyProtectorID)) {
        $t = Invoke-CimMethod -InputObject $Volume -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = [string]$id }
        $list += @{ id = [string]$id; type = [int]$t.KeyProtectorType }
    }
    return ,$list
}

function Es-VolumeInfo($Volume) {
    $info = @{
        mountPoint = Es-VolumeMountPoint $Volume
        driveLetter = Es-Str $Volume.DriveLetter 4
        deviceId = Es-Str $Volume.DeviceID 120
        persistentVolumeId = Es-Str $Volume.PersistentVolumeID 120
        volumeType = $(if ($null -ne $Volume.VolumeType) { [int64]$Volume.VolumeType } else { $null })
        protectionStatus = [int64]$Volume.ProtectionStatus
    }
    $conv = Es-Try { Invoke-CimMethod -InputObject $Volume -MethodName GetConversionStatus -Arguments @{ PrecisionFactor = [uint32]1 } }
    if ($conv -and $null -eq $conv.error) {
        $info.conversionStatus = [int64]$conv.ConversionStatus
        $info.encryptionPercentage = [double]$conv.EncryptionPercentage / 10
        $info.wipingStatus = $(if ([int64]$conv.WipingStatus -eq 4294967295) { $null } else { [int64]$conv.WipingStatus })  # UInt32 max = not wiping
    }
    $lock = Es-Try { Invoke-CimMethod -InputObject $Volume -MethodName GetLockStatus }
    if ($lock -and $null -eq $lock.error) { $info.lockStatus = [int64]$lock.LockStatus }
    # 0 none, 1 failed, 2 pending: BitLocker set up with the hardware test waits for a restart.
    $hw = Es-Try { Invoke-CimMethod -InputObject $Volume -MethodName GetHardwareTestStatus }
    if ($hw -and $null -eq $hw.error -and $hw.ReturnValue -eq 0) { $info.hardwareTestStatus = [int64]$hw.TestStatus; $info.hardwareTestError = [int64]$hw.TestError }
    $method = Es-Try { Invoke-CimMethod -InputObject $Volume -MethodName GetEncryptionMethod }
    if ($method -and $null -eq $method.error) { $info.encryptionMethod = [int64]$method.EncryptionMethod }
    $prot = Es-Try { Es-Protectors $Volume }
    if ($prot -is [hashtable] -and $prot.ContainsKey('error')) { $info.protectorError = $prot.error; $info.keyProtectors = @() } else { $info.keyProtectors = @($prot) }
    if ($info.volumeType -ne 0) {
        $au = Es-Try { Invoke-CimMethod -InputObject $Volume -MethodName IsAutoUnlockEnabled }
        if ($au -and $null -eq $au.error -and $au.ReturnValue -eq 0) { $info.autoUnlockEnabled = [bool]$au.IsAutoUnlockEnabled }
    }
    return $info
}

function Es-NumericalPassword($Volume, [string]$ProtectorId) {
    $r = Invoke-CimMethod -InputObject $Volume -MethodName GetKeyProtectorNumericalPassword -Arguments @{ VolumeKeyProtectorID = $ProtectorId }
    if ($r.ReturnValue -ne 0) { return $null }
    return [string]$r.NumericalPassword
}

function Es-Sha256Hex([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($Value))
        return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

function Es-Tpm {
    $wmi = $null
    try { $wmi = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop } catch {
        # An inaccessible or missing TPM namespace is not proof that no TPM exists.
        return @{ present = $null; error = ('TPM information is unavailable: ' + (Es-Str $_.Exception.Message 200)) }
    }
    $result = @{ present = $false }
    if ($null -eq $wmi) { return $result }
    $result.present = $true
    $result.specVersion = Es-Str $wmi.SpecVersion 60
    $result.specMajor = Es-Str (([string]$wmi.SpecVersion).Split(',')[0].Trim()) 10
    $result.manufacturerId = [long]$wmi.ManufacturerId
    $result.manufacturerIdTxt = Es-Str $wmi.ManufacturerIdTxt 20
    $result.manufacturerVersion = Es-Str $wmi.ManufacturerVersion 60
    $result.physicalPresenceVersion = Es-Str $wmi.PhysicalPresenceVersionInfo 20
    # The operation queued for the firmware at the next restart (physical presence interface).
    # On some devices, asking for the confirmation status of an operation makes
    # that operation show up as the pending request, so the request says nothing
    # about what was really queued. Detect that by asking about another
    # operation, then ask about the first one again to leave the value as found.
    try {
        $ppi = @{ request = [int](Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceRequest -ErrorAction Stop).Request }
        try { $ppi.transition = [int](Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceTransition -ErrorAction Stop).Transition } catch { }
        if ($ppi.request -gt 0) {
            try { $ppi.confirmation = [int](Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceConfirmationStatus -Arguments @{ Operation = [uint32]$ppi.request } -ErrorAction Stop).ConfirmationStatus } catch { }
            try {
                $other = if ($ppi.request -eq 5) { 6 } else { 5 }
                $null = Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceConfirmationStatus -Arguments @{ Operation = [uint32]$other } -ErrorAction Stop
                $seen = [int](Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceRequest -ErrorAction Stop).Request
                $null = Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceConfirmationStatus -Arguments @{ Operation = [uint32]$ppi.request } -ErrorAction Stop
                $ppi.unreliable = ($seen -eq $other)
            } catch { }
        }
        $result.ppi = $ppi
    } catch { }
    try {
        $t = Get-Tpm -ErrorAction Stop
        $result.ready = [bool]$t.TpmReady
        $result.enabled = [bool]$t.TpmEnabled
        $result.activated = [bool]$t.TpmActivated
        $result.owned = [bool]$t.TpmOwned
        $result.restartPending = [bool]$t.RestartPending
        $result.lockedOut = [bool]$t.LockedOut
        $result.lockoutCount = [int64]$t.LockoutCount
        $result.autoProvisioning = Es-Str $t.AutoProvisioning 30
        $result.managedAuthLevel = Es-Str $t.ManagedAuthLevel 30
    } catch {
        $result.ready = $null
        $result.error = Es-Str $_.Exception.Message 300
        try {
            $result.enabled = [bool]((Invoke-CimMethod -InputObject $wmi -MethodName IsEnabled).IsEnabled)
            $result.activated = [bool]((Invoke-CimMethod -InputObject $wmi -MethodName IsActivated).IsActivated)
            $result.owned = [bool]((Invoke-CimMethod -InputObject $wmi -MethodName IsOwned).IsOwned)
        } catch { }
    }
    return $result
}

# Withdraws a pending firmware request that Es-Tpm found to be unreliable.
function Es-CancelFalseTpmRequest {
    $wmi = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction Stop
    $r = Invoke-CimMethod -InputObject $wmi -MethodName SetPhysicalPresenceRequest -Arguments @{ Request = [uint32]0 } -ErrorAction Stop
    if ($r.ReturnValue -ne 0) { return $false }
    if ([int](Invoke-CimMethod -InputObject $wmi -MethodName GetPhysicalPresenceRequest -ErrorAction Stop).Request -ne 0) { return $false }
    return (-not [bool](Get-Tpm -ErrorAction Stop).RestartPending)
}

function Es-RunNative([string]$File, [string[]]$Arguments) {
    $output = & $File @Arguments 2>&1 | Out-String
    return @{ exitCode = $LASTEXITCODE; output = (Es-Str ($output.Trim()) 2000) }
}

function Es-ManageBde([string[]]$Arguments) {
    return Es-RunNative (Join-Path $env:windir 'System32\manage-bde.exe') $Arguments
}
