# TPM operations. Only non-destructive operations are offered. Clearing the
# TPM is intentionally not implemented: it destroys keys that BitLocker,
# Windows Hello and other features depend on and normally needs a person at
# the console to confirm.

function Es-TpmInitialize {
    $before = Es-Tpm
    if (-not $before.present) { Es-Fail 'No TPM is present.' 'tpm-missing' }
    if ($before.ready) { return @{ ok = $true; changed = $false; tpm = $before } }
    $r = Initialize-Tpm -AllowClear:$false -AllowPhysicalPresence:$false -ErrorAction Stop
    return @{
        ok = $true; changed = $true
        tpmReady = [bool]$r.TpmReady
        restartRequired = [bool]$r.RestartRequired
        shutdownRequired = [bool]$r.ShutdownRequired
        clearRequired = [bool]$r.ClearRequired
        tpm = (Es-Tpm)
    }
}

function Es-TpmEnableAutoProvisioning {
    $before = Es-Tpm
    if (-not $before.present) { Es-Fail 'No TPM is present.' 'tpm-missing' }
    Enable-TpmAutoProvisioning -ErrorAction Stop | Out-Null
    return @{ ok = $true; tpm = (Es-Tpm) }
}

switch ($EsOp) {
    'tpm.initialize' { Es-Out (Es-TpmInitialize) }
    'tpm.enableAutoProvisioning' { Es-Out (Es-TpmEnableAutoProvisioning) }
    default { Es-Fail 'Unknown TPM operation.' 'unknown-op' }
}
