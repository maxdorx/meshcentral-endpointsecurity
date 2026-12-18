'use strict';

// Shared constants for the Endpoint Security plugin. Everything here is
// plain data so it can be required by the server, tests and build scripts.

const PLUGIN = 'endpointsecurity';
const PROTOCOL_VERSION = 1;

// MeshCentral device-group rights (meshuser.js). Only the ones we use.
const RIGHTS = Object.freeze({
    REMOTECONTROL: 0x00000008,
    AGENTCONSOLE: 0x00000010,
    REMOTEVIEWONLY: 0x00000100,
    NOTERMINAL: 0x00000200,
    REMOTECOMMAND: 0x00020000,
    ADMIN: 0xFFFFFFFF
});

// Plugin permissions, registered with MeshCentral's plugin permission system.
// Device-group rights are always checked in addition to these.
const PERMISSIONS = Object.freeze({
    can_view: { title: 'View security status', desc: 'View security posture and compliance for accessible devices.', default: 'allowed' },
    can_refresh: { title: 'Refresh security status', desc: 'Request a fresh security collection from accessible devices.', default: 'allowed' },
    can_manage_bitlocker: { title: 'Manage BitLocker', desc: 'Enable, disable, suspend, resume and rotate BitLocker protection.', default: 'denied' },
    can_view_recovery_keys: { title: 'View BitLocker recovery keys', desc: 'Reveal escrowed BitLocker recovery passwords. Every reveal is audited.', default: 'denied' },
    can_manage_tpm: { title: 'Manage TPM', desc: 'Run safe TPM provisioning operations.', default: 'denied' },
    can_manage_defender: { title: 'Manage Microsoft Defender', desc: 'Run scans, update signatures, change preferences, exclusions and ASR rules.', default: 'denied' },
    can_manage_firewall: { title: 'Manage Windows Firewall', desc: 'Change firewall profiles and local firewall rules.', default: 'denied' },
    can_manage_policies: { title: 'Manage security policies', desc: 'Create and change global and device-group policies and device exceptions.', default: 'denied' },
    can_bulk: { title: 'Run bulk operations', desc: 'Run operations against many devices at once.', default: 'denied' },
    can_view_audit: { title: 'View audit history', desc: 'View and export the Endpoint Security audit history.', default: 'denied' },
    can_backup: { title: 'Backup and restore', desc: 'Export backups. Restoring additionally requires full server administrator rights.', default: 'denied' }
});

// Win32_EncryptableVolume enumerations.
const CONVERSION_STATUS = Object.freeze({
    0: 'FullyDecrypted', 1: 'FullyEncrypted', 2: 'EncryptionInProgress',
    3: 'DecryptionInProgress', 4: 'EncryptionPaused', 5: 'DecryptionPaused'
});
const PROTECTION_STATUS = Object.freeze({ 0: 'Off', 1: 'On', 2: 'Unknown' });
const LOCK_STATUS = Object.freeze({ 0: 'Unlocked', 1: 'Locked' });
const HARDWARE_TEST_STATUS = Object.freeze({ 0: 'None', 1: 'Failed', 2: 'Pending' });
const ENCRYPTION_METHOD = Object.freeze({
    0: 'None', 1: 'Aes128Diffuser', 2: 'Aes256Diffuser', 3: 'Aes128', 4: 'Aes256',
    5: 'Hardware', 6: 'XtsAes128', 7: 'XtsAes256'
});
const KEY_PROTECTOR_TYPE = Object.freeze({
    0: 'Unknown', 1: 'Tpm', 2: 'ExternalKey', 3: 'RecoveryPassword', 4: 'TpmPin',
    5: 'TpmStartupKey', 6: 'TpmPinStartupKey', 7: 'PublicKey', 8: 'Password',
    9: 'TpmCertificate', 10: 'AdAccountOrGroup'
});
const VOLUME_TYPE = Object.freeze({ 0: 'OperatingSystem', 1: 'FixedData', 2: 'Removable' });
// Protector types that require a person at the console during boot.
const PREBOOT_PROTECTORS = Object.freeze(['TpmPin', 'TpmStartupKey', 'TpmPinStartupKey', 'Password', 'ExternalKey']);
// Methods Enable-BitLocker accepts.
const ENABLE_METHODS = Object.freeze(['XtsAes128', 'XtsAes256', 'Aes128', 'Aes256']);

// Microsoft Defender attack surface reduction rules.
// Source: learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
// warn:false marks the rules Microsoft documents as not supporting Warn mode.
const ASR_RULES = Object.freeze([
    { id: '56a863a9-875e-4185-98a7-b882c64b5ce5', name: 'Block abuse of exploited vulnerable signed drivers', warn: true },
    { id: '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', name: 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)', warn: false },
    { id: 'e6db77e5-3df2-4cf1-b95a-636979351e5b', name: 'Block persistence through WMI event subscription', warn: true },
    { id: '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', name: 'Block Adobe Reader from creating child processes', warn: true },
    { id: 'd4f940ab-401b-4efc-aadc-ad5f3c50688a', name: 'Block all Office applications from creating child processes', warn: true },
    { id: 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', name: 'Block executable content from email client and webmail', warn: true },
    { id: '01443614-cd74-433a-b99e-2ecdc07bfc25', name: 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion', warn: true },
    { id: '5beb7efe-fd9a-4556-801d-275e5ffc04cc', name: 'Block execution of potentially obfuscated scripts', warn: true },
    { id: 'd3e037e1-3eb8-44c8-a917-57927947596d', name: 'Block JavaScript or VBScript from launching downloaded executable content', warn: true },
    { id: '3b576869-a4ec-4529-8536-b80a7769e899', name: 'Block Office applications from creating executable content', warn: true },
    { id: '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', name: 'Block Office applications from injecting code into other processes', warn: false },
    { id: '26190899-1602-49e8-8b27-eb1d0a1ce869', name: 'Block Office communication application from creating child processes', warn: true },
    { id: 'd1e49aac-8f56-4280-b9ba-993a6d77406c', name: 'Block process creations originating from PSExec and WMI commands', warn: true },
    { id: '33ddedf1-c6e0-47cb-833e-de6133960387', name: 'Block rebooting machine in Safe Mode', warn: true },
    { id: 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', name: 'Block untrusted and unsigned processes that run from USB', warn: true },
    { id: 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', name: 'Block use of copied or impersonated system tools', warn: true },
    { id: 'a8f5898e-1dc8-49a9-9878-85004b8a61e6', name: 'Block Webshell creation for Servers', warn: true },
    { id: '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b', name: 'Block Win32 API calls from Office macros', warn: true },
    { id: 'c1db55ab-c21a-4637-bb3f-a12568109d35', name: 'Use advanced protection against ransomware', warn: true }
]);
// Get-MpPreference reports numbers; Add-MpPreference accepts these names.
const ASR_ACTIONS = Object.freeze({ 0: 'Disabled', 1: 'Enabled', 2: 'AuditMode', 6: 'Warn' });
const ASR_ACTION_NAMES = Object.freeze(['Disabled', 'Enabled', 'AuditMode', 'Warn']);

// Defender preferences the plugin is allowed to change, with validation.
// tamper:true marks settings Tamper Protection guards; disabling them is
// refused when Tamper Protection is on because Windows ignores the change.
// `label` names the protection in positive terms; `labels` names each value
// (keys are the Set-MpPreference values as strings). The "Disable…" switches
// are shown as the protection they control: false = On.
const ON_OFF_INVERTED = Object.freeze({ false: 'On', true: 'Off' });
const OFF_BLOCK_AUDIT = Object.freeze({ 0: 'Off', 1: 'On (block)', 2: 'Audit only' });
const DEFENDER_PREFERENCES = Object.freeze({
    DisableRealtimeMonitoring: { kind: 'bool', tamper: true, label: 'Real-time protection', labels: ON_OFF_INVERTED },
    DisableBehaviorMonitoring: { kind: 'bool', tamper: true, label: 'Behavior monitoring', labels: ON_OFF_INVERTED },
    DisableIOAVProtection: { kind: 'bool', tamper: true, label: 'Scanning of downloads and attachments', labels: ON_OFF_INVERTED },
    DisableScriptScanning: { kind: 'bool', tamper: true, label: 'Script scanning', labels: ON_OFF_INVERTED },
    DisableBlockAtFirstSeen: { kind: 'bool', tamper: true, label: 'Block at first sight', labels: ON_OFF_INVERTED },
    MAPSReporting: { kind: 'enum', values: [0, 1, 2], tamper: true, label: 'Cloud-delivered protection (MAPS)', labels: { 0: 'Off', 1: 'Basic', 2: 'Advanced' } },
    SubmitSamplesConsent: { kind: 'enum', values: [0, 1, 2, 3], label: 'Automatic sample submission', labels: { 0: 'Always prompt', 1: 'Send safe samples', 2: 'Never send', 3: 'Send all samples' } },
    CloudBlockLevel: { kind: 'enum', values: [0, 2, 4, 6], label: 'Cloud block level', labels: { 0: 'Default', 2: 'High', 4: 'High+', 6: 'Zero tolerance' } },
    PUAProtection: { kind: 'enum', values: [0, 1, 2], label: 'Potentially unwanted app protection', labels: OFF_BLOCK_AUDIT },
    EnableNetworkProtection: { kind: 'enum', values: [0, 1, 2], label: 'Network protection', labels: OFF_BLOCK_AUDIT },
    EnableControlledFolderAccess: { kind: 'enum', values: [0, 1, 2], label: 'Controlled folder access', labels: OFF_BLOCK_AUDIT },
    SignatureUpdateInterval: { kind: 'int', min: 0, max: 24, label: 'Signature update interval (hours)', zeroLabel: 'Default schedule' }
});

const FIREWALL_PROFILES = Object.freeze(['Domain', 'Private', 'Public']);

// Compliance check identifiers, in display order.
const CHECKS = Object.freeze([
    { id: 'bitlocker.osProtected', area: 'BitLocker', title: 'OS drive protected' },
    { id: 'bitlocker.method', area: 'BitLocker', title: 'Approved encryption method' },
    { id: 'bitlocker.fixedProtected', area: 'BitLocker', title: 'Fixed data drives protected' },
    { id: 'bitlocker.keyEscrowed', area: 'BitLocker', title: 'Recovery keys escrowed and verified' },
    { id: 'bitlocker.tpmProtector', area: 'BitLocker', title: 'OS drive uses a TPM protector' },
    { id: 'tpm.present', area: 'TPM', title: 'TPM present and enabled' },
    { id: 'tpm.ready', area: 'TPM', title: 'TPM ready for use' },
    { id: 'tpm.version', area: 'TPM', title: 'TPM 2.0' },
    { id: 'secureboot.enabled', area: 'Secure Boot', title: 'Secure Boot enabled' },
    { id: 'secureboot.ca2023', area: 'Secure Boot', title: 'Secure Boot 2023 certificates installed' },
    { id: 'defender.realtime', area: 'Defender', title: 'Real-time protection on' },
    { id: 'defender.signatures', area: 'Defender', title: 'Signatures current' },
    { id: 'defender.tamper', area: 'Defender', title: 'Tamper Protection on' },
    { id: 'defender.threats', area: 'Defender', title: 'No active threats' },
    { id: 'defender.asr', area: 'Defender', title: 'Required ASR rules configured' },
    { id: 'firewall.profiles', area: 'Firewall', title: 'All firewall profiles enabled' },
    { id: 'firewall.inbound', area: 'Firewall', title: 'Inbound connections blocked by default' }
]);

const LIMITS = Object.freeze({
    maxParamsBytes: 6000,
    maxBulkDevices: 500,
    maxBackupBytes: 50 * 1024 * 1024,
    maxAgentResultBytes: 8 * 1024 * 1024,
    maxAuditRetentionDays: 365
});

const DEFAULT_SETTINGS = Object.freeze({
    refreshIntervalHours: 6,
    staleAfterHours: 48,
    autoRemediationEnabled: false,
    firewallRollbackSeconds: 180,
    firewallConnectivityTest: true,
    auditEnabled: true,
    auditRetentionDays: 365,
    importNativeKeys: true,
    adBackupAutomatic: false,
    queueExpiryDays: 7,
    refreshConcurrency: 4
});

module.exports = {
    PLUGIN, PROTOCOL_VERSION, RIGHTS, PERMISSIONS, CONVERSION_STATUS, PROTECTION_STATUS, LOCK_STATUS, HARDWARE_TEST_STATUS,
    ENCRYPTION_METHOD, KEY_PROTECTOR_TYPE, VOLUME_TYPE, PREBOOT_PROTECTORS, ENABLE_METHODS,
    ASR_RULES, ASR_ACTIONS, ASR_ACTION_NAMES, DEFENDER_PREFERENCES, FIREWALL_PROFILES, CHECKS,
    LIMITS, DEFAULT_SETTINGS
};
