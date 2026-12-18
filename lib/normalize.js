'use strict';

// Converts agent collection output into a bounded, typed snapshot and a
// compact summary used by the dashboard and compliance evaluation. Agent
// output is treated as untrusted input: strings, arrays and depth are capped.

const C = require('./constants');

const MAX_DEPTH = 8;
const MAX_STRING = 2000;
const MAX_ARRAY = 500;

function sanitize(value, depth) {
    const level = depth || 0;
    if (value === null || value === undefined) return null;
    if (typeof value === 'string') return value.length > MAX_STRING ? value.slice(0, MAX_STRING) : value;
    if (typeof value === 'number') return Number.isFinite(value) ? value : null;
    if (typeof value === 'boolean') return value;
    if (level >= MAX_DEPTH) return null;
    if (Array.isArray(value)) return value.slice(0, MAX_ARRAY).map((item) => sanitize(item, level + 1));
    if (typeof value === 'object') {
        const result = {};
        let count = 0;
        for (const key of Object.keys(value)) {
            if (count++ >= 200) break;
            if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
            const safeKey = key.slice(0, 80).replace(/[.$]/g, '_');
            result[safeKey] = sanitize(value[key], level + 1);
        }
        return result;
    }
    return null;
}

function toList(value) {
    if (value === null || value === undefined || value === '') return [];
    return (Array.isArray(value) ? value : [value]).filter((item) => item !== null && item !== undefined && item !== '').map(String);
}

function bool(value) { return value === true || value === 'True' || value === 'true'; }
function num(value) { const n = Number(value); return Number.isFinite(n) ? n : null; }

// Defender reports "never" as UInt32 max.
function age(value) { const n = num(value); return n === null || n >= 4294967295 || n < 0 ? null : n; }

function normalizeVolume(v) {
    const protectors = (Array.isArray(v.keyProtectors) ? v.keyProtectors : []).map((p) => ({
        id: typeof p.id === 'string' ? p.id.slice(0, 40) : '',
        type: C.KEY_PROTECTOR_TYPE[p.type] || 'Unknown'
    }));
    const volume = {
        mountPoint: String(v.mountPoint || '').slice(0, 80),
        deviceId: String(v.deviceId || '').slice(0, 120),
        persistentVolumeId: String(v.persistentVolumeId || '').slice(0, 120),
        volumeType: C.VOLUME_TYPE[v.volumeType] || 'Unknown',
        protection: C.PROTECTION_STATUS[v.protectionStatus] || 'Unknown',
        conversion: C.CONVERSION_STATUS[v.conversionStatus] || 'Unknown',
        percentage: num(v.encryptionPercentage),
        lock: C.LOCK_STATUS[v.lockStatus] || 'Unknown',
        method: C.ENCRYPTION_METHOD[v.encryptionMethod] || (v.encryptionMethod === undefined ? 'Unknown' : 'Unknown'),
        autoUnlock: v.autoUnlockEnabled === undefined ? null : bool(v.autoUnlockEnabled),
        protectors,
        protectorError: v.protectorError ? String(v.protectorError).slice(0, 300) : null,
        hardwareTest: C.HARDWARE_TEST_STATUS[v.hardwareTestStatus] || null,
        hardwareTestError: v.hardwareTestError ? '0x' + (Number(v.hardwareTestError) >>> 0).toString(16).toUpperCase().padStart(8, '0') : null
    };
    const types = protectors.map((p) => p.type);
    volume.hasTpmProtector = types.some((t) => t === 'Tpm' || t.indexOf('Tpm') === 0);
    volume.hasRecoveryPassword = types.includes('RecoveryPassword');
    volume.hasPrebootProtector = types.some((t) => C.PREBOOT_PROTECTORS.includes(t));
    volume.state = volumeState(volume);
    return volume;
}

// Encrypted with a clear key and no real protector: what Windows automatic
// device encryption leaves until a recovery password is backed up. The data is
// readable by anyone with the disk, and "Resume" cannot help because there is
// no protector to resume with.
function waitingForActivation(v) {
    if (v.protection !== 'Off') return false;
    if (['FullyEncrypted', 'EncryptionInProgress', 'EncryptionPaused'].indexOf(v.conversion) < 0) return false;
    const real = (v.protectors || []).filter((p) => p.type !== 'RecoveryPassword');
    return real.length === 0;
}

function volumeState(v) {
    if (v.lock === 'Locked') return 'Locked';
    if (waitingForActivation(v)) return 'WaitingForActivation';
    if (v.conversion === 'EncryptionInProgress' || v.conversion === 'EncryptionPaused') return 'Encrypting';
    if (v.conversion === 'DecryptionInProgress' || v.conversion === 'DecryptionPaused') return 'Decrypting';
    if (v.conversion === 'FullyEncrypted' && v.protection === 'On') return 'Protected';
    if (v.conversion === 'FullyEncrypted' && v.protection === 'Off') return 'Suspended';
    if (v.conversion === 'FullyDecrypted') {
        // BitLocker set up with the hardware test: protectors exist, encryption starts after a restart.
        if (v.hardwareTest === 'Pending') return 'RestartRequired';
        if (v.hardwareTest === 'Failed') return 'HardwareTestFailed';
        // Data collected before the hardware-test status was reported.
        if (!v.hardwareTest && v.protection === 'Off' && (v.protectors || []).some((p) => p.type === 'Tpm' || String(p.type).indexOf('Tpm') === 0)) return 'RestartRequired';
        return 'Unprotected';
    }
    return 'Unknown';
}

function normalizeCollect(raw) {
    const data = sanitize(raw) || {};
    const snapshot = {
        collectedAt: typeof data.collectedAt === 'string' ? data.collectedAt : new Date().toISOString(),
        platform: data.platform || {},
        bitlocker: { available: false },
        tpm: data.tpm || {},
        secureBoot: data.secureBoot || {},
        defender: data.defender || { available: false },
        firewall: data.firewall || { available: false }
    };
    const bl = data.bitlocker || {};
    snapshot.bitlocker = {
        available: bool(bl.available),
        reason: bl.reason || bl.error || null,
        moduleAvailable: bl.moduleAvailable === undefined ? null : bool(bl.moduleAvailable),
        policy: bl.policy || {},
        winre: bl.winre || null,
        volumes: (Array.isArray(bl.volumes) ? bl.volumes : []).map(normalizeVolume)
    };
    if (snapshot.defender.status) {
        const s = snapshot.defender.status;
        s.signatureAgeDays = age(s.signatureAgeDays);
        s.quickScanAgeDays = age(s.quickScanAgeDays);
        s.fullScanAgeDays = age(s.fullScanAgeDays);
    }
    if (snapshot.defender.preferences && Array.isArray(snapshot.defender.preferences.asr)) {
        snapshot.defender.preferences.asr = snapshot.defender.preferences.asr.map((rule) => ({
            id: String(rule.id || '').toLowerCase(),
            action: C.ASR_ACTIONS[rule.action] || (rule.action === null ? 'NotConfigured' : 'Unknown')
        }));
    }
    return snapshot;
}

function normalizeRule(rule) {
    const r = sanitize(rule) || {};
    return {
        name: String(r.Name || ''),
        displayName: String(r.DisplayName || r.Name || ''),
        description: r.Description || '',
        group: r.Group || '',
        enabled: bool(r.Enabled),
        direction: r.Direction === 'Outbound' ? 'Outbound' : 'Inbound',
        action: r.Action === 'Block' ? 'Block' : 'Allow',
        profile: String(r.Profile || 'Any'),
        source: String(r.PolicyStoreSourceType || 'Unknown'),
        sourceDetail: r.PolicyStoreSource || '',
        editable: r.PolicyStoreSourceType === 'Local',
        protocol: String(r.Protocol || 'Any'),
        localPorts: toList(r.LocalPort),
        remotePorts: toList(r.RemotePort),
        localAddresses: toList(r.LocalAddress),
        remoteAddresses: toList(r.RemoteAddress),
        program: String(r.Program || 'Any'),
        service: String(r.Service || 'Any')
    };
}

// The TPM operation queued for the firmware at the next restart, from the
// physical presence interface: { op: 'clear'|'enable'|'other', code, keyPress }.
// keyPress is true when the firmware will ask the user to confirm with a key,
// false when it runs silently, null when the firmware does not say.
const PPI_CLEAR = [5, 14, 21, 22];
const PPI_ENABLE = [1, 3, 6, 8];
// On some devices Windows reports the last operation anyone asked about as the
// pending request. The agent detects this; such a request is ignored, except
// where the firmware would ask for a key press (confirmation other than 4).
function tpmFalseRequest(tpm) {
    return Boolean(tpm && tpm.ppi && tpm.ppi.unreliable === true && Number(tpm.ppi.confirmation) === 4 && Number(tpm.ppi.request));
}
function tpmRestartPending(tpm) {
    return Boolean(tpm && tpm.restartPending === true && !tpmFalseRequest(tpm));
}
function tpmPendingRequest(tpm) {
    if (tpmFalseRequest(tpm)) return null;
    const ppi = tpm && tpm.ppi;
    const code = ppi && Number(ppi.request);
    if (!code) return null;
    const conf = ppi.confirmation === undefined || ppi.confirmation === null ? null : Number(ppi.confirmation);
    return {
        op: PPI_CLEAR.includes(code) ? 'clear' : PPI_ENABLE.includes(code) ? 'enable' : 'other',
        code,
        unverified: ppi.unreliable === true,
        keyPress: conf === 3 ? true : conf === 4 ? false : null,
        confirmation: conf,
        transition: ppi.transition === undefined ? null : Number(ppi.transition)
    };
}

// With BitLocker already on there is nothing left to block, so an unreliable
// request is not shown as pending either, even where a key press is needed.
const BITLOCKER_ON = ['Protected', 'Encrypting', 'Suspended'];
function summarizeTpmRequest(tpm, osState) {
    const pending = tpmPendingRequest(tpm);
    const ignored = tpmFalseRequest(tpm) || Boolean(pending && pending.unverified && BITLOCKER_ON.includes(osState));
    return { restartPending: !ignored && tpmRestartPending(tpm), pending: ignored ? null : pending, falseRequest: ignored };
}

// Recovery passwords that can be saved to Active Directory, and whether Group
// Policy on the device allows it for that kind of drive.
function adBackupKeys(snapshot) {
    const bl = (snapshot && snapshot.bitlocker) || {};
    const values = (bl.policy && bl.policy.values) || {};
    const out = [];
    for (const v of bl.volumes || []) {
        if (v.volumeType === 'Removable' || v.conversion === 'FullyDecrypted') continue;
        const allowed = Number(v.volumeType === 'OperatingSystem' ? values.OSActiveDirectoryBackup : values.FDVActiveDirectoryBackup) === 1;
        for (const p of v.protectors || []) if (p.type === 'RecoveryPassword') out.push({ id: p.id, mountPoint: v.mountPoint, allowed });
    }
    return out;
}

// Active Directory backup of the keys now on the device: null (no keys),
// 'saved', 'waiting' (no domain controller), 'failed', 'nopolicy', 'pending'
// or 'notjoined'. "Saved" means that Windows on the device reported success.
function adBackupStatus(state) {
    const list = adBackupKeys(state && state.snapshot);
    if (list.length === 0) return null;
    const records = (state && state.adBackup) || {};
    const open = list.filter((k) => !(records[k.id] && records[k.id].savedAt));
    if (open.length === 0) return 'saved';
    if (!(state.snapshot.platform && state.snapshot.platform.domainJoined)) return 'notjoined';
    if (open.some((k) => !k.allowed)) return 'nopolicy';
    const codes = open.map((k) => records[k.id] && records[k.id].code).filter(Boolean);
    if (codes.length === 0) return 'pending';
    return codes.every((c) => c === 'ad-unreachable') ? 'waiting' : 'failed';
}

// A compact summary for list views and compliance.
function summarize(snapshot) {
    if (!snapshot) return null;
    const volumes = snapshot.bitlocker.volumes || [];
    const os = volumes.find((v) => v.volumeType === 'OperatingSystem') || null;
    const fixed = volumes.filter((v) => v.volumeType === 'FixedData');
    const tpm = snapshot.tpm || {};
    const sb = snapshot.secureBoot || {};
    const def = snapshot.defender || {};
    const status = def.status || {};
    const fw = snapshot.firewall || {};
    const profiles = Array.isArray(fw.profiles) ? fw.profiles : [];
    const threats = def.threats && typeof def.threats.activeCount === 'number' ? def.threats.activeCount : null;
    return {
        bitlocker: {
            available: snapshot.bitlocker.available,
            os: os ? { mountPoint: os.mountPoint, state: os.state, method: os.method, percentage: os.percentage, hasTpmProtector: os.hasTpmProtector, hasRecoveryPassword: os.hasRecoveryPassword } : null,
            fixedTotal: fixed.length,
            fixedProtected: fixed.filter((v) => v.state === 'Protected').length,
            prebootRequired: Boolean(snapshot.bitlocker.policy && snapshot.bitlocker.policy.prebootAuthRequired)
        },
        tpm: Object.assign({ present: tpm.present === undefined ? null : tpm.present, ready: tpm.ready === undefined ? null : tpm.ready, version: tpm.specMajor || null }, summarizeTpmRequest(tpm, os ? os.state : null)),
        secureBoot: { uefi: sb.uefi === undefined ? null : sb.uefi, enabled: sb.enabled === undefined ? null : sb.enabled, ca2023: sb.ca2023Status || null, dbHasCa2023: sb.dbHasWindowsUefiCa2023 === undefined ? null : sb.dbHasWindowsUefiCa2023 },
        defender: {
            available: Boolean(def.available),
            mode: status.amRunningMode || null,
            realtime: status.realTimeProtectionEnabled === undefined ? null : status.realTimeProtectionEnabled,
            tamper: status.isTamperProtected === undefined ? null : status.isTamperProtected,
            signatureAgeDays: status.signatureAgeDays === undefined ? null : status.signatureAgeDays,
            activeThreats: threats,
            thirdParty: (def.securityCenter && Array.isArray(def.securityCenter.antivirus) ? def.securityCenter.antivirus : []).filter((p) => p && !p.isDefender && p.enabled).map((p) => p.name)
        },
        firewall: {
            available: Boolean(fw.available),
            profilesEnabled: profiles.filter((p) => p.enabled === 'True').length,
            profilesTotal: profiles.length,
            inboundBlocked: profiles.length > 0 && profiles.every((p) => p.defaultInboundAction !== 'Allow'),
            thirdParty: (Array.isArray(fw.securityCenter) ? fw.securityCenter : []).filter((p) => p && p.enabled && !/Windows|Microsoft/i.test(p.name || '')).map((p) => p.name)
        }
    };
}

module.exports = { sanitize, toList, normalizeCollect, normalizeVolume, normalizeRule, summarize, volumeState, tpmPendingRequest, tpmRestartPending, adBackupKeys, adBackupStatus };
