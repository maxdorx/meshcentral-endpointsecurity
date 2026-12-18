'use strict';

// Security policies and compliance evaluation.
//
// Resolution: a device-group policy, when one exists, replaces the global
// (domain) policy as a whole; it does not merge field by field. Both are
// completed with defaults. Device exceptions then exempt individual checks.
// Automatic remediation needs three switches: the domain-wide setting, the
// effective policy's mode 'automatic', and the individual action. All are
// off by default.

const C = require('./constants');
const { UserError, isPlainObject, text } = require('./util');
const { tpmPendingRequest, tpmRestartPending } = require('./normalize');

const ASR_IDS = new Set(C.ASR_RULES.map((rule) => rule.id));
const REMEDIATION_ACTIONS = Object.freeze(['escrowRecoveryKeys', 'updateSignatures', 'enableRealtime', 'enableFirewallProfiles', 'applyAsr', 'enableBitLocker']);

function defaultPolicy() {
    return {
        bitlocker: {
            requireOsProtected: true,
            allowedMethods: ['XtsAes128', 'XtsAes256'],
            requireFixedProtected: false,
            requireKeyEscrow: true,
            requireTpmProtector: true,
            enableMethod: 'XtsAes256'
        },
        tpm: { requirePresent: true, requireReady: true, requireVersion2: true },
        secureBoot: { requireEnabled: true, requireCa2023: false },
        defender: { requireRealtime: true, maxSignatureAgeDays: 3, requireTamperProtection: true, requireNoActiveThreats: true, allowThirdPartyAv: true, requiredAsr: {} },
        firewall: { requireAllProfiles: true, requireInboundBlock: true },
        remediation: { mode: 'manual', actions: REMEDIATION_ACTIONS.reduce((acc, name) => { acc[name] = false; return acc; }, {}) }
    };
}

function boolOf(input, fallback) { return typeof input === 'boolean' ? input : fallback; }

// Validate and complete a policy supplied by a browser or a backup.
function validatePolicy(input) {
    if (!isPlainObject(input)) throw new UserError('A policy object is required.');
    const base = defaultPolicy();
    const bl = isPlainObject(input.bitlocker) ? input.bitlocker : {};
    const tp = isPlainObject(input.tpm) ? input.tpm : {};
    const sb = isPlainObject(input.secureBoot) ? input.secureBoot : {};
    const df = isPlainObject(input.defender) ? input.defender : {};
    const fw = isPlainObject(input.firewall) ? input.firewall : {};
    const rm = isPlainObject(input.remediation) ? input.remediation : {};
    const policy = {
        bitlocker: {
            requireOsProtected: boolOf(bl.requireOsProtected, base.bitlocker.requireOsProtected),
            allowedMethods: Array.isArray(bl.allowedMethods) ? bl.allowedMethods.filter((m) => C.ENABLE_METHODS.includes(m)) : base.bitlocker.allowedMethods,
            requireFixedProtected: boolOf(bl.requireFixedProtected, base.bitlocker.requireFixedProtected),
            requireKeyEscrow: boolOf(bl.requireKeyEscrow, base.bitlocker.requireKeyEscrow),
            requireTpmProtector: boolOf(bl.requireTpmProtector, base.bitlocker.requireTpmProtector),
            enableMethod: C.ENABLE_METHODS.includes(bl.enableMethod) ? bl.enableMethod : base.bitlocker.enableMethod
        },
        tpm: {
            requirePresent: boolOf(tp.requirePresent, base.tpm.requirePresent),
            requireReady: boolOf(tp.requireReady, base.tpm.requireReady),
            requireVersion2: boolOf(tp.requireVersion2, base.tpm.requireVersion2)
        },
        secureBoot: {
            requireEnabled: boolOf(sb.requireEnabled, base.secureBoot.requireEnabled),
            requireCa2023: boolOf(sb.requireCa2023, base.secureBoot.requireCa2023)
        },
        defender: {
            requireRealtime: boolOf(df.requireRealtime, base.defender.requireRealtime),
            maxSignatureAgeDays: Number.isInteger(df.maxSignatureAgeDays) && df.maxSignatureAgeDays >= 0 && df.maxSignatureAgeDays <= 365 ? df.maxSignatureAgeDays : base.defender.maxSignatureAgeDays,
            requireTamperProtection: boolOf(df.requireTamperProtection, base.defender.requireTamperProtection),
            requireNoActiveThreats: boolOf(df.requireNoActiveThreats, base.defender.requireNoActiveThreats),
            allowThirdPartyAv: boolOf(df.allowThirdPartyAv, base.defender.allowThirdPartyAv),
            requiredAsr: {}
        },
        firewall: {
            requireAllProfiles: boolOf(fw.requireAllProfiles, base.firewall.requireAllProfiles),
            requireInboundBlock: boolOf(fw.requireInboundBlock, base.firewall.requireInboundBlock)
        },
        remediation: {
            mode: rm.mode === 'automatic' ? 'automatic' : 'manual',
            actions: {}
        }
    };
    if (isPlainObject(df.requiredAsr)) {
        for (const id of Object.keys(df.requiredAsr)) {
            const lower = id.toLowerCase();
            const mode = df.requiredAsr[id];
            if (!ASR_IDS.has(lower)) throw new UserError(`Unknown ASR rule ${text(id, 40)}.`);
            if (!['Enabled', 'AuditMode', 'Warn'].includes(mode)) throw new UserError('Required ASR mode must be Block, Audit or Warn.');
            if (mode === 'Warn' && C.ASR_RULES.find((rule) => rule.id === lower).warn === false) throw new UserError('That ASR rule does not support Warn mode.');
            policy.defender.requiredAsr[lower] = mode;
        }
    }
    const actions = isPlainObject(rm.actions) ? rm.actions : {};
    for (const name of REMEDIATION_ACTIONS) policy.remediation.actions[name] = actions[name] === true;
    return policy;
}

function effectivePolicy(globalDoc, meshDoc) {
    if (meshDoc && meshDoc.policy) return { source: 'group', policy: validatePolicy(meshDoc.policy) };
    if (globalDoc && globalDoc.policy) return { source: 'global', policy: validatePolicy(globalDoc.policy) };
    return { source: 'default', policy: defaultPolicy() };
}

function activeExceptions(exceptionDoc, now) {
    const result = new Map();
    const list = exceptionDoc && Array.isArray(exceptionDoc.items) ? exceptionDoc.items : [];
    for (const item of list) {
        if (item.expiresAt && Date.parse(item.expiresAt) < now) continue;
        result.set(item.check, item);
    }
    return result;
}

function exemptMessage(exception) {
    const parts = [];
    if (exception.createdBy) parts.push(`added by ${exception.createdBy}`);
    parts.push(exception.expiresAt ? `until ${String(exception.expiresAt).slice(0, 10)}` : 'no expiry');
    return `Exempt (${parts.join(', ')})`;
}

const RANK = { fail: 3, unknown: 2, pass: 1, na: 0, exempt: 0 };

// keyIndex: Map of protectorId -> { escrowVerified: bool }
function evaluate(snapshot, policy, keyIndex, exceptions, context) {
    const now = (context && context.now) || Date.now();
    const checks = [];
    function add(id, status, message, remediation) {
        const exception = exceptions && (exceptions.get(id) || exceptions.get('*'));
        if (exception && status !== 'na') {
            checks.push({ id, status: 'exempt', message: exemptMessage(exception), original: status });
            return;
        }
        checks.push({ id, status, message, remediation: status === 'fail' ? remediation || null : null });
    }
    if (!snapshot) {
        return { overall: 'unknown', checks: [], evaluatedAt: now, counts: { fail: 0, unknown: 0, pass: 0 } };
    }

    const bl = snapshot.bitlocker || {};
    const volumes = Array.isArray(bl.volumes) ? bl.volumes : [];
    const os = volumes.find((v) => v.volumeType === 'OperatingSystem');
    const fixed = volumes.filter((v) => v.volumeType === 'FixedData');
    const p = policy;

    // BitLocker
    if (!p.bitlocker.requireOsProtected) add('bitlocker.osProtected', 'na', 'Not required by policy.');
    else if (!bl.available) add('bitlocker.osProtected', 'fail', bl.reason || 'BitLocker is not available.');
    else if (!os) add('bitlocker.osProtected', 'unknown', 'The device did not report an OS drive.');
    else if (os.state === 'Protected') add('bitlocker.osProtected', 'pass', `${os.mountPoint} is protected.`);
    else if (os.state === 'Encrypting') add('bitlocker.osProtected', 'pass', `${os.mountPoint} is encrypting (${os.percentage === null ? '?' : os.percentage}%).`);
    else if (os.state === 'RestartRequired') add('bitlocker.osProtected', 'fail', `${os.mountPoint} is set up. Encryption starts after the next restart, once the hardware test passes.`);
    else if (os.state === 'HardwareTestFailed') add('bitlocker.osProtected', 'fail', `The BitLocker hardware test failed on ${os.mountPoint}${os.hardwareTestError ? ` (${os.hardwareTestError})` : ''}: the TPM could not unlock the drive at startup, so Windows did not encrypt it.`, 'bitlocker.enable');
    else if (os.state === 'WaitingForActivation') add('bitlocker.osProtected', 'fail', `${os.mountPoint} is encrypted but waiting for activation. Data is not protected until a protector is added.`, 'bitlocker.enable');
    else add('bitlocker.osProtected', 'fail', `${os.mountPoint} is ${os.state.toLowerCase()}.`, os.state === 'Suspended' ? 'bitlocker.resume' : 'bitlocker.enable');

    const encrypted = volumes.filter((v) => v.conversion !== 'FullyDecrypted' && v.volumeType !== 'Removable');
    if (!bl.available || encrypted.length === 0 || p.bitlocker.allowedMethods.length === 0) add('bitlocker.method', 'na', 'No encrypted drives, or no method required.');
    else {
        const wrong = encrypted.filter((v) => !p.bitlocker.allowedMethods.includes(v.method));
        if (wrong.length) add('bitlocker.method', 'fail', `${wrong.map((v) => `${v.mountPoint} uses ${v.method}`).join(', ')}.`);
        else add('bitlocker.method', 'pass', 'All encrypted drives use an approved method.');
    }

    if (!p.bitlocker.requireFixedProtected) add('bitlocker.fixedProtected', 'na', 'Not required by policy.');
    else if (!bl.available) add('bitlocker.fixedProtected', 'unknown', 'BitLocker is not available.');
    else if (fixed.length === 0) add('bitlocker.fixedProtected', 'na', 'No fixed data drives.');
    else {
        const open = fixed.filter((v) => v.state !== 'Protected' && v.state !== 'Encrypting');
        if (open.length) add('bitlocker.fixedProtected', 'fail', `${open.map((v) => v.mountPoint).join(', ')} not protected.`, 'bitlocker.enable');
        else add('bitlocker.fixedProtected', 'pass', 'All fixed data drives are protected.');
    }

    if (!p.bitlocker.requireKeyEscrow) add('bitlocker.keyEscrowed', 'na', 'Not required by policy.');
    else if (!bl.available || encrypted.length === 0) add('bitlocker.keyEscrowed', 'na', 'No encrypted drives.');
    else {
        const problems = [];
        for (const v of encrypted) {
            const rps = v.protectors.filter((pr) => pr.type === 'RecoveryPassword');
            if (rps.length === 0) { problems.push(`${v.mountPoint} has no recovery password`); continue; }
            const missing = rps.filter((pr) => !(keyIndex && keyIndex.get(pr.id) && keyIndex.get(pr.id).escrowVerified));
            if (missing.length) problems.push(`${v.mountPoint} has ${missing.length} recovery password(s) not escrowed`);
        }
        if (problems.length) add('bitlocker.keyEscrowed', 'fail', problems.join('; ') + '.', 'bitlocker.escrow');
        else add('bitlocker.keyEscrowed', 'pass', 'All recovery passwords are escrowed and verified.');
    }

    if (!p.bitlocker.requireTpmProtector) add('bitlocker.tpmProtector', 'na', 'Not required by policy.');
    else if (!os || os.conversion === 'FullyDecrypted') add('bitlocker.tpmProtector', 'na', 'The OS drive is not encrypted.');
    else if (os.hasTpmProtector) add('bitlocker.tpmProtector', 'pass', 'A TPM protector is present.');
    else add('bitlocker.tpmProtector', 'fail', 'No TPM protector on the operating system volume.');

    // TPM
    const tpm = snapshot.tpm || {};
    const tpmUnknown = tpm.present === null || tpm.present === undefined;
    if (!p.tpm.requirePresent) add('tpm.present', 'na', 'Not required by policy.');
    else if (tpmUnknown) add('tpm.present', 'unknown', tpm.error || 'TPM state was not reported.');
    else if (tpm.present && tpm.enabled !== false) add('tpm.present', 'pass', `TPM ${tpm.specMajor || ''} present (${tpm.manufacturerIdTxt || 'unknown manufacturer'}).`.replace('  ', ' '));
    else add('tpm.present', 'fail', tpm.present ? 'The TPM is disabled in firmware.' : 'No TPM is present.');

    if (!p.tpm.requireReady) add('tpm.ready', 'na', 'Not required by policy.');
    else if (tpmUnknown || tpm.ready === null || tpm.ready === undefined) add('tpm.ready', tpm.present === false ? 'fail' : 'unknown', tpm.present === false ? 'No TPM is present.' : 'TPM readiness was not reported.');
    else if (tpm.ready) add('tpm.ready', 'pass', 'The TPM is ready.');
    else add('tpm.ready', 'fail', (tpmPendingRequest(tpm) || {}).op === 'clear' ? 'A TPM clear is pending in the firmware.' : tpmRestartPending(tpm) ? 'The TPM has a pending restart.' : 'The TPM is not ready.', 'tpm.initialize');

    if (!p.tpm.requireVersion2) add('tpm.version', 'na', 'Not required by policy.');
    else if (tpmUnknown) add('tpm.version', 'unknown', 'TPM version was not reported.');
    else if (!tpm.present) add('tpm.version', 'fail', 'No TPM is present.');
    else if (String(tpm.specMajor || '').startsWith('2')) add('tpm.version', 'pass', 'TPM 2.0.');
    else add('tpm.version', 'fail', `TPM version ${tpm.specMajor || 'unknown'}.`);

    // Secure Boot
    const sb = snapshot.secureBoot || {};
    if (!p.secureBoot.requireEnabled) add('secureboot.enabled', 'na', 'Not required by policy.');
    else if (sb.enabled === true) add('secureboot.enabled', 'pass', 'Secure Boot is on.');
    else if (sb.supported === false || sb.uefi === false) add('secureboot.enabled', 'fail', 'The device uses legacy BIOS. Secure Boot is not available.');
    else if (sb.enabled === false) add('secureboot.enabled', 'fail', 'Secure Boot is off in firmware.');
    else add('secureboot.enabled', 'unknown', sb.error || 'Secure Boot state was not reported.');

    if (!p.secureBoot.requireCa2023) add('secureboot.ca2023', 'na', 'Not required by policy.');
    else if (sb.enabled !== true) add('secureboot.ca2023', 'na', 'Secure Boot is not on.');
    else if (sb.ca2023Status === 'Updated' || sb.dbHasWindowsUefiCa2023 === true) add('secureboot.ca2023', 'pass', 'Windows UEFI CA 2023 is deployed.');
    else if (sb.ca2023Status || sb.dbHasWindowsUefiCa2023 === false) add('secureboot.ca2023', 'fail', `Secure Boot certificate update status: ${sb.ca2023Status || 'not deployed'}${sb.ca2023Error ? ` (error ${sb.ca2023Error})` : ''}.`);
    else add('secureboot.ca2023', 'unknown', 'Secure Boot certificate status was not reported.');

    // Defender
    const df = snapshot.defender || {};
    const st = df.status || {};
    const thirdParty = (df.securityCenter && Array.isArray(df.securityCenter.antivirus) ? df.securityCenter.antivirus : []).filter((x) => x && !x.isDefender && x.enabled);
    const passive = st.amRunningMode && st.amRunningMode !== 'Normal';
    const delegated = p.defender.allowThirdPartyAv && (passive || (!df.available && thirdParty.length > 0));
    const delegatedNote = delegated ? `Protection provided by ${thirdParty.map((x) => x.name).join(', ') || 'another product'} (Defender ${st.amRunningMode || 'unavailable'}).` : null;

    if (!p.defender.requireRealtime) add('defender.realtime', 'na', 'Not required by policy.');
    else if (delegated) add('defender.realtime', thirdParty.length ? 'pass' : 'unknown', delegatedNote);
    else if (!df.available) add('defender.realtime', 'fail', df.reason || 'Microsoft Defender is not available.');
    else if (passive) add('defender.realtime', 'fail', `Defender is in ${st.amRunningMode} mode and third-party antivirus is not allowed by policy.`);
    else if (st.realTimeProtectionEnabled) add('defender.realtime', 'pass', 'Real-time protection is on.');
    else add('defender.realtime', 'fail', 'Real-time protection is off.', 'defender.enableRealtime');

    if (delegated || !df.available) add('defender.signatures', delegated ? 'na' : 'unknown', delegated ? delegatedNote : 'Microsoft Defender is not available.');
    else if (typeof st.signatureAgeDays !== 'number') add('defender.signatures', 'unknown', 'Signature age was not reported.');
    else if (st.signatureAgeDays <= p.defender.maxSignatureAgeDays) add('defender.signatures', 'pass', `Signatures ${st.signatureVersion || ''} are ${st.signatureAgeDays} day(s) old.`);
    else add('defender.signatures', 'fail', `Signatures are ${st.signatureAgeDays} day(s) old (limit ${p.defender.maxSignatureAgeDays}).`, 'defender.updateSignatures');

    if (!p.defender.requireTamperProtection) add('defender.tamper', 'na', 'Not required by policy.');
    else if (delegated) add('defender.tamper', 'na', delegatedNote);
    else if (!df.available) add('defender.tamper', 'unknown', 'Microsoft Defender is not available.');
    else if (st.isTamperProtected) add('defender.tamper', 'pass', 'Tamper Protection is on.');
    else add('defender.tamper', 'fail', 'Tamper Protection is off. It can only be turned on from Windows Security, Intune or Defender for Endpoint.');

    const threats = df.threats && typeof df.threats.activeCount === 'number' ? df.threats.activeCount : null;
    if (!p.defender.requireNoActiveThreats) add('defender.threats', 'na', 'Not required by policy.');
    else if (delegated) add('defender.threats', 'na', delegatedNote);
    else if (threats === null) add('defender.threats', 'unknown', 'Threat status was not reported.');
    else if (threats === 0) add('defender.threats', 'pass', 'No active threats.');
    else add('defender.threats', 'fail', `${threats} active threat(s).`, 'defender.removeThreats');

    const required = Object.keys(p.defender.requiredAsr || {});
    if (required.length === 0) add('defender.asr', 'na', 'No ASR rules required by policy.');
    else if (delegated) add('defender.asr', 'na', 'ASR rules are not enforced while another antivirus is primary.');
    else if (!df.available || !df.preferences || !Array.isArray(df.preferences.asr)) add('defender.asr', 'unknown', 'ASR configuration was not reported.');
    else {
        const configured = new Map(df.preferences.asr.map((rule) => [rule.id, rule.action]));
        const wrong = required.filter((id) => configured.get(id) !== p.defender.requiredAsr[id]);
        if (wrong.length) add('defender.asr', 'fail', `${wrong.length} required ASR rule(s) not in the required mode.`, 'defender.applyAsr');
        else add('defender.asr', 'pass', 'All required ASR rules are configured.');
    }

    // Firewall
    const fw = snapshot.firewall || {};
    const profiles = Array.isArray(fw.profiles) ? fw.profiles : [];
    if (!p.firewall.requireAllProfiles) add('firewall.profiles', 'na', 'Not required by policy.');
    else if (!fw.available || profiles.length === 0) add('firewall.profiles', 'unknown', fw.reason || 'Firewall profiles were not reported.');
    else {
        const off = profiles.filter((pr) => pr.enabled !== 'True').map((pr) => pr.name);
        if (off.length) add('firewall.profiles', 'fail', `Off: ${off.join(', ')}.`, 'firewall.enableProfiles');
        else add('firewall.profiles', 'pass', 'Domain, Private and Public profiles are on.');
    }
    if (!p.firewall.requireInboundBlock) add('firewall.inbound', 'na', 'Not required by policy.');
    else if (!fw.available || profiles.length === 0) add('firewall.inbound', 'unknown', 'Firewall profiles were not reported.');
    else {
        const open = profiles.filter((pr) => pr.defaultInboundAction === 'Allow').map((pr) => pr.name);
        if (open.length) add('firewall.inbound', 'fail', `Inbound allowed by default: ${open.join(', ')}.`);
        else add('firewall.inbound', 'pass', 'Inbound connections are blocked by default.');
    }

    let worst = 'pass';
    const counts = { fail: 0, unknown: 0, pass: 0 };
    for (const check of checks) {
        if (counts[check.status] !== undefined) counts[check.status]++;
        if (RANK[check.status] > RANK[worst]) worst = check.status;
    }
    const overall = worst === 'fail' ? 'noncompliant' : worst === 'unknown' ? 'unknown' : 'compliant';
    return { overall, checks, counts, evaluatedAt: now };
}

// Map failed checks to remediation operations allowed by the policy.
function plannedRemediations(evaluation, policy) {
    const actions = policy.remediation.actions;
    const planned = [];
    for (const check of evaluation.checks) {
        if (check.status !== 'fail' || !check.remediation) continue;
        if (check.remediation === 'bitlocker.escrow' && actions.escrowRecoveryKeys) planned.push({ op: 'bitlocker.escrow', params: {}, check: check.id });
        if (check.remediation === 'defender.updateSignatures' && actions.updateSignatures) planned.push({ op: 'defender.updateSignatures', params: {}, check: check.id });
        if (check.remediation === 'defender.enableRealtime' && actions.enableRealtime) planned.push({ op: 'defender.setPreference', params: { name: 'DisableRealtimeMonitoring', value: false }, check: check.id });
        if (check.remediation === 'firewall.enableProfiles' && actions.enableFirewallProfiles) planned.push({ op: 'firewall.setProfile', params: { profiles: C.FIREWALL_PROFILES.slice(), enabled: true }, check: check.id });
        if (check.remediation === 'defender.applyAsr' && actions.applyAsr) {
            for (const id of Object.keys(policy.defender.requiredAsr)) planned.push({ op: 'defender.asr', params: { ruleId: id, action: policy.defender.requiredAsr[id] }, check: check.id });
        }
        if (check.remediation === 'bitlocker.enable' && check.id === 'bitlocker.osProtected' && actions.enableBitLocker) planned.push({ op: 'bitlocker.enableOs', params: { encryptionMethod: policy.bitlocker.enableMethod }, check: check.id });
    }
    return planned;
}

module.exports = { defaultPolicy, validatePolicy, effectivePolicy, activeExceptions, evaluate, plannedRemediations, REMEDIATION_ACTIONS };
