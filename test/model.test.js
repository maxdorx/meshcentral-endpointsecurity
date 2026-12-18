'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const rk = require('../lib/recoverykey');
const normalize = require('../lib/normalize');
const policy = require('../lib/policy');
const ops = require('../lib/operations');
const C = require('../lib/constants');
const { snapshot, VALID_PASSWORDS } = require('./helpers');

test('recovery passwords are validated with the BitLocker group checksum', () => {
    for (const p of VALID_PASSWORDS) assert.equal(rk.normalizeRecoveryPassword(p), p);
    assert.equal(rk.normalizeRecoveryPassword(VALID_PASSWORDS[0].replace(/-/g, '')), VALID_PASSWORDS[0]);
    assert.equal(rk.normalizeRecoveryPassword('000012-000022-000033-000044-000055-000066-000077-000088'), null, 'group not divisible by 11');
    assert.equal(rk.normalizeRecoveryPassword('720896-000022-000033-000044-000055-000066-000077-000088'), null, 'group out of range');
    assert.equal(rk.normalizeRecoveryPassword('000011-000022'), null);
    assert.equal(rk.normalizeRecoveryPassword(null), null);
});

test('protector ids and mount points are normalized strictly', () => {
    assert.equal(rk.normalizeProtectorId('{abcdef01-2345-6789-abcd-ef0123456789}'), '{ABCDEF01-2345-6789-ABCD-EF0123456789}');
    assert.equal(rk.normalizeProtectorId('abcdef01-2345-6789-abcd-ef0123456789'), '{ABCDEF01-2345-6789-ABCD-EF0123456789}');
    assert.equal(rk.normalizeProtectorId('{bad}'), null);
    assert.equal(rk.normalizeMountPoint('c:'), 'C:');
    assert.equal(rk.normalizeMountPoint('C:\\'), 'C:');
    assert.equal(rk.normalizeMountPoint('C:; rm'), null);
    assert.equal(rk.normalizeMountPoint('\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\'), '\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\');
});

test('agent output is sanitized and mapped to named states', () => {
    const raw = snapshot();
    raw.bitlocker.volumes[0] = Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 0, encryptionMethod: 7, keyProtectors: [{ id: '{A}', type: 1 }, { id: '{B}', type: 3 }] });
    raw.evil = { __proto__: { polluted: true }, 'a.b': 'x', $where: 'y' };
    raw.defender.status.fullScanAgeDays = 4294967295;
    const snap = normalize.normalizeCollect(raw);
    const v = snap.bitlocker.volumes[0];
    assert.equal(v.state, 'Suspended');
    assert.equal(v.method, 'XtsAes256');
    assert.equal(v.hasTpmProtector, true);
    assert.equal(v.hasRecoveryPassword, true);
    assert.equal(snap.defender.status.fullScanAgeDays, null, 'UInt32 max means never');
    assert.equal({}.polluted, undefined);
    const summary = normalize.summarize(snap);
    assert.equal(summary.bitlocker.os.state, 'Suspended');
    assert.equal(summary.firewall.profilesEnabled, 3);
});

test('automatic device encryption without protectors is waiting for activation, not suspended', () => {
    for (const keyProtectors of [[], [{ id: '{B}', type: 3 }]]) {
        const raw = snapshot();
        Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 0, encryptionMethod: 6, keyProtectors });
        const snap = normalize.normalizeCollect(raw);
        assert.equal(snap.bitlocker.volumes[0].state, 'WaitingForActivation');
        const check = policy.evaluate(snap, policy.defaultPolicy()).checks.find((c) => c.id === 'bitlocker.osProtected');
        assert.equal(check.status, 'fail');
        assert.equal(check.remediation, 'bitlocker.enable', 'resume cannot work without a protector');
    }
});

test('firewall rules accept PowerShell scalar or array lists', () => {
    const rule = normalize.normalizeRule({ Name: 'R1', DisplayName: 'Rule', Enabled: 'True', Direction: 'Outbound', Action: 'Block', LocalPort: 'Any', RemotePort: ['80', '443'], PolicyStoreSourceType: 'Local' });
    assert.deepEqual(rule.localPorts, ['Any']);
    assert.deepEqual(rule.remotePorts, ['80', '443']);
    assert.equal(rule.editable, true);
    assert.equal(normalize.normalizeRule({ PolicyStoreSourceType: 'GroupPolicy' }).editable, false);
});

function evaluate(raw, customize, keyIndex, exceptions) {
    const p = policy.defaultPolicy();
    if (customize) customize(p);
    return policy.evaluate(normalize.normalizeCollect(raw), p, keyIndex || new Map(), exceptions || new Map());
}

test('compliance: an unencrypted OS volume fails and suggests enabling BitLocker', () => {
    const result = evaluate(snapshot());
    const check = result.checks.find((c) => c.id === 'bitlocker.osProtected');
    assert.equal(check.status, 'fail');
    assert.equal(check.remediation, 'bitlocker.enable');
    assert.equal(result.overall, 'noncompliant');
});

test('compliance: protected volume with escrowed keys passes; unescrowed key fails', () => {
    const raw = snapshot();
    Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 1, encryptionMethod: 7, keyProtectors: [{ id: '{T}', type: 1 }, { id: '{R}', type: 3 }] });
    const escrowed = evaluate(raw, null, new Map([['{R}', { escrowVerified: true }]]));
    assert.equal(escrowed.overall, 'compliant', JSON.stringify(escrowed.checks.filter((c) => c.status !== 'pass' && c.status !== 'na')));
    const missing = evaluate(raw);
    assert.equal(missing.checks.find((c) => c.id === 'bitlocker.keyEscrowed').status, 'fail');
});

test('compliance: third-party antivirus is accepted when policy allows it', () => {
    const raw = snapshot();
    raw.defender.status.amRunningMode = 'Passive';
    raw.defender.securityCenter.antivirus.push({ name: 'Contoso AV', enabled: true, isDefender: false });
    assert.equal(evaluate(raw).checks.find((c) => c.id === 'defender.realtime').status, 'pass');
    assert.equal(evaluate(raw, (p) => { p.defender.allowThirdPartyAv = false; }).checks.find((c) => c.id === 'defender.realtime').status, 'fail');
});

test('compliance: unreadable TPM is unknown, not absent', () => {
    const raw = snapshot();
    raw.tpm = { present: null, error: 'Access denied' };
    const result = evaluate(raw);
    assert.equal(result.checks.find((c) => c.id === 'tpm.present').status, 'unknown');
});

test('compliance: exceptions exempt checks until they expire', () => {
    const exceptions = policy.activeExceptions({ items: [{ check: 'bitlocker.osProtected', createdBy: 'admin' }, { check: 'firewall.inbound', expiresAt: '2000-01-01T00:00:00Z' }] }, Date.now());
    const result = evaluate(snapshot(), null, null, exceptions);
    assert.equal(result.checks.find((c) => c.id === 'bitlocker.osProtected').status, 'exempt');
    assert.equal(result.checks.find((c) => c.id === 'bitlocker.osProtected').message, 'Exempt (added by admin, no expiry)');
    assert.equal(exceptions.has('firewall.inbound'), false);
});

test('policy validation keeps remediation off unless explicitly enabled', () => {
    const p = policy.validatePolicy({ remediation: { mode: 'automatic', actions: { escrowRecoveryKeys: true, enableBitLocker: 'yes' } } });
    assert.equal(p.remediation.mode, 'automatic');
    assert.equal(p.remediation.actions.escrowRecoveryKeys, true);
    assert.equal(p.remediation.actions.enableBitLocker, false, 'only literal true enables an action');
    assert.equal(policy.defaultPolicy().remediation.mode, 'manual');
    assert.ok(Object.values(policy.defaultPolicy().remediation.actions).every((v) => v === false));
    assert.throws(() => policy.validatePolicy({ defender: { requiredAsr: { '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2': 'Warn' } } }), /Warn/);
    assert.throws(() => policy.validatePolicy({ defender: { requiredAsr: { 'not-a-rule': 'Enabled' } } }), /Unknown ASR/);
});

test('remediation planning only includes actions the policy enabled', () => {
    const p = policy.defaultPolicy();
    const result = policy.evaluate(normalize.normalizeCollect(snapshot()), p, new Map(), new Map());
    assert.deepEqual(policy.plannedRemediations(result, p), []);
    p.remediation.actions.enableBitLocker = true;
    const planned = policy.plannedRemediations(result, p);
    assert.equal(planned.length, 1);
    assert.equal(planned[0].op, 'bitlocker.enableOs');
});

test('operation parameters are rebuilt from a whitelist', () => {
    assert.deepEqual(ops.validateParams('bitlocker.enable', { mountPoint: 'c:', encryptionMethod: 'XtsAes128', evil: 1 }), { mountPoint: 'C:', encryptionMethod: 'XtsAes128', usedSpaceOnly: true });
    assert.throws(() => ops.validateParams('bitlocker.enable', { mountPoint: 'C:\\Windows' }));
    assert.throws(() => ops.validateParams('bitlocker.suspend', { mountPoint: 'C:', rebootCount: 0 }), /Confirm suspending until resumed/);
    assert.equal(ops.validateParams('bitlocker.suspend', { mountPoint: 'C:', rebootCount: 0, indefinite: true }).rebootCount, 0);
    assert.throws(() => ops.validateParams('defender.setPreference', { name: 'ExclusionPath', value: 'C:\\' }), /not managed/);
    assert.throws(() => ops.validateParams('defender.asr', { ruleId: '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', action: 'Warn' }), /Warn/);
    assert.throws(() => ops.validateParams('nope', {}), /Unsupported/);
});

test('dangerous Defender exclusions are refused', () => {
    for (const value of ['C:\\', 'C:', 'C:\\*', '*', '%SystemDrive%\\']) {
        assert.throws(() => ops.validateExclusion({ action: 'add', kind: 'path', value }), /Whole drives/, value);
    }
    assert.deepEqual(ops.validateExclusion({ action: 'add', kind: 'path', value: 'D:\\Builds\\cache' }), { action: 'add', kind: 'path', value: 'D:\\Builds\\cache' });
    assert.equal(ops.validateExclusion({ action: 'remove', kind: 'path', value: 'C:\\' }).action, 'remove', 'removing a bad exclusion is allowed');
});

test('firewall rule validation rejects unsafe or malformed input', () => {
    const rule = ops.validateRule({ displayName: 'Web', direction: 'Inbound', action: 'Allow', profiles: 'Domain,Private', protocol: 'TCP', localPorts: '80, 443, 8000-8100', remoteAddresses: '10.0.0.0/8, LocalSubnet', program: 'C:\\Apps\\web.exe' }, false);
    assert.deepEqual(rule.localPorts, ['80', '443', '8000-8100']);
    assert.deepEqual(rule.profiles, ['Domain', 'Private']);
    assert.throws(() => ops.validateRule({ displayName: 'x', direction: 'Inbound', action: 'Allow', protocol: 'ICMPv4', localPorts: '80' }, false), /TCP or UDP/);
    assert.throws(() => ops.validateRule({ displayName: 'x', direction: 'Sideways', action: 'Allow' }, false));
    assert.throws(() => ops.validateRule({ displayName: 'x', direction: 'Inbound', action: 'Allow', localPorts: '70000' }, false));
    assert.throws(() => ops.validateRule({ displayName: 'x', direction: 'Inbound', action: 'Allow', program: 'evil.exe" & calc' }, false));
    assert.throws(() => ops.validateRule({ displayName: 'x', direction: 'Inbound', action: 'Allow', remoteAddresses: '10.0.0.0/99' }, false));
    assert.deepEqual(ops.validateRule({ enabled: false }, true), { enabled: false });
});

test('confirmation levels are enforced on the server', () => {
    assert.throws(() => ops.checkConfirmation('bitlocker.disable', { confirm: true }), /DISABLE BITLOCKER/);
    assert.doesNotThrow(() => ops.checkConfirmation('bitlocker.disable', { confirmText: 'DISABLE BITLOCKER' }));
    assert.throws(() => ops.checkConfirmation('firewall.deleteRule', {}), /Confirm the operation/);
    assert.doesNotThrow(() => ops.checkConfirmation('refresh', {}));
    assert.equal(ops.CATALOG['bitlocker.disable'].bulk, false, 'decryption is never a bulk operation');
});

test('ASR catalog has unique valid GUIDs', () => {
    const ids = C.ASR_RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, ids.length);
    for (const id of ids) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
});

test('BitLocker set up with the hardware test reads as restart required, and a failed test as failed', () => {
    const setUp = (extra) => {
        const raw = snapshot();
        Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 0, protectionStatus: 0, encryptionPercentage: 0, keyProtectors: [{ id: '{A}', type: 1 }, { id: '{B}', type: 3 }] }, extra);
        return normalize.normalizeCollect(raw);
    };
    const pending = setUp({ hardwareTestStatus: 2, hardwareTestError: 0 });
    assert.equal(pending.bitlocker.volumes[0].state, 'RestartRequired');
    const check = policy.evaluate(pending, policy.defaultPolicy()).checks.find((c) => c.id === 'bitlocker.osProtected');
    assert.equal(check.status, 'fail');
    assert.match(check.message, /after the next restart/);
    assert.equal(check.remediation, null, 'nothing to run: the device only needs a restart');

    const failed = setUp({ hardwareTestStatus: 1, hardwareTestError: 2150695012 });
    assert.equal(failed.bitlocker.volumes[0].state, 'HardwareTestFailed');
    assert.equal(failed.bitlocker.volumes[0].hardwareTestError, '0x80310064');
    assert.equal(policy.evaluate(failed, policy.defaultPolicy()).checks.find((c) => c.id === 'bitlocker.osProtected').remediation, 'bitlocker.enable');

    // Collected before the hardware-test status was reported: a TPM protector on a decrypted drive means set up.
    assert.equal(setUp({}).bitlocker.volumes[0].state, 'RestartRequired');
    const plain = snapshot();
    Object.assign(plain.bitlocker.volumes[0], { conversionStatus: 0, protectionStatus: 0, keyProtectors: [] });
    assert.equal(normalize.normalizeCollect(plain).bitlocker.volumes[0].state, 'Unprotected');
});

test('a TPM waiting for a restart is not "ready to enable" and has its own filter', () => {
    const view = require('fs').readFileSync(require('path').join(__dirname, '..', 'views', 'endpointsecurity.handlebars'), 'utf8');
    const start = view.indexOf('var DEVICE_FILTERS'), end = view.indexOf('function cell(text, cls)');
    const { deviceFilterMatches } = new Function(view.slice(start, end) + '; return { deviceFilterMatches: deviceFilterMatches };')();
    const row = (pending) => {
        const raw = snapshot();
        Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 0, protectionStatus: 0, encryptionPercentage: 0, keyProtectors: [] });
        raw.tpm.restartPending = pending;
        return { summary: normalize.summarize(normalize.normalizeCollect(raw)), keys: 0 };
    };
    assert.equal(row(false).summary.tpm.restartPending, false);
    assert.equal(deviceFilterMatches(row(false), 'bitlocker', 'ready'), true);
    assert.equal(deviceFilterMatches(row(true), 'bitlocker', 'ready'), false, 'enabling would be refused');
    assert.equal(deviceFilterMatches(row(true), 'tpm', 'restart'), true);
    assert.equal(deviceFilterMatches(row(true), 'tpm', 'ready2'), false);
});

test('a pending TPM clear is reported with whether the user must press a key', () => {
    const view = require('fs').readFileSync(require('path').join(__dirname, '..', 'views', 'endpointsecurity.handlebars'), 'utf8');
    const start = view.indexOf('var DEVICE_FILTERS'), end = view.indexOf('function cell(text, cls)');
    const { deviceFilterMatches } = new Function(view.slice(start, end) + '; return { deviceFilterMatches: deviceFilterMatches };')();
    const row = (ppi, encrypted) => {
        const raw = snapshot();
        Object.assign(raw.bitlocker.volumes[0], encrypted ? { conversionStatus: 1, protectionStatus: 1, encryptionPercentage: 100 } : { conversionStatus: 0, protectionStatus: 0, encryptionPercentage: 0, keyProtectors: [] });
        raw.tpm.restartPending = Boolean(ppi && ppi.request);
        if (ppi) raw.tpm.ppi = ppi;
        return { summary: normalize.summarize(normalize.normalizeCollect(raw)), keys: 0 };
    };
    assert.equal(row({ request: 0, transition: 2 }).summary.tpm.pending, null);
    assert.equal(row(null).summary.tpm.pending, null, 'older agents report nothing');
    const key = row({ request: 5, transition: 2, confirmation: 3 });
    assert.deepEqual(key.summary.tpm.pending, { op: 'clear', code: 5, unverified: false, keyPress: true, confirmation: 3, transition: 2 });
    assert.equal(deviceFilterMatches(key, 'tpm', 'clearkey'), true);
    assert.equal(deviceFilterMatches(key, 'tpm', 'clearsilent'), false);
    assert.equal(deviceFilterMatches(key, 'bitlocker', 'ready'), false);
    const silent = row({ request: 5, transition: 2, confirmation: 4 });
    assert.equal(silent.summary.tpm.pending.keyPress, false);
    assert.equal(deviceFilterMatches(silent, 'tpm', 'clearsilent'), true);
    const enable = row({ request: 6, transition: 2, confirmation: 4 });
    assert.equal(enable.summary.tpm.pending.op, 'enable');
    assert.equal(deviceFilterMatches(enable, 'tpm', 'otherpending'), true);
    assert.equal(deviceFilterMatches(enable, 'tpm', 'clearkey'), false);
    // Windows reports whatever was last asked about: not a real request.
    const fake = row({ request: 5, transition: 2, confirmation: 4, unreliable: true });
    assert.equal(fake.summary.tpm.pending, null);
    assert.equal(fake.summary.tpm.falseRequest, true);
    assert.equal(fake.summary.tpm.restartPending, false);
    assert.equal(deviceFilterMatches(fake, 'bitlocker', 'ready'), true);
    assert.equal(deviceFilterMatches(fake, 'tpm', 'restart'), false);
    const fakeKey = row({ request: 5, transition: 2, confirmation: 3, unreliable: true });
    assert.equal(fakeKey.summary.tpm.falseRequest, false, 'key-press devices stay blocked');
    assert.equal(fakeKey.summary.tpm.pending.unverified, true);
    assert.equal(deviceFilterMatches(fakeKey, 'tpm', 'unverified'), true);
    assert.equal(deviceFilterMatches(fakeKey, 'tpm', 'clearkey'), false);
    assert.equal(deviceFilterMatches(fakeKey, 'bitlocker', 'ready'), false);
    const real = row({ request: 5, transition: 2, confirmation: 4, unreliable: false });
    assert.equal(real.summary.tpm.falseRequest, false);
    assert.equal(deviceFilterMatches(real, 'bitlocker', 'ready'), false);
    // BitLocker is already on: an unreliable request is ignored, a real one is not.
    const onFake = row({ request: 5, transition: 2, confirmation: 3, unreliable: true }, true);
    assert.equal(onFake.summary.bitlocker.os.state, 'Protected');
    assert.equal(onFake.summary.tpm.pending, null);
    assert.equal(onFake.summary.tpm.restartPending, false);
    assert.equal(onFake.summary.tpm.falseRequest, true);
    assert.equal(deviceFilterMatches(onFake, 'tpm', 'ready2'), true);
    const onReal = row({ request: 5, transition: 2, confirmation: 3, unreliable: false }, true);
    assert.equal(onReal.summary.tpm.falseRequest, false);
    assert.equal(deviceFilterMatches(onReal, 'tpm', 'clearkey'), true);
});

test('the BitLocker tab lists only policies that are set and never guesses the recovery tools status', () => {
    const view = require('fs').readFileSync(require('path').join(__dirname, '..', 'views', 'endpointsecurity.handlebars'), 'utf8');
    const start = view.indexOf('function recoveryToolsText'), end = view.indexOf('function renderBitLocker(body)');
    const f = new Function(view.slice(start, end) + '; return { tools: recoveryToolsText, pin: startupPinText, rows: bitLockerPolicyRows };')();
    assert.equal(f.tools({ enabled: true, raw: 'Windows RE status: Enabled' }), 'On');
    assert.match(f.tools({ enabled: false, raw: 'Windows RE status:         Disabled\r\n Windows RE location:' }), /^Off in Windows/);
    assert.equal(f.tools({ enabled: false, raw: 'Statut : Active\r\n \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE' }), 'On');
    assert.equal(f.tools({ enabled: false, raw: 'REAGENTC.EXE: Operation failed: 5' }), 'Unknown');
    assert.equal(f.tools({ error: 'x' }), 'Unknown');
    assert.equal(f.tools(null), 'Unknown');
    assert.deepEqual(f.rows({ configured: true, prebootAuthRequired: false, requiresAdBackup: false, osMethodPolicy: null }), []);
    assert.deepEqual(f.rows({ prebootAuthRequired: true, requiresAdBackup: true, osMethodPolicy: 7 }).map((r) => r[0]), ['Startup PIN or key', 'Encryption method', 'AD backup']);
    const os = (o) => [Object.assign({ volumeType: 'OperatingSystem', conversion: 'FullyEncrypted' }, o)];
    assert.match(f.pin(os({ hasTpmProtector: true })), /^Not needed/);
    assert.equal(f.pin(os({ hasTpmProtector: true, hasPrebootProtector: true })), 'Needed at startup');
    assert.equal(f.pin(os({ conversion: 'FullyDecrypted' })), null);
});
