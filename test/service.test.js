'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { createHarness, createDevice, snapshot, VALID_PASSWORDS, ADMIN, siteAdmin, helpdesk, tempDir } = require('./helpers');
const { Vault } = require('../lib/vault');

const NODE = 'node//pc1';
const MESH = 'mesh//g1';

async function setup(options) {
    const h = createHarness(options);
    await h.service.initVault();
    return h;
}

function ops(device) { return device.calls.map((c) => c.op); }

test('vault is created on first start and recovery keys are stored encrypted', async () => {
    const h = await setup();
    const device = createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[0] }] });
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    assert.equal(result.escrowed, 1);
    const stored = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');
    assert.ok(stored.envelope && stored.escrowVerifiedAt);
    assert.equal(JSON.stringify(h.db.docs.get(stored._id)).includes(VALID_PASSWORDS[0]), false, 'plaintext never reaches the database');
    assert.ok(fs.existsSync(path.join(h.dir, 'vault', 'vault-keys.json')));
});

test('a missing vault key file with existing escrow records blocks escrow instead of creating a new key', async () => {
    const h = createHarness();
    h.db.docs.set('eskey//abc', { _id: 'eskey//abc', type: 'eskey', domain: '', nodeid: NODE, protectorId: '{X}' });
    const status = await h.service.initVault();
    assert.equal(status.state, 'missing');
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[0] }] }));
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} }), /vault key file is missing/);
});

test('enable BitLocker: escrow, read-back and device verification happen before encryption', async () => {
    const h = await setup();
    const device = createDevice();
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.enable', params: { mountPoint: 'C:', encryptionMethod: 'XtsAes256' }, confirmText: 'ENABLE BITLOCKER' });
    const sequence = ops(device);
    const enableAt = sequence.indexOf('bitlocker.enable');
    assert.ok(enableAt > 0, sequence.join(','));
    assert.ok(sequence.indexOf('bitlocker.addRecoveryPassword') < enableAt);
    assert.ok(sequence.indexOf('bitlocker.verifyRecoveryPassword') < enableAt);
    const enableCall = device.calls[enableAt];
    assert.equal(enableCall.params.requiredRecoveryProtectorIds.length, 1);
    assert.equal(result.restartRequired, true);
    const key = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');
    assert.ok(key.deviceVerifiedAt, 'device confirmed the escrowed password');
});

test('enable BitLocker is refused without touching the device when the escrowed key cannot be verified', async () => {
    const h = await setup();
    const device = createDevice();
    device.corruptVerify = true;
    h.addNode(NODE, MESH, device);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.enable', params: { mountPoint: 'C:' }, confirmText: 'ENABLE BITLOCKER' }), /could not verify/);
    assert.equal(ops(device).includes('bitlocker.enable'), false);
    const audit = Array.from(h.db.docs.values()).filter((d) => d.type === 'esaudit' && d.action === 'bitlocker.enable');
    assert.equal(audit[0].outcome, 'failure');
});

test('enable BitLocker is refused when policy requires preboot authentication or the TPM is not ready', async () => {
    for (const mutate of [
        (s) => { s.bitlocker.policy.prebootAuthRequired = true; },
        (s) => { s.tpm.ready = false; },
        (s) => { s.tpm = { present: false }; },
        (s) => { s.platform.languageMode = 'ConstrainedLanguage'; }
    ]) {
        const h = await setup();
        const snap = snapshot();
        mutate(snap);
        const device = createDevice({ snapshot: snap });
        h.addNode(NODE, MESH, device);
        await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.enable', params: { mountPoint: 'C:' }, confirmText: 'ENABLE BITLOCKER' }), /not enabled/);
        assert.deepEqual(ops(device).filter((o) => o !== 'collect'), [], 'nothing but collection ran');
    }
});

test('enable activates a volume waiting for activation only after its recovery password is escrowed and verified', async () => {
    const h = await setup();
    const snap = snapshot();
    Object.assign(snap.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 0, encryptionMethod: 6 });
    const device = createDevice({ snapshot: snap });
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.enable', params: { mountPoint: 'C:', encryptionMethod: 'XtsAes256' }, confirmText: 'ENABLE BITLOCKER' });
    assert.equal(result.activated, true);
    assert.equal(result.restartRequired, false);
    assert.equal(result.encryptionMethod, 'XtsAes128', 'the existing method is reported, not the requested one');
    const sequence = ops(device);
    assert.ok(sequence.indexOf('bitlocker.verifyRecoveryPassword') >= 0 && sequence.indexOf('bitlocker.verifyRecoveryPassword') < sequence.indexOf('bitlocker.enable'));
    const keys = Array.from(h.db.docs.values()).filter((d) => d.type === 'eskey');
    assert.equal(keys.length, 1);
});

test('enable uses the Group Policy encryption method when one is configured', async () => {
    const h = await setup();
    const snap = snapshot();
    snap.bitlocker.policy.osMethodPolicy = 6;
    const device = createDevice({ snapshot: snap });
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.enable', params: { mountPoint: 'C:', encryptionMethod: 'XtsAes256' }, confirmText: 'ENABLE BITLOCKER' });
    assert.equal(result.encryptionMethod, 'XtsAes128');
    assert.equal(device.calls.find((c) => c.op === 'bitlocker.enable').params.encryptionMethod, 'XtsAes128');
});

test('rotation removes old passwords only after the new one is escrowed and verified, and keeps history', async () => {
    const h = await setup();
    const snap = snapshot();
    Object.assign(snap.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 1, encryptionMethod: 7 });
    const oldId = '{11111111-2222-3333-4444-555555555555}';
    const device = createDevice({ snapshot: snap, protectors: [{ id: '{TTTTTTTT-0000-0000-0000-000000000001}', type: 'Tpm' }, { id: oldId, type: 'RecoveryPassword', password: VALID_PASSWORDS[2] }] });
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.rotate', params: { mountPoint: 'C:' }, confirm: true });
    assert.equal(result.retired, 1);
    const sequence = ops(device);
    assert.ok(sequence.lastIndexOf('bitlocker.verifyRecoveryPassword') < sequence.indexOf('bitlocker.removeRecoveryProtector'));
    const removal = device.calls.find((c) => c.op === 'bitlocker.removeRecoveryProtector');
    assert.equal(removal.params.protectorId, oldId);
    assert.notEqual(removal.params.keepProtectorId, oldId);
    const keys = Array.from(h.db.docs.values()).filter((d) => d.type === 'eskey');
    assert.equal(keys.length, 2, 'the old key is retained');
    assert.equal(keys.find((k) => k.protectorId === oldId).status, 'superseded');
});

test('rotation keeps the old password when the new one fails verification', async () => {
    const h = await setup();
    const snap = snapshot();
    Object.assign(snap.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 1 });
    const device = createDevice({ snapshot: snap, protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[2] }] });
    device.corruptVerify = true;
    h.addNode(NODE, MESH, device);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.rotate', params: { mountPoint: 'C:' }, confirm: true }), /old passwords were kept/);
    assert.equal(ops(device).includes('bitlocker.removeRecoveryProtector'), false);
});

test('TPM operations prove escrow of encrypted volumes first', async () => {
    const h = await setup();
    const snap = snapshot();
    Object.assign(snap.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 1 });
    snap.tpm.ready = false;
    const device = createDevice({ snapshot: snap, protectors: [{ id: '{TTTTTTTT-0000-0000-0000-000000000001}', type: 'Tpm' }] });
    h.addNode(NODE, MESH, device);
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'tpm.initialize', params: {}, confirm: true });
    const sequence = ops(device);
    assert.ok(sequence.indexOf('bitlocker.verifyRecoveryPassword') < sequence.indexOf('tpm.initialize'), sequence.join(','));
});

test('audit logging is on by default, can be turned off, and the switch itself is always recorded', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    const boot = await h.call(siteAdmin, { pluginaction: 'bootstrap' });
    assert.equal(boot.settings.auditEnabled, true);
    const audits = () => Array.from(h.db.docs.values()).filter((d) => d.type === 'esaudit');
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    assert.ok(audits().some((a) => a.action === 'bitlocker.escrow'));

    await h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditEnabled: false }) });
    const off = audits().filter((a) => a.action === 'settings.save');
    assert.equal(off.length, 1, 'turning auditing off is recorded');
    const count = audits().length, events = h.events.length;
    const key = audits().length && Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');
    await h.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: key._id });
    await h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditEnabled: false, refreshIntervalHours: 12 }) });
    assert.equal(audits().length, count, 'nothing else is recorded while auditing is off');
    assert.equal(h.events.length, events, 'no device events either');

    await h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditEnabled: true }) });
    assert.equal(audits().length, count + 1, 'turning auditing back on is recorded');
});

test('audit retention is 1 to 365 days and lowering it removes older entries at once', async () => {
    const h = await setup();
    const boot = await h.call(siteAdmin, { pluginaction: 'bootstrap' });
    assert.equal(boot.settings.auditRetentionDays, 365);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditRetentionDays: 366 }) }), /between 1 and 365/);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditRetentionDays: 0 }) }), /between 1 and 365/);
    const old = { _id: 'esaudit//old', type: 'esaudit', domain: '', time: Date.now() - 40 * 86400000, userid: 'u', username: 'u', action: 'refresh', outcome: 'success' };
    h.db.docs.set(old._id, old);
    await h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { auditRetentionDays: 30 }) });
    assert.equal(h.db.docs.has(old._id), false, 'entry older than 30 days removed');
    assert.ok(Array.from(h.db.docs.values()).some((d) => d.type === 'esaudit' && d.action === 'settings.save'), 'newer entries kept');
});

test('recovery key reveal requires the permission and access to the device, and is audited', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    const key = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');

    h.rights.set(`${helpdesk._id}|${MESH}`, 0x00020000 | 0x8);
    h.permissionSets.set(helpdesk._id, ['can_view', 'can_view_recovery_keys']);
    const detail = await h.call(helpdesk, { pluginaction: 'device', nodeid: NODE });
    assert.equal(detail.can.revealKeys, true);
    const revealed = await h.call(helpdesk, { pluginaction: 'keys.reveal', keyId: key._id });
    assert.equal(revealed.password, VALID_PASSWORDS[1]);
    h.rights.set(`${helpdesk._id}|${MESH}`, 0);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'keys.reveal', keyId: key._id }), /not accessible/, 'no access to the device');
    h.rights.set(`${helpdesk._id}|${MESH}`, ADMIN);
    h.permissionSets.set(helpdesk._id, ['can_view']);
    assert.equal((await h.call(helpdesk, { pluginaction: 'device', nodeid: NODE })).can.revealKeys, false);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'keys.reveal', keyId: key._id }), /permission/, 'full device-group rights do not replace the permission');

    const audits = Array.from(h.db.docs.values()).filter((d) => d.type === 'esaudit' && d.action === 'keys.reveal');
    assert.deepEqual(audits.map((a) => a.outcome).sort(), ['refused', 'success']);
    assert.ok(audits.every((a) => !JSON.stringify(a).includes(VALID_PASSWORDS[1])), 'audit entries never contain the key');
    assert.ok(h.events.some((e) => /Reveal recovery key \(success\)/.test(e.msg)), 'mirrored into the MeshCentral device event log');
});

test('recovery keys are saved to Active Directory once, and again after a rotation', async () => {
    const h = await setup();
    const device = createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] });
    device.snapshot.platform.domainJoined = true;
    Object.assign(device.snapshot.bitlocker.volumes[0], { conversionStatus: 1, protectionStatus: 1, encryptionPercentage: 100 });
    h.addNode(NODE, MESH, device);
    const sent = () => device.calls.filter((c) => c.op === 'bitlocker.backupToAD').map((c) => c.params.protectorId);
    const refresh = () => h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    const manual = () => h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.backupToAD', params: {} });
    const status = async () => (await h.call(siteAdmin, { pluginaction: 'dashboard' })).rows.find((r) => r.nodeid === NODE).ad;
    const age = (ms) => { for (const d of h.db.docs.values()) if (d.type === 'esstate') for (const r of Object.values(d.adBackup || {})) r.triedAt -= ms; };

    await refresh();
    const boot = await h.call(siteAdmin, { pluginaction: 'bootstrap' });
    assert.equal(boot.settings.adBackupAutomatic, false);
    device.snapshot.bitlocker.policy.values = { OSActiveDirectoryBackup: 1 };
    await refresh();
    assert.equal(sent().length, 0, 'off by default');
    assert.equal(await status(), 'pending');
    device.snapshot.bitlocker.policy.values = {};
    await h.call(siteAdmin, { pluginaction: 'settings.save', settings: Object.assign({}, boot.settings, { adBackupAutomatic: true }) });
    await refresh();
    assert.equal(sent().length, 0, 'Group Policy does not allow it');
    assert.equal(await status(), 'nopolicy');

    device.snapshot.bitlocker.policy.values = { OSActiveDirectoryBackup: 1 };
    device.handlers['bitlocker.backupToAD'] = () => ({ ok: false, error: 'No domain controller is reachable.', code: 'ad-unreachable' });
    await refresh();
    await refresh();
    assert.equal(sent().length, 1, 'not retried within the hour');
    assert.equal(await status(), 'waiting');
    age(2 * 3600000);
    device.handlers['bitlocker.backupToAD'] = () => ({ ok: true, data: { ok: true } });
    await refresh();
    assert.equal(await status(), 'failed', 'an old agent module cannot confirm the backup');
    age(2 * 3600000);
    device.handlers['bitlocker.backupToAD'] = () => ({ ok: false, error: 'Failed (0x80070005).', code: 'ad-failed' });
    await refresh();
    age(2 * 3600000);
    await refresh();
    assert.equal(sent().length, 3, 'other failures wait a day');
    age(24 * 3600000);
    delete device.handlers['bitlocker.backupToAD'];
    await refresh();
    assert.equal(await status(), 'saved');
    age(48 * 3600000);
    await refresh();
    assert.equal(sent().length, 4, 'a saved key is not sent again');

    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.rotate', params: { mountPoint: 'C:' }, confirm: true });
    assert.equal(sent().length, 5, 'the new key is sent after a rotation');
    assert.notEqual(sent()[4], sent()[3]);
    assert.equal(await status(), 'saved');
    await manual();
    assert.equal(sent().length, 6, 'the button always sends');
    device.handlers['bitlocker.backupToAD'] = () => ({ ok: false, error: 'Group Policy does not allow it.', code: 'ad-policy' });
    await assert.rejects(manual(), /0 of 1 .*Group Policy/);
    assert.equal(await status(), 'saved', 'an earlier success is kept');
    const outcomes = Array.from(h.db.docs.values()).filter((d) => d.type === 'esaudit' && d.action === 'bitlocker.backupToAD').map((d) => d.outcome).sort();
    assert.deepEqual(outcomes, ['failure', 'failure', 'success', 'success', 'success']);
    const detail = await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE });
    assert.equal(detail.state.adBackup.status, 'saved');
});

test('a device deleted from MeshCentral can be removed from the list, keeping its keys', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    h.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    h.rights.set(`${helpdesk._id}|${MESH}`, ADMIN);
    assert.equal((await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE })).can.forget, false);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'device.forget', nodeid: NODE }), /still exists/);
    h.db.docs.delete(NODE);
    h.setOffline(NODE);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'device.forget', nodeid: NODE }), /administrator/);
    assert.equal((await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE })).can.forget, true);
    await h.call(siteAdmin, { pluginaction: 'device.forget', nodeid: NODE });
    assert.equal((await h.call(siteAdmin, { pluginaction: 'dashboard' })).rows.some((r) => r.nodeid === NODE), false);
    const found = await h.call(siteAdmin, { pluginaction: 'keys.search', query: '11111111' });
    assert.equal((await h.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: found.keys[0].id })).password, VALID_PASSWORDS[1]);
    assert.ok(Array.from(h.db.docs.values()).some((d) => d.type === 'esaudit' && d.action === 'device.forget'));
});

test('keys stay available after the device is deleted from MeshCentral', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    h.db.docs.delete(NODE);
    h.setOffline(NODE);
    h.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    const search = await h.call(siteAdmin, { pluginaction: 'keys.search', query: '11111111' });
    assert.equal(search.keys.length, 1);
    const revealed = await h.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: search.keys[0].id });
    assert.equal(revealed.password, VALID_PASSWORDS[1]);
    const dashboard = await h.call(siteAdmin, { pluginaction: 'dashboard' });
    assert.equal(dashboard.rows.find((r) => r.nodeid === NODE).removed, true);
});

test('device rights and domains isolate data', async () => {
    const h = await setup({ domains: ['', 'other'], meshes: ['mesh//g1', 'mesh/other/g2'] });
    h.addNode(NODE, MESH, createDevice());
    h.addNode('node/other/pc9', 'mesh/other/g2', createDevice());
    h.rights.set(`${helpdesk._id}|${MESH}`, 0x8);
    const dashboard = await h.call(helpdesk, { pluginaction: 'dashboard' });
    assert.deepEqual(dashboard.rows.map((r) => r.nodeid), [NODE]);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'device', nodeid: 'node/other/pc9' }), /Invalid device/);
    h.rights.delete(`${helpdesk._id}|${MESH}`);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'device', nodeid: NODE }), /not accessible/);
});

test('non-Windows devices are excluded from inventory, reports, and refreshes', async () => {
    const otherGroup = 'mesh//g2';
    const h = await setup({ meshes: [MESH, otherGroup] });
    const linux = 'node//linux';
    const device = createDevice();
    h.addNode(NODE, MESH, createDevice());
    h.addNode(linux, otherGroup, device, { platform: 'other' });
    const store = h.service._internal.store;
    await store.set({ _id: store.ids.state('', linux), type: 'esstate', domain: '', nodeid: linux, meshid: otherGroup, nodeName: 'linux', platform: 'other' });
    await store.set({ _id: 'esaudit//linux', type: 'esaudit', domain: '', nodeid: linux, meshid: otherGroup, nodeName: 'linux', time: Date.now(), action: 'refresh' });

    const dashboard = await h.call(siteAdmin, { pluginaction: 'dashboard' });
    assert.deepEqual(dashboard.rows.map((r) => r.nodeid), [NODE]);
    assert.deepEqual(dashboard.meshes.map((m) => m.id), [MESH]);
    const report = await h.call(siteAdmin, { pluginaction: 'report', kind: 'compliance' });
    assert.doesNotMatch(report.csv, /linux/);
    const audit = await h.call(siteAdmin, { pluginaction: 'audit' });
    assert.equal(audit.entries.some((entry) => entry.nodeid === linux), false);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'device', nodeid: linux }), { code: 'unsupported-platform' });
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: linux, op: 'refresh' }), { code: 'unsupported-platform' });
    const bulk = await h.call(siteAdmin, { pluginaction: 'bulk', nodeids: [linux], op: 'refresh' });
    assert.equal(bulk.accepted, 0);
    assert.equal(bulk.refused[0].nodeid, linux);
    assert.equal(device.calls.length, 0);

    h.db.docs.delete(linux);
    assert.deepEqual((await h.call(siteAdmin, { pluginaction: 'dashboard' })).rows.map((r) => r.nodeid), [NODE]);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'device', nodeid: linux }), /not accessible/);
});

test('management needs the plugin permission and remote-command device rights', async () => {
    const h = await setup();
    const device = createDevice();
    h.addNode(NODE, MESH, device);
    h.rights.set(`${helpdesk._id}|${MESH}`, 0x8 | 0x100);
    h.permissionSets.set(helpdesk._id, ['can_view', 'can_manage_defender']);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'defender.updateSignatures', params: {} }), /device-group rights/);
    h.rights.set(`${helpdesk._id}|${MESH}`, 0x00020000);
    await h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'defender.updateSignatures', params: {} });
    await assert.rejects(h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} }), /Permission denied/);
});

test('firewall changes are committed only after the device confirms connectivity', async () => {
    const h = await setup();
    const device = createDevice();
    h.addNode(NODE, MESH, device);
    const result = await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'firewall.createRule', params: { rule: { displayName: 'Web', direction: 'Inbound', action: 'Allow', protocol: 'TCP', localPorts: '443' } }, confirm: true });
    assert.equal(result.committed, true);
    const apply = device.calls.find((c) => c.op === 'firewall.apply');
    const commit = device.calls.find((c) => c.op === 'firewall.commit');
    assert.equal(apply.params.change.kind, 'createRule');
    assert.equal(apply.params.connectivityTest, true);
    assert.equal(apply.params.rollbackSeconds, 180);
    assert.equal(commit.params.token, apply.params.token);
});

test('a refused firewall change is reported and never committed', async () => {
    const h = await setup();
    const device = createDevice();
    device.handlers['firewall.apply'] = () => ({ ok: false, error: 'This block rule would stop MeshAgent from reaching the MeshCentral server.', code: 'agent-lockout' });
    h.addNode(NODE, MESH, device);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'firewall.createRule', params: { rule: { displayName: 'Block all', direction: 'Outbound', action: 'Block' } }, confirm: true }), /MeshAgent/);
    assert.equal(ops(device).includes('firewall.commit'), false);
});

test('offline devices: safe operations queue and re-check the requester when they run', async () => {
    const h = await setup({ users: { [helpdesk._id]: helpdesk } });
    const device = createDevice();
    h.addNode(NODE, MESH, device);
    h.setOffline(NODE);
    h.rights.set(`${helpdesk._id}|${MESH}`, 0x00020000);
    h.permissionSets.set(helpdesk._id, ['can_view', 'can_manage_defender']);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'defender.updateSignatures', params: {} }), /Queue/);
    const queued = await h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'defender.updateSignatures', params: {}, queueIfOffline: true });
    assert.equal(queued.queued, true);
    await assert.rejects(h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'firewall.deleteRule', params: { name: 'x' }, confirm: true }), /Permission denied|online/);

    // Rights revoked before reconnect: the queued item is dropped, not run.
    h.rights.delete(`${helpdesk._id}|${MESH}`);
    h.addNode(NODE, MESH, device);
    await h.service._internal.processQueue('');
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(ops(device).includes('defender.updateSignatures'), false);
    assert.ok(Array.from(h.db.docs.values()).some((d) => d.type === 'esaudit' && /dropped/.test(d.action)));
});

test('queued operation runs when the device reconnects', async () => {
    const h = await setup({ users: { [helpdesk._id]: helpdesk } });
    const device = createDevice();
    h.addNode(NODE, MESH, device);
    h.setOffline(NODE);
    h.rights.set(`${helpdesk._id}|${MESH}`, 0x00020000);
    h.permissionSets.set(helpdesk._id, ['can_view', 'can_manage_defender']);
    await h.call(helpdesk, { pluginaction: 'operation', nodeid: NODE, op: 'defender.updateSignatures', params: {}, queueIfOffline: true });
    h.addNode(NODE, MESH, device);
    await h.service._internal.processQueue('');
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(ops(device).includes('defender.updateSignatures'));
});

test('bulk: refuses non-bulk operations and reports per-device progress', async () => {
    const h = await setup();
    const a = createDevice(); const b = createDevice();
    h.addNode('node//a', MESH, a);
    h.addNode('node//b', MESH, b);
    await assert.rejects(h.call(siteAdmin, { pluginaction: 'bulk', op: 'bitlocker.disable', nodeids: ['node//a'], params: { mountPoint: 'C:' }, confirmText: 'DISABLE BITLOCKER' }), /not available as a bulk action/);
    const progress = [];
    const started = await h.call(siteAdmin, { pluginaction: 'bulk', op: 'refresh', nodeids: ['node//a', 'node//b', 'node//missing'], params: {} }, (e) => progress.push(e));
    assert.equal(started.accepted, 2);
    assert.equal(started.refused.length, 1);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(progress.length, 2);
    assert.ok(progress.every((p) => p.outcome.ok));
});

test('agent replies are accepted only from the node that was asked', async () => {
    const h = await setup();
    let captured = null;
    h.addNode(NODE, MESH, null);
    h.agents.set(NODE, { send(json) { captured = JSON.parse(json); } });
    const pending = h.service._internal.bridge.request(NODE, 'collect', {}, { timeoutMs: 300 });
    await new Promise((r) => setImmediate(r));
    assert.match(captured.rid, /^[0-9a-f]{32}$/);
    assert.equal(h.service.handleAgent({ pluginaction: 'result', rid: captured.rid, ok: true, data: {} }, 'node//intruder'), false);
    assert.equal(h.service.handleAgent({ pluginaction: 'result', rid: captured.rid, ok: true, data: { fine: true } }, NODE), true);
    const reply = await pending;
    assert.equal(reply.data.fine, true);
});

test('policy changes re-evaluate compliance and group policies replace the global one', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice());
    h.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    let detail = await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE });
    assert.equal(detail.state.compliance.overall, 'noncompliant');
    const policies = await h.call(siteAdmin, { pluginaction: 'policies' });
    const relaxed = policies.defaults;
    relaxed.bitlocker.requireOsProtected = false;
    relaxed.bitlocker.requireKeyEscrow = false;
    relaxed.bitlocker.requireTpmProtector = false;
    await h.call(siteAdmin, { pluginaction: 'policy.save', scope: 'group', meshid: MESH, policy: relaxed });
    detail = await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE });
    assert.equal(detail.policy.source, 'group');
    assert.equal(detail.state.compliance.overall, 'compliant', JSON.stringify(detail.state.compliance.checks.filter((c) => c.status === 'fail')));
    await assert.rejects(h.call(helpdesk, { pluginaction: 'policy.save', scope: 'global', policy: relaxed }), /Permission denied/);
});

test('automatic remediation needs the server switch and the policy opt-in', async () => {
    const h = await setup();
    const snap = snapshot();
    snap.defender.status.signatureAgeDays = 30;
    const device = createDevice({ snapshot: snap });
    h.addNode(NODE, MESH, device);
    h.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    const policy = (await h.call(siteAdmin, { pluginaction: 'policies' })).defaults;
    policy.remediation = { mode: 'automatic', actions: { updateSignatures: true } };
    await h.call(siteAdmin, { pluginaction: 'policy.save', scope: 'global', policy });
    await h.service.tick();
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(ops(device).includes('defender.updateSignatures'), false, 'server-wide switch is off by default');

    const settings = Object.assign({}, (await h.call(siteAdmin, { pluginaction: 'bootstrap' })).settings, { autoRemediationEnabled: true });
    await h.call(siteAdmin, { pluginaction: 'settings.save', settings });
    const state = Array.from(h.db.docs.values()).find((d) => d.type === 'esstate');
    state.collectedAt = 0; state.lastAttemptAt = 0;
    h.db.docs.set(state._id, state);
    await h.service.tick({ force: true });
    await new Promise((r) => setTimeout(r, 200));
    assert.ok(ops(device).includes('defender.updateSignatures'));
    assert.ok(Array.from(h.db.docs.values()).some((d) => d.type === 'esaudit' && d.action === 'defender.updateSignatures' && d.username === 'Automatic remediation'));
});

test('MeshCentral native sysinfo keys are imported for offline coverage', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice());
    h.db.docs.set(`si${NODE}`, { _id: `si${NODE}`, type: 'sysinfo', domain: '', hardware: { windows: { bitlocker: { '{99999999-2222-3333-4444-555555555555}': { rp: VALID_PASSWORDS[0], t: 1 } }, volumes: { C: { identifier: '{99999999-2222-3333-4444-555555555555}' } } } } });
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    const key = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');
    assert.equal(key.source, 'meshcentral');
    assert.equal(key.mountPoint, 'C:');
    assert.equal(key.deviceVerifiedAt, undefined, 'imported keys are not claimed as device-verified');
});

test('backup and restore round trip, including the passphrase-protected vault key', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    // Every record kind must survive the round trip (settings once broke the id check).
    const settings = Object.assign({}, (await h.call(siteAdmin, { pluginaction: 'bootstrap' })).settings, { refreshIntervalHours: 4 });
    await h.call(siteAdmin, { pluginaction: 'settings.save', settings });
    await h.call(siteAdmin, { pluginaction: 'policy.save', scope: 'global', policy: (await h.call(siteAdmin, { pluginaction: 'policies' })).defaults });
    await h.call(siteAdmin, { pluginaction: 'exception.save', nodeid: NODE, check: 'tpm.version' });
    h.db.docs.set('essettings/', { _id: 'essettings/', type: 'essettings', domain: '', settings: {} }); // malformed legacy id
    await assert.rejects(h.call(helpdesk, { pluginaction: 'backup.export' }), /Permission denied/);
    const exported = await h.call(siteAdmin, { pluginaction: 'backup.export', includeAudit: true, includeVaultKey: true, passphrase: 'a long backup passphrase' });
    assert.equal(JSON.stringify(exported.backup).includes(VALID_PASSWORDS[1]), false);
    assert.equal(exported.skippedRecords, 1, 'malformed records are left out so the backup stays restorable');

    const fresh = createHarness();
    await assert.rejects(fresh.call(siteAdmin, { pluginaction: 'backup.restore', backup: exported.backup, passphrase: 'a long backup passphrase', confirmText: 'nope' }), /RESTORE ENDPOINT SECURITY/);
    const tampered = JSON.parse(JSON.stringify(exported.backup));
    tampered.records[0].domain = 'x';
    await assert.rejects(fresh.call(siteAdmin, { pluginaction: 'backup.restore', backup: tampered, passphrase: 'a long backup passphrase', confirmText: 'RESTORE ENDPOINT SECURITY' }), /checksum/);
    const restored = await fresh.call(siteAdmin, { pluginaction: 'backup.restore', backup: exported.backup, passphrase: 'a long backup passphrase', confirmText: 'RESTORE ENDPOINT SECURITY' });
    assert.equal(restored.undecryptable, 0);
    const kinds = new Set(exported.backup.records.map((r) => r.type));
    for (const kind of ['essettings', 'espolicy', 'esexception', 'eskey', 'esaudit']) assert.ok(kinds.has(kind), kind);
    assert.equal((await fresh.call(siteAdmin, { pluginaction: 'bootstrap' })).settings.refreshIntervalHours, 4);
    fresh.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    const key = (await fresh.call(siteAdmin, { pluginaction: 'keys.search', query: '' })).keys[0];
    assert.equal((await fresh.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: key.id })).password, VALID_PASSWORDS[1]);
});

test('vault rotation re-encrypts every record and keeps them readable', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    const before = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey').envelope.kid;
    const result = await h.call(siteAdmin, { pluginaction: 'vault.rotate' });
    assert.equal(result.reencrypted, 1);
    const after = Array.from(h.db.docs.values()).find((d) => d.type === 'eskey');
    assert.notEqual(after.envelope.kid, before);
    h.rights.set(`${siteAdmin._id}|${MESH}`, ADMIN);
    assert.equal((await h.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: after._id })).password, VALID_PASSWORDS[1]);
    void tempDir; void Vault;
});

test('plugin records survive MeshCentral startup cleanup and device-group deletion on every backend', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice({ protectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 'RecoveryPassword', password: VALID_PASSWORDS[1] }] }));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'bitlocker.escrow', params: {} });
    await h.call(siteAdmin, { pluginaction: 'policy.save', scope: 'global', policy: (await h.call(siteAdmin, { pluginaction: 'policies' })).defaults });
    await h.call(siteAdmin, { pluginaction: 'policy.save', scope: 'group', meshid: MESH, policy: (await h.call(siteAdmin, { pluginaction: 'policies' })).defaults });
    await h.call(siteAdmin, { pluginaction: 'exception.save', nodeid: NODE, check: 'tpm.version' });
    const own = () => Array.from(h.db.docs.values()).filter((d) => /^es/.test(d.type));
    const before = own().length;
    for (const doc of own()) for (const field of ['meshid', 'nodeid', 'email']) assert.equal(Object.prototype.hasOwnProperty.call(doc, field), false, `${doc._id} stores ${field}`);

    // MeshCentral db.cleanup() on NeDB/MongoDB: remove({ meshid: { $exists: true, $nin: meshlist } })
    const meshlist = []; // the device group was deleted
    for (const [id, doc] of h.db.docs) if (Object.prototype.hasOwnProperty.call(doc, 'meshid') && !meshlist.includes(doc.meshid)) h.db.docs.delete(id);
    // RemoveMeshDocuments(meshid) on NeDB/MongoDB, and SQL 'DELETE FROM main WHERE extra = meshid' / extra LIKE 'mesh/%'
    for (const [id, doc] of h.db.docs) {
        const extra = doc.meshid || (doc.email ? `email/${doc.email}` : null) || doc.nodeid || null;
        if (doc.meshid === MESH || extra === MESH || (extra && extra.startsWith('mesh/') && !meshlist.includes(extra))) h.db.docs.delete(id);
    }
    assert.equal(own().length, before, 'no plugin record was removed');
    const key = (await h.call(siteAdmin, { pluginaction: 'keys.search', query: '11111111' })).keys[0];
    assert.equal(key.nodeid, NODE, 'fields map back on read');
    assert.equal(key.meshid, MESH);
    assert.equal((await h.call(siteAdmin, { pluginaction: 'keys.reveal', keyId: key.id })).password, VALID_PASSWORDS[1]);
});

test('drive states are recomputed from stored data, so records collected by an older version show the current state', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice());
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    const doc = Array.from(h.db.docs.values()).find((d) => d.type === 'esstate');
    const os = doc.snapshot.bitlocker.volumes.find((v) => v.volumeType === 'OperatingSystem');
    // As stored by 1.1.3: BitLocker set up and waiting for the restart, read as "Unprotected".
    Object.assign(os, { conversion: 'FullyDecrypted', protection: 'Off', percentage: 0, state: 'Unprotected', protectors: [{ id: '{A}', type: 'RecoveryPassword' }, { id: '{B}', type: 'Tpm' }] });
    delete os.hardwareTest;
    doc.summary.bitlocker.os.state = 'Unprotected';
    const dashboard = await h.call(siteAdmin, { pluginaction: 'dashboard' });
    assert.equal(dashboard.rows.find((r) => r.nodeid === NODE).summary.bitlocker.os.state, 'RestartRequired');
    const detail = await h.call(siteAdmin, { pluginaction: 'device', nodeid: NODE });
    assert.equal(detail.state.snapshot.bitlocker.volumes.find((v) => v.volumeType === 'OperatingSystem').state, 'RestartRequired');
});

function pendingRestartSnapshot() {
    const raw = snapshot();
    Object.assign(raw.bitlocker.volumes[0], { conversionStatus: 0, protectionStatus: 0, encryptionPercentage: 0, hardwareTestStatus: 2, hardwareTestError: 0,
        keyProtectors: [{ id: '{11111111-2222-3333-4444-555555555555}', type: 1 }] });
    return raw;
}

test('devices in a changing BitLocker state refresh every 15 minutes, capped per sweep; other devices keep the normal interval', async () => {
    const h = await setup();
    const changing = [], steady = [];
    for (let i = 0; i < 25; i++) { const id = `node//t${i}`; const d = createDevice({ snapshot: pendingRestartSnapshot() }); h.addNode(id, MESH, d); changing.push(d); }
    const steadyDevice = createDevice(); h.addNode('node//s1', MESH, steadyDevice); steady.push(steadyDevice);
    await h.service.tick({ force: true });                 // first collection of everything
    await new Promise((r) => setTimeout(r, 400));
    const age = Date.now() - 20 * 60000;                    // collected 20 minutes ago
    for (const doc of h.db.docs.values()) if (doc.type === 'esstate') { doc.collectedAt = age; doc.lastAttemptAt = age; }
    const before = (d) => d.calls.length;
    const counts = changing.map(before), steadyCount = before(steadyDevice);
    await h.service.tick({ force: true });
    await new Promise((r) => setTimeout(r, 400));
    const refreshed = changing.filter((d, i) => d.calls.length > counts[i]).length;
    assert.equal(refreshed, 20, 'at most 20 devices in transition per sweep');
    assert.equal(steadyDevice.calls.length, steadyCount, 'a device in a steady state waits for the normal interval');
});

test('open pages are told when a device collection starts and finishes', async () => {
    const h = await setup();
    h.addNode(NODE, MESH, createDevice());
    const pushed = [];
    const session = { user: siteAdmin, domain: { id: '' }, ws: { readyState: 1, send() {} } };
    await h.service.handleBrowser({ pluginaction: 'watch' }, session, (event) => pushed.push(event));
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    assert.deepEqual(pushed.filter((e) => e.event === 'deviceState').map((e) => `${e.nodeid}:${e.phase}`), [`${NODE}:start`, `${NODE}:end`]);
    session.ws.readyState = 3;                              // page closed
    await h.call(siteAdmin, { pluginaction: 'operation', nodeid: NODE, op: 'refresh', params: {} });
    assert.equal(pushed.filter((e) => e.event === 'deviceState').length, 2, 'closed pages are dropped');
});
