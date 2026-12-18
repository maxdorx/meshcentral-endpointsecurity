'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createService } = require('../lib/service');
const { Vault } = require('../lib/vault');

const ADMIN = 0xFFFFFFFF;

function tempDir(prefix) { return fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'es-test-')); }

// In-memory implementation of the MeshCentral database calls the plugin uses.
function createDb() {
    const docs = new Map();
    const copy = (value) => JSON.parse(JSON.stringify(value));
    return {
        docs,
        Get(id, cb) { setImmediate(() => cb(null, docs.has(id) ? [copy(docs.get(id))] : [])); },
        Set(doc, cb) { docs.set(doc._id, copy(doc)); setImmediate(() => cb && cb(null)); },
        Remove(id, cb) { docs.delete(id); setImmediate(() => cb && cb(null)); },
        GetAllTypeNoTypeField(type, domain, cb) {
            const out = [];
            for (const doc of docs.values()) if (doc.type === type && doc.domain === domain) { const c = copy(doc); delete c.type; out.push(c); }
            setImmediate(() => cb(null, out));
        }
    };
}

const VALID_PASSWORDS = [
    '000011-000022-000033-000044-000055-000066-000077-000088',
    '111111-222222-333333-444444-555555-666666-000000-123453',
    '099990-011000-022000-033000-044000-055000-066000-077000'
];

function snapshot(overrides) {
    const base = {
        ok: true,
        collectedAt: new Date().toISOString(),
        platform: { caption: 'Microsoft Windows 11 Pro', build: '26100', editionId: 'Professional', productType: 1, domainJoined: false, languageMode: 'FullLanguage', firmwareType: 'UEFI' },
        bitlocker: {
            available: true,
            policy: { configured: false, values: {}, tpmOnlyAllowed: true, prebootAuthRequired: false },
            volumes: [{ mountPoint: 'C:', deviceId: '\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\', volumeType: 0, protectionStatus: 0, conversionStatus: 0, encryptionPercentage: 0, lockStatus: 0, encryptionMethod: 0, keyProtectors: [] }]
        },
        tpm: { present: true, ready: true, enabled: true, activated: true, owned: true, specMajor: '2.0', restartPending: false },
        secureBoot: { uefi: true, supported: true, enabled: true, ca2023Status: 'Updated' },
        defender: {
            available: true,
            status: { amRunningMode: 'Normal', realTimeProtectionEnabled: true, isTamperProtected: true, signatureAgeDays: 0, signatureVersion: '1.1.1.1' },
            preferences: { values: {}, asr: [], exclusions: {} },
            policy: { settings: {}, asrRules: [] },
            threats: { activeCount: 0, detections: [] },
            securityCenter: { antivirus: [{ name: 'Windows Defender', enabled: true, isDefender: true }] }
        },
        firewall: { available: true, profiles: ['Domain', 'Private', 'Public'].map((name) => ({ name, enabled: 'True', defaultInboundAction: 'Block', defaultOutboundAction: 'Allow' })) }
    };
    return Object.assign(base, overrides || {});
}

// A simulated device: keeps BitLocker protector state and answers agent ops.
function createDevice(options) {
    const opts = options || {};
    const device = {
        calls: [],
        snapshot: opts.snapshot || snapshot(),
        protectors: opts.protectors ? opts.protectors.slice() : [],   // { id, type, password, mountPoint }
        handlers: {},
        nextPassword: 0,
        corruptVerify: false
    };
    function volumeProtectors() {
        return device.protectors.map((p) => ({ id: p.id, type: p.type === 'RecoveryPassword' ? 3 : p.type === 'Tpm' ? 1 : 0 }));
    }
    device.collect = () => {
        const snap = JSON.parse(JSON.stringify(device.snapshot));
        if (snap.bitlocker && snap.bitlocker.volumes && snap.bitlocker.volumes[0]) snap.bitlocker.volumes[0].keyProtectors = volumeProtectors();
        return snap;
    };
    device.respond = function (op, params) {
        device.calls.push({ op, params });
        if (device.handlers[op]) return device.handlers[op](params);
        switch (op) {
            case 'collect': return { ok: true, data: device.collect() };
            case 'bitlocker.readRecoveryPasswords':
                return { ok: true, data: { ok: true, keys: device.protectors.filter((p) => p.type === 'RecoveryPassword').map((p) => ({ mountPoint: p.mountPoint || 'C:', deviceId: device.snapshot.bitlocker.volumes[0].deviceId, volumeType: 0, protectorId: p.id, password: p.password })) } };
            case 'bitlocker.addRecoveryPassword': {
                const n = device.protectors.length + 1;
                const p = { id: `{AAAAAAA${n}-0000-0000-0000-00000000000${n}}`, type: 'RecoveryPassword', password: VALID_PASSWORDS[device.nextPassword++ % VALID_PASSWORDS.length], mountPoint: params.mountPoint };
                device.protectors.push(p);
                return { ok: true, data: { ok: true, mountPoint: params.mountPoint, deviceId: device.snapshot.bitlocker.volumes[0].deviceId, volumeType: 0, protectorId: p.id, password: p.password } };
            }
            case 'bitlocker.verifyRecoveryPassword': {
                const p = device.protectors.find((x) => x.id === params.protectorId);
                const hash = p ? require('crypto').createHash('sha256').update(p.password, 'ascii').digest('hex') : null;
                return { ok: true, data: { ok: true, present: Boolean(p), match: !device.corruptVerify && hash === params.sha256 } };
            }
            case 'bitlocker.removeRecoveryProtector':
                if (!device.protectors.some((x) => x.id === params.keepProtectorId)) return { ok: false, error: 'keep missing', code: 'escrow-required' };
                device.protectors = device.protectors.filter((x) => x.id !== params.protectorId);
                return { ok: true, data: { ok: true, removed: true } };
            case 'bitlocker.enable':
                if (device.snapshot.bitlocker.volumes[0].conversionStatus === 1 && device.snapshot.bitlocker.volumes[0].protectionStatus === 0) {
                    device.snapshot.bitlocker.volumes[0].protectionStatus = 1;
                    if (!device.protectors.some((p) => p.type === 'Tpm')) device.protectors.push({ id: '{TTTTTTTT-0000-0000-0000-000000000001}', type: 'Tpm' });
                    return { ok: true, data: { ok: true, activated: true, restartRequired: false } };
                }
                device.snapshot.bitlocker.volumes[0].conversionStatus = 2;
                if (!device.protectors.some((p) => p.type === 'Tpm')) device.protectors.push({ id: '{TTTTTTTT-0000-0000-0000-000000000001}', type: 'Tpm' });
                return { ok: true, data: { ok: true, restartRequired: true } };
            case 'firewall.apply': return { ok: true, data: { ok: true, token: params.token, pending: true, connectivity: 'verified', warnings: [] } };
            case 'bitlocker.backupToAD': return { ok: true, data: { ok: true, saved: true } };
            case 'firewall.commit': return { ok: true, data: { ok: true, committed: true } };
            default: return { ok: true, data: { ok: true } };
        }
    };
    return device;
}

function createHarness(options) {
    const opts = options || {};
    const db = createDb();
    const dir = tempDir();
    const devices = new Map();
    const agents = new Map();
    const events = [];
    const rights = opts.rights || new Map();          // `${userid}|${meshid}` -> rights
    const permissionSets = opts.permissions || new Map(); // userid -> array of plugin permissions
    let service;
    const host = {
        db,
        datapath: dir,
        domains: () => opts.domains || [''],
        getAgent: (nodeid) => agents.get(nodeid) || null,
        onlineNodeIds: (domain) => Array.from(agents.keys()).filter((id) => id.startsWith(`node/${domain}/`)),
        nodeRights: (user, meshid) => {
            if (!user) return 0;
            const key = `${user._id}|${meshid}`;
            if (rights.has(key)) return rights.get(key);
            // Realistic default: the administrator is a full member of every group.
            return user.siteadmin === ADMIN && opts.siteAdminAllGroups !== false ? ADMIN : 0;
        },
        meshName: (meshid) => `Group ${meshid.split('/')[2]}`,
        meshExists: (meshid) => !(opts.deletedMeshes || []).includes(meshid),
        meshesOfDomain: (domain) => (opts.meshes || ['mesh//g1']).filter((m) => m.split('/')[1] === domain).map((id) => ({ id, name: `Group ${id.split('/')[2]}` })),
        user: (userid) => (opts.users || {})[userid] || null,
        agentPlatform: (node) => node.platform || 'windows',
        permissions: (user) => {
            const list = user.siteadmin === ADMIN ? ['can_view', 'can_refresh', 'can_manage_bitlocker', 'can_view_recovery_keys', 'can_manage_tpm', 'can_manage_defender', 'can_manage_firewall', 'can_manage_policies', 'can_bulk', 'can_view_audit', 'can_backup'] : (permissionSets.get(user._id) || ['can_view', 'can_refresh']);
            return Promise.resolve((name) => name === '_ALL_' ? list : list.includes(name));
        },
        dispatchEvent: (event) => events.push(event)
    };
    service = createService({ host, vaultFile: path.join(dir, 'vault', 'vault-keys.json'), version: 'test', log: () => {} });

    function addNode(nodeid, meshid, device, extra) {
        const domain = nodeid.split('/')[1];
        db.docs.set(nodeid, Object.assign({ _id: nodeid, type: 'node', domain, meshid, name: nodeid.split('/')[2] }, extra || {}));
        if (device) {
            devices.set(nodeid, device);
            agents.set(nodeid, {
                send(json) {
                    const message = JSON.parse(json);
                    setImmediate(() => {
                        const reply = device.respond(message.op, message.params);
                        if (reply === null) return; // simulate no answer
                        service.handleAgent(Object.assign({ pluginaction: 'result', rid: message.rid, mv: 'test', pv: 1 }, reply), nodeid);
                    });
                }
            });
        }
    }

    function session(user) {
        const sent = [];
        return { user, domain: { id: user.domain }, ws: { send: (m) => sent.push(JSON.parse(m)) }, sent };
    }

    function call(user, command, push) {
        return service.handleBrowser(command, { user, domain: { id: user.domain } }, push || (() => {}));
    }

    return { db, dir, host, service, devices, agents, events, rights, permissionSets, addNode, session, call, setOffline: (nodeid) => agents.delete(nodeid) };
}

const siteAdmin = { _id: 'user//admin', name: 'admin', domain: '', siteadmin: ADMIN };
const helpdesk = { _id: 'user//helpdesk', name: 'helpdesk', domain: '', siteadmin: 0 };

module.exports = { createDb, createHarness, createDevice, snapshot, tempDir, VALID_PASSWORDS, ADMIN, siteAdmin, helpdesk, Vault };
