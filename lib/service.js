'use strict';

// Endpoint Security server service: authorization, orchestration, scheduling,
// auditing, policies, reports and backup/restore. MeshCentral integration is
// confined to the `host` adapter so the service can be tested in isolation.

const path = require('path');
const C = require('./constants');
const U = require('./util');
const { createStore } = require('./store');
const { Vault } = require('./vault');
const { createKeyStore } = require('./keys');
const { createAgentBridge, AgentError } = require('./agentbridge');
const normalize = require('./normalize');
const policyLib = require('./policy');
const ops = require('./operations');

const { UserError } = U;
const BACKUP_FORMAT = 'meshcentral-endpointsecurity-backup';
const SYSTEM_ACTOR = Object.freeze({ id: 'system', name: 'Endpoint Security', system: true });
const POLICY_ACTOR = Object.freeze({ id: 'policy', name: 'Automatic remediation', system: true });
const POLICY_METHOD_NAMES = { 3: 'Aes128', 4: 'Aes256', 6: 'XtsAes128', 7: 'XtsAes256' };
const SETTING_LABELS = {
    refreshIntervalHours: 'Refresh interval (hours)', staleAfterHours: 'Stale data threshold (hours)', firewallRollbackSeconds: 'Firewall rollback timeout (seconds)',
    auditRetentionDays: 'Audit retention (days)', queueExpiryDays: 'Queue expiry (days)', refreshConcurrency: 'Concurrent refreshes',
    autoRemediationEnabled: 'Automatic remediation', firewallConnectivityTest: 'Firewall connection test', auditEnabled: 'Audit logging', importNativeKeys: 'Import keys from MeshCentral',
    adBackupAutomatic: 'Automatic Active Directory backup'
};
const PARAM_LABELS = {
    mountPoint: 'Drive', encryptionMethod: 'Method', usedSpaceOnly: 'Used space only', scanType: 'Scan', profiles: 'Profiles', name: 'Name', value: 'Value',
    rule: 'Rule', ruleId: 'Rule', kind: 'Type', path: 'Path', action: 'Action', direction: 'Direction', rebootCount: 'Restarts', indefinite: 'Until resumed',
    ensureAgentRule: 'Keep MeshCentral agent rule', search: 'Search', enabled: 'Enabled', inbound: 'Inbound', outbound: 'Outbound'
};
const PARAM_HIDDEN = new Set(['acknowledgeRemoteAccess']);
const PARAM_VALUES = { XtsAes128: 'XTS-AES 128', XtsAes256: 'XTS-AES 256', Aes128: 'AES 128', Aes256: 'AES 256', QuickScan: 'Quick scan', FullScan: 'Full scan' };

// Entries written before 1.1.0 start with raw JSON parameters ("{...} | message").
function readableDetails(details) {
    const text = String(details || '');
    if (text[0] !== '{') return text;
    const end = text.indexOf('} | ');
    const json = end > 0 ? text.slice(0, end + 1) : text;
    try {
        const described = describeParams(JSON.parse(json));
        const rest = end > 0 ? text.slice(end + 4).split(' | ') : [];
        return [described, ...rest].filter(Boolean).join(' · ');
    } catch (error) { return text; }
}

// Operation parameters as people read them: "Drive: C:, Scan: Quick scan".
function describeValue(value) {
    if (value === true) return 'Yes';
    if (value === false) return 'No';
    if (value === null || value === undefined || value === '') return '';
    if (Array.isArray(value)) return value.map(describeValue).filter(Boolean).join(', ');
    if (typeof value === 'object') {
        if (value.displayName || value.name) return String(value.displayName || value.name);
        return describeParams(value);
    }
    return PARAM_VALUES[value] || String(value);
}
function describeParams(params) {
    if (!params || typeof params !== 'object') return '';
    return Object.keys(params).filter((key) => !PARAM_HIDDEN.has(key)).map((key) => {
        const text = describeValue(params[key]);
        const label = PARAM_LABELS[key] || SETTING_LABELS[key] || key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/^./, (c) => c.toUpperCase());
        return text ? `${label}: ${text}` : '';
    }).filter(Boolean).join(', ');
}
const ACTION_LABELS = {
    'keys.reveal': 'Reveal recovery key', 'keys.import-native': 'Import recovery keys from MeshCentral', 'bitlocker.add-recovery-password': 'Add recovery password',
    'settings.save': 'Change settings', 'policy.save': 'Save policy', 'policy.remove': 'Remove device group policy', 'exception.save': 'Add exception',
    'exception.remove': 'Remove exception', 'vault.rotate': 'Rotate vault key', 'device.forget': 'Remove deleted device from the list', 'backup.export': 'Download backup', 'backup.restore': 'Restore backup'
};
const ACTION_SUFFIXES = { queued: 'queued', expired: 'expired', dropped: 'dropped: rights removed', cancelled: 'cancelled' };

// Audit actions are stored as identifiers (bitlocker.enable, "bulk defender.scan",
// "refresh queued"); people see the operation's label.
function actionLabel(action) {
    const text = String(action || '');
    const base = (id) => (ops.CATALOG[id] && ops.CATALOG[id].label) || ACTION_LABELS[id] || id;
    if (text.startsWith('bulk ')) return `${base(text.slice(5))} (bulk)`;
    const space = text.lastIndexOf(' ');
    if (space > 0 && ACTION_SUFFIXES[text.slice(space + 1)]) return `${base(text.slice(0, space))} (${ACTION_SUFFIXES[text.slice(space + 1)]})`;
    return base(text);
}

// ---------------------------------------------------------------------------
// MeshCentral host adapter
// ---------------------------------------------------------------------------
function agentPlatform(node, table) {
    const id = node && node.agent ? node.agent.id : null;
    if (table && table[id] && table[id].platform) return table[id].platform === 'win32' ? 'windows' : 'other';
    return /windows/i.test(String(node && node.osdesc || '')) ? 'windows' : 'other';
}

function createHost(pluginHandler) {
    const root = pluginHandler.parent;
    const ws = () => root.webserver || null;
    return {
        db: root.db,
        datapath: root.datapath || process.cwd(),
        version: (root.currentVer || ''),
        domains() { return root.config && root.config.domains ? Object.keys(root.config.domains) : ['']; },
        getAgent(nodeid) { const s = ws(); return s && s.wsagents ? s.wsagents[nodeid] || null : null; },
        onlineNodeIds(domain) {
            const s = ws();
            if (!s || !s.wsagents) return [];
            const prefix = `node/${domain}/`;
            return Object.keys(s.wsagents).filter((id) => id.startsWith(prefix));
        },
        nodeRights(user, meshid, nodeid) {
            const s = ws();
            if (!s || !user || !meshid) return 0;
            if (nodeid && typeof s.GetNodeRights === 'function') return s.GetNodeRights(user, meshid, nodeid) || 0;
            return typeof s.GetMeshRights === 'function' ? s.GetMeshRights(user, meshid) || 0 : 0;
        },
        meshName(meshid) { const s = ws(); const mesh = s && s.meshes ? s.meshes[meshid] : null; return mesh ? mesh.name || '' : ''; },
        meshExists(meshid) { const s = ws(); const mesh = s && s.meshes ? s.meshes[meshid] : null; return Boolean(mesh && !mesh.deleted); },
        meshesOfDomain(domain) {
            const s = ws();
            if (!s || !s.meshes) return [];
            return Object.values(s.meshes).filter((m) => m && m.domain === domain && !m.deleted).map((m) => ({ id: m._id, name: m.name || '' }));
        },
        user(userid) { const s = ws(); return s && s.users ? s.users[userid] || null : null; },
        agentPlatform: (node) => agentPlatform(node, root.meshAgentsArchitectureNumbers),
        permissions(user, context) {
            if (!user) return Promise.resolve(() => false);
            if (typeof pluginHandler.getAccessPermissions !== 'function') {
                // Old MeshCentral without plugin permissions: full administrators only.
                const all = user.siteadmin === 0xFFFFFFFF ? Object.keys(C.PERMISSIONS) : [];
                return Promise.resolve((name) => name === '_ALL_' ? all : all.includes(name));
            }
            return pluginHandler.getAccessPermissions(C.PLUGIN, user, context || {});
        },
        dispatchEvent(event, meshid, nodeid) {
            try {
                const s = ws();
                const targets = s && typeof s.CreateMeshDispatchTargets === 'function' && meshid ? s.CreateMeshDispatchTargets(meshid, nodeid ? [nodeid] : []) : ['*'];
                root.DispatchEvent(targets, pluginHandler, event);
            } catch (error) { /* Event logging is best effort. */ }
        }
    };
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------
function createService(options) {
    const host = options.host;
    const log = options.log || ((message) => console.log(`[endpointsecurity] ${message}`));
    const store = createStore(host.db);
    const vaultFile = options.vaultFile || process.env.ENDPOINTSECURITY_VAULT_KEYFILE || path.join(host.datapath, 'endpointsecurity', 'vault-keys.json');
    const vault = options.vault || new Vault(vaultFile);
    const keys = createKeyStore(store, vault);
    const bridge = createAgentBridge({ getAgent: host.getAgent, log });
    const nodeLock = U.createKeyedQueue();
    let refreshLimiter = U.createLimiter(C.DEFAULT_SETTINGS.refreshConcurrency);
    let refreshLimit = C.DEFAULT_SETTINGS.refreshConcurrency;
    let lastRefreshSweep = 0;
    const revealCounters = new Map();
    const settingsCache = new Map();
    const timers = [];
    let maintenanceActive = false;
    let lastDaily = 0;
    // Devices whose BitLocker state is changing are refreshed more often, within limits.
    const TRANSITION_STATES = new Set(['RestartRequired', 'Encrypting', 'Decrypting']);
    const TRANSITION_INTERVAL_MS = 15 * 60000;
    const TRANSITION_PER_SWEEP = 20;
    const queuedRefresh = new Set();   // node ids waiting in or running through the refresh limiter
    // Open Security pages that asked for live updates: session -> { push, domain, user, until }.
    const watchers = new Map();
    const WATCH_MS = 12 * 60000;
    let started = false;

    // ---------------- settings ----------------
    async function getSettings(domain) {
        const cached = settingsCache.get(domain);
        if (cached && cached.expires > Date.now()) return cached.value;
        const doc = await store.getTyped(store.ids.settings(domain), store.TYPES.settings, domain);
        const value = Object.assign({}, C.DEFAULT_SETTINGS, doc && doc.settings ? doc.settings : {});
        settingsCache.set(domain, { value, expires: Date.now() + 30000 });
        return value;
    }

    function validateSettings(input) {
        if (!U.isPlainObject(input)) throw new UserError('Settings are required.');
        const out = {};
        const int = (key, min, max) => {
            const value = Number(input[key]);
            if (!Number.isInteger(value) || value < min || value > max) throw new UserError(`${SETTING_LABELS[key] || key} must be between ${min} and ${max}.`);
            out[key] = value;
        };
        int('refreshIntervalHours', 1, 168);
        int('staleAfterHours', 1, 2160);
        int('firewallRollbackSeconds', 60, 1800);
        int('auditRetentionDays', 1, C.LIMITS.maxAuditRetentionDays);
        int('queueExpiryDays', 1, 90);
        int('refreshConcurrency', 1, 32);
        for (const key of ['autoRemediationEnabled', 'firewallConnectivityTest', 'importNativeKeys', 'auditEnabled', 'adBackupAutomatic']) out[key] = input[key] === true;
        return out;
    }

    // ---------------- audit ----------------
    async function audit(domain, entry) {
        // The audit switch itself is always recorded, so turning auditing off leaves a trace.
        if (!entry.always && !(await getSettings(domain)).auditEnabled) return null;
        const doc = {
            _id: store.ids.audit(domain), type: store.TYPES.audit, domain, time: Date.now(),
            userid: entry.actor ? entry.actor.id : 'system', username: entry.actor ? entry.actor.name : 'system',
            action: entry.action, outcome: entry.outcome || 'success', nodeid: entry.nodeid || null, meshid: entry.meshid || null,
            nodeName: entry.nodeName || null, details: U.text(entry.details, 2000)
        };
        try { await store.set(doc); } catch (error) { log(`Unable to store audit entry: ${error.message}`); }
        if (entry.nodeid) {
            host.dispatchEvent({
                etype: 'node', action: 'endpointsecurity', nodeid: entry.nodeid, domain,
                userid: doc.userid, username: doc.username,
                msg: `Endpoint Security: ${actionLabel(entry.action)} (${doc.outcome})${entry.details ? `: ${U.text(entry.details, 300)}` : ''}`
            }, entry.meshid, entry.nodeid);
        }
        return doc;
    }

    // ---------------- authorization ----------------
    const isSiteAdmin = (user) => Boolean(user && user.siteadmin === 0xFFFFFFFF);

    function hasRights(rights, required) {
        if (!rights) return false;
        if (rights === C.RIGHTS.ADMIN) return true;
        return required ? (rights & required) === required : true;
    }

    async function loadNode(domain, nodeid) {
        if (!U.isNodeId(nodeid, domain)) throw new UserError('Invalid device.');
        const node = await store.get(nodeid);
        if (!node || node.type !== 'node' || node.domain !== domain) return null;
        return node;
    }

    function deviceOf(node) {
        return { nodeid: node._id, meshid: node.meshid, name: node.name || node.rname || '' };
    }

    // Resolve a device and check plugin permission plus device rights.
    async function authorizeDevice(user, domain, nodeid, permission, requiredRights) {
        const node = await loadNode(domain, nodeid);
        if (!node) throw new UserError('Device not found or not accessible.');
        const rights = host.nodeRights(user, node.meshid, node._id);
        if (!rights) throw new UserError('Device not found or not accessible.');
        const check = await host.permissions(user, { nodeid: node._id, meshid: node.meshid });
        if (permission && !check(permission)) throw new UserError('Permission denied.', 'denied');
        if (requiredRights && !hasRights(rights, requiredRights)) throw new UserError('Your device-group rights do not allow this operation on this device.', 'denied');
        if (host.agentPlatform(node) !== 'windows') throw new UserError('Device not found or not accessible.', 'unsupported-platform');
        return { node, rights, check };
    }

    // Visibility of stored records whose device may have been deleted.
    function recordVisible(user, record) {
        if (!user || record.domain !== user.domain) return false;
        if (record.meshid && host.meshExists(record.meshid)) return Boolean(host.nodeRights(user, record.meshid, record.nodeid));
        return isSiteAdmin(user);
    }

    async function nonWindowsNodeIds(domain) {
        const nodes = await store.all('node', domain);
        return new Set(nodes.filter((node) => host.agentPlatform(node) !== 'windows').map((node) => node._id));
    }

    function recordRights(user, record) {
        if (record.meshid && host.meshExists(record.meshid)) return host.nodeRights(user, record.meshid, record.nodeid);
        return isSiteAdmin(user) ? C.RIGHTS.ADMIN : 0;
    }

    // ---------------- state ----------------
    // Drive states and the summary are derived from the stored snapshot. Recompute
    // them on read, so an update to that logic applies to data collected before it.
    function derived(state) {
        if (!state || !state.snapshot || !state.snapshot.bitlocker) return state;
        for (const volume of state.snapshot.bitlocker.volumes || []) volume.state = normalize.volumeState(volume);
        state.summary = normalize.summarize(state.snapshot);
        return state;
    }

    async function getState(domain, nodeid) {
        return derived(await store.getTyped(store.ids.state(domain, nodeid), store.TYPES.state, domain));
    }

    async function policyContext(domain, meshid) {
        const [globalDoc, meshDoc] = await Promise.all([
            store.getTyped(store.ids.globalPolicy(domain), store.TYPES.policy, domain),
            meshid ? store.getTyped(store.ids.meshPolicy(domain, meshid), store.TYPES.policy, domain) : null
        ]);
        return policyLib.effectivePolicy(globalDoc, meshDoc);
    }

    async function evaluateState(domain, state) {
        const effective = await policyContext(domain, state.meshid);
        const keyDocs = await keys.forNode(domain, state.nodeid);
        const exceptionDoc = await store.getTyped(store.ids.exception(domain, state.nodeid), store.TYPES.exception, domain);
        const evaluation = policyLib.evaluate(state.snapshot, effective.policy, keys.index(keyDocs), policyLib.activeExceptions(exceptionDoc, Date.now()));
        evaluation.policySource = effective.source;
        state.compliance = evaluation;
        return { evaluation, effective };
    }

    async function reevaluateDomain(domain, filter) {
        let count = 0;
        for (const state of (await store.all(store.TYPES.state, domain)).map(derived)) {
            if (filter && !filter(state)) continue;
            if (!state.snapshot) continue;
            await evaluateState(domain, state);
            await store.set(state);
            count++;
        }
        return count;
    }

    // ---------------- collection ----------------
    // Tells open Security pages that a device's collection started or finished. Only the
    // node id is sent; the page reloads its list (debounced) if it shows that device.
    function notifyWatchers(domain, node, phase) {
        const now = Date.now();
        for (const [session, w] of watchers) {
            if (w.until < now || !session.ws || session.ws.readyState > 1) { watchers.delete(session); continue; }
            if (w.domain !== domain) continue;
            if (!isSiteAdmin(w.user) && !host.nodeRights(w.user, node.meshid, node._id)) continue;
            try { w.push({ event: 'deviceState', nodeid: node._id, phase }); } catch (error) { watchers.delete(session); }
        }
    }

    async function collectInner(domain, node, actor) {
        notifyWatchers(domain, node, 'start');
        try { return await collectOnce(domain, node, actor); } finally { notifyWatchers(domain, node, 'end'); }
    }

    async function collectOnce(domain, node, actor) {
        const device = deviceOf(node);
        const id = store.ids.state(domain, node._id);
        const state = (await getState(domain, node._id)) || { _id: id, type: store.TYPES.state, domain, nodeid: node._id };
        state.meshid = node.meshid;
        state.nodeName = device.name;
        state.platform = host.agentPlatform(node);
        state.lastAttemptAt = Date.now();
        try {
            const response = await bridge.request(node._id, 'collect', {}, { timeoutMs: 200000 });
            state.snapshot = normalize.normalizeCollect(response.data);
            state.summary = normalize.summarize(state.snapshot);
            state.collectedAt = Date.now();
            state.moduleVersion = response.meta.moduleVersion;
            state.lastError = null;
            await keys.reconcile(domain, device, state.snapshot.bitlocker.volumes, actor ? actor.name : 'system');
            const settings = await getSettings(domain);
            if (settings.importNativeKeys && vault.isOpen()) {
                try {
                    const imported = await keys.importNative(domain, device, await store.get(`si${node._id}`), 'meshcentral-import');
                    if (imported) await audit(domain, { actor: SYSTEM_ACTOR, action: 'keys.import-native', nodeid: node._id, meshid: node.meshid, nodeName: device.name, details: `Imported ${imported} recovery key(s) from MeshCentral device information.` });
                } catch (error) { log(`Native key import failed for ${node._id}: ${error.message}`); }
            }
        } catch (error) {
            state.lastError = { message: U.text(error.message, 500), code: error.code || 'error', at: Date.now() };
            await evaluateState(domain, state);
            await store.set(state);
            throw error;
        }
        const { evaluation, effective } = await evaluateState(domain, state);
        await store.set(state);
        return { state, evaluation, effective };
    }

    // ---------------- escrow orchestration ----------------
    async function escrowFromDevice(domain, node, mountPoint, actor) {
        vault.assertOpen();
        const response = await bridge.request(node._id, 'bitlocker.readRecoveryPasswords', mountPoint ? { mountPoint } : {});
        const items = Array.isArray(response.data.keys) ? response.data.keys : [];
        const results = [];
        for (const item of items) {
            if (!item.password) { results.push({ protectorId: item.protectorId, mountPoint: item.mountPoint, ok: false, error: item.error || 'The device did not return the recovery password. The drive may be locked.' }); continue; }
            const { doc, created } = await keys.escrow(domain, deviceOf(node), item, 'agent', actor.name);
            results.push({ protectorId: doc.protectorId, mountPoint: doc.mountPoint, ok: true, created });
        }
        return results;
    }

    async function verifyOnDevice(domain, node, doc, actor) {
        const response = await bridge.request(node._id, 'bitlocker.verifyRecoveryPassword', { mountPoint: doc.mountPoint, protectorId: doc.protectorId, sha256: keys.sha256Of(doc) });
        if (response.data.present && response.data.match) { await keys.markDeviceVerified(doc, actor.name); return true; }
        return false;
    }

    // ---------------- Active Directory backup ----------------
    const AD_RETRY_MS = 24 * 3600000;
    const AD_RETRY_SOON_MS = 3600000;
    const AD_RETRY_SOON = new Set(['ad-unreachable', 'offline', 'timeout', 'send-failed', 'agent-outdated']);

    // Sends one recovery password from the device to Active Directory and
    // records the result in the device state. A key is recorded as saved only
    // when the agent confirms it.
    async function sendKeyToAd(node, state, key, actor) {
        const records = state.adBackup = state.adBackup || {};
        const record = records[key.id] = Object.assign({}, records[key.id], { triedAt: Date.now(), code: null, error: null });
        try {
            const response = await bridge.request(node._id, 'bitlocker.backupToAD', { mountPoint: key.mountPoint, protectorId: key.id });
            if (response.data.saved !== true) throw new AgentError('The agent module on the device is out of date. Try again in a few minutes.', 'agent-outdated');
            record.savedAt = Date.now();
            record.by = actor.name;
        } catch (error) {
            record.code = error.code || 'error';
            record.error = U.text(error.message, 300);
        }
        const ids = Object.keys(records);
        if (ids.length > 50) for (const id of ids.sort((a, b) => records[a].triedAt - records[b].triedAt).slice(0, ids.length - 50)) delete records[id];
        return record;
    }

    // Runs after a collection. Sends keys that are not in Active Directory yet,
    // on domain-joined devices whose Group Policy allows it. Never fails the
    // operation it belongs to.
    async function autoAdBackup(domain, node, state) {
        try {
            if (!(await getSettings(domain)).adBackupAutomatic) return;
            if (!state.snapshot || !state.snapshot.platform || !state.snapshot.platform.domainJoined) return;
            const now = Date.now();
            let tried = false;
            for (const key of normalize.adBackupKeys(state.snapshot)) {
                const last = (state.adBackup && state.adBackup[key.id]) || {};
                if (last.savedAt || !key.allowed) continue;
                if (last.triedAt && now - last.triedAt < (AD_RETRY_SOON.has(last.code) ? AD_RETRY_SOON_MS : AD_RETRY_MS)) continue;
                const record = await sendKeyToAd(node, state, key, SYSTEM_ACTOR);
                tried = true;
                // Being away from the network is normal and not worth an audit entry.
                if (AD_RETRY_SOON.has(record.code)) break;
                await audit(domain, { actor: SYSTEM_ACTOR, action: 'bitlocker.backupToAD', outcome: record.code ? 'failure' : 'success', nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: `Automatic. Recovery key ${key.id.slice(1, 9)} (${key.mountPoint})${record.code ? `: ${record.error}` : ' saved to Active Directory.'}` });
            }
            if (tried) { await store.set(state); notifyWatchers(domain, node, 'end'); }
        } catch (error) { log(`Automatic Active Directory backup failed for ${node._id}: ${error.message}`); }
    }

    // Guarantee that `mountPoint` has at least one recovery password that is
    // escrowed, read back and confirmed by the device itself. Returns the
    // verified protector ids. Throws when that cannot be proven.
    async function ensureVerifiedRecovery(domain, node, mountPoint, actor, createIfMissing) {
        const escrowed = await escrowFromDevice(domain, node, mountPoint, actor);
        let candidates = escrowed.filter((r) => r.ok).map((r) => r.protectorId);
        if (candidates.length === 0 && createIfMissing) {
            const added = await bridge.request(node._id, 'bitlocker.addRecoveryPassword', { mountPoint });
            const { doc } = await keys.escrow(domain, deviceOf(node), added.data, 'agent', actor.name);
            await audit(domain, { actor, action: 'bitlocker.add-recovery-password', nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: `Added and escrowed recovery password ${doc.keyId} on ${mountPoint}.` });
            candidates = [doc.protectorId];
        }
        if (candidates.length === 0) throw new UserError(`No recovery password could be escrowed for ${mountPoint}. Nothing was changed.`, 'escrow-required');
        const verified = [];
        const docs = await keys.forNode(domain, node._id);
        for (const protectorId of candidates) {
            const doc = docs.find((d) => d.protectorId === protectorId);
            if (doc && await verifyOnDevice(domain, node, doc, actor)) verified.push(protectorId);
        }
        if (verified.length === 0) throw new UserError(`The device could not verify the escrowed recovery password for ${mountPoint}. Nothing was changed.`, 'escrow-verification-failed');
        return verified;
    }

    function findVolume(snapshot, mountPoint) {
        const volumes = snapshot && snapshot.bitlocker && Array.isArray(snapshot.bitlocker.volumes) ? snapshot.bitlocker.volumes : [];
        return volumes.find((v) => v.mountPoint.toUpperCase() === mountPoint.toUpperCase() || v.deviceId === mountPoint) || null;
    }

    // Server-side readiness for enabling BitLocker; the device re-checks.
    function enableReadiness(snapshot, volume) {
        const problems = [];
        const bl = snapshot.bitlocker || {};
        if (!bl.available) problems.push(bl.reason || 'BitLocker is not available on this device.');
        if (!volume) { problems.push('Drive not found.'); return problems; }
        if (volume.conversion !== 'FullyDecrypted' && volume.state !== 'WaitingForActivation') problems.push(`The drive is ${volume.state.toLowerCase()}. Only fully decrypted drives can be encrypted.`);
        if (volume.volumeType === 'Removable') problems.push('Removable drives are not supported.');
        if (volume.lock === 'Locked') problems.push('The drive is locked.');
        const platform = snapshot.platform || {};
        if (platform.languageMode && platform.languageMode !== 'FullLanguage') problems.push(`PowerShell is in ${platform.languageMode} mode, so the management scripts cannot run.`);
        if (volume.volumeType === 'OperatingSystem') {
            const tpm = snapshot.tpm || {};
            if (tpm.present !== true) problems.push('No usable TPM was reported.');
            else if (tpm.ready !== true) problems.push('The TPM is not ready. Initialize it first.');
            const pending = normalize.tpmPendingRequest(tpm);
            if (pending && pending.unverified && (pending.op === 'clear' || normalize.tpmRestartPending(tpm))) problems.push('Windows reports a pending TPM request that could not be verified, and the firmware may ask the user to press a key. Enable BitLocker on the device itself.');
            else if (pending && pending.op === 'clear') problems.push('Windows has asked the firmware to clear the TPM at the next restart. Resolve that request first.');
            else if (normalize.tpmRestartPending(tpm)) problems.push('The TPM has a pending restart.');
            if (bl.policy && bl.policy.prebootAuthRequired) problems.push('Group Policy requires a startup PIN or key. Enable BitLocker on the device itself.');
            if (volume.hasPrebootProtector) problems.push('The drive already has a PIN, password or startup key protector.');
        } else {
            const os = (bl.volumes || []).find((v) => v.volumeType === 'OperatingSystem');
            if (!os || os.state !== 'Protected') problems.push('Turn on BitLocker for the OS drive first. Data drives need it for automatic unlock.');
        }
        return problems;
    }

    // ---------------- operations ----------------
    async function runFirewallChange(domain, node, change, extra, actor) {
        const settings = await getSettings(domain);
        const token = U.randomId(16);
        const params = Object.assign({ token, change, rollbackSeconds: settings.firewallRollbackSeconds, connectivityTest: settings.firewallConnectivityTest }, extra);
        const applied = await bridge.request(node._id, 'firewall.apply', params, { timeoutMs: 230000 });
        let committed = false;
        try {
            const commit = await bridge.request(node._id, 'firewall.commit', { token }, { timeoutMs: 90000 });
            committed = commit.data.committed !== false;
        } catch (error) {
            throw new UserError(`The change was applied but not confirmed (${error.message}). The previous firewall policy will be restored within ${settings.firewallRollbackSeconds} seconds.`, 'commit-failed');
        }
        return { committed, connectivity: applied.data.connectivity, ruleName: applied.data.ruleName || null, warnings: applied.data.warnings || [] };
    }

    async function operationInner(domain, node, op, params, actor) {
        const device = deviceOf(node);
        switch (op) {
            case 'refresh': {
                const { state, evaluation } = await collectInner(domain, node, actor);
                await autoAdBackup(domain, node, state);
                return { overall: evaluation.overall };
            }
            case 'bitlocker.escrow': {
                const results = await escrowFromDevice(domain, node, params.mountPoint, actor);
                const state = await getState(domain, node._id);
                if (state) { await evaluateState(domain, state); await store.set(state); }
                const ok = results.filter((r) => r.ok).length;
                return { escrowed: ok, failed: results.length - ok, results, message: results.length === 0 ? 'The device has no recovery password protectors.' : `${ok} of ${results.length} recovery password(s) escrowed and verified.` };
            }
            case 'bitlocker.enable':
            case 'bitlocker.enableOs': {
                const { state } = await collectInner(domain, node, actor);
                let mountPoint = params.mountPoint;
                if (op === 'bitlocker.enableOs') {
                    const os = (state.snapshot.bitlocker.volumes || []).find((v) => v.volumeType === 'OperatingSystem');
                    if (!os) throw new UserError('The device did not report an OS drive.');
                    mountPoint = os.mountPoint;
                }
                const volume = findVolume(state.snapshot, mountPoint);
                const problems = enableReadiness(state.snapshot, volume);
                if (problems.length) throw new UserError(`BitLocker was not enabled: ${problems.join(' ')}`, 'not-ready');
                let method = params.encryptionMethod;
                const policyValue = volume.volumeType === 'OperatingSystem' ? state.snapshot.bitlocker.policy.osMethodPolicy : state.snapshot.bitlocker.policy.fdvMethodPolicy;
                const notes = [];
                if (POLICY_METHOD_NAMES[policyValue] && POLICY_METHOD_NAMES[policyValue] !== method) {
                    notes.push(`Group Policy requires ${POLICY_METHOD_NAMES[policyValue]}; it was used instead of ${method}.`);
                    method = POLICY_METHOD_NAMES[policyValue];
                }
                const verified = await ensureVerifiedRecovery(domain, node, volume.mountPoint, actor, true);
                const result = await bridge.request(node._id, 'bitlocker.enable', { mountPoint: volume.mountPoint, encryptionMethod: method, usedSpaceOnly: params.usedSpaceOnly, requiredRecoveryProtectorIds: verified });
                await collectInner(domain, node, actor).catch(() => {});
                if (result.data.activated) {
                    return {
                        mountPoint: volume.mountPoint, encryptionMethod: volume.method, verifiedProtectors: verified, restartRequired: false, activated: true,
                        notes: notes.concat(volume.method !== method ? [`The drive was already encrypted with ${volume.method}. The method was not changed.`] : []),
                        message: 'Protection is on. The recovery password is escrowed.'
                    };
                }
                return {
                    mountPoint: volume.mountPoint, encryptionMethod: method, verifiedProtectors: verified, restartRequired: Boolean(result.data.restartRequired), notes,
                    message: result.data.restartRequired
                        ? 'BitLocker is set up. Encryption starts after the next restart, once the hardware test passes.'
                        : 'Encryption started.'
                };
            }
            case 'bitlocker.disable': {
                const result = await bridge.request(node._id, 'bitlocker.disable', { mountPoint: params.mountPoint });
                await collectInner(domain, node, actor).catch(() => {});
                return { message: 'Decryption started. Escrowed keys are retained.', output: result.data.output || '' };
            }
            case 'bitlocker.suspend': {
                await bridge.request(node._id, 'bitlocker.suspend', params);
                await collectInner(domain, node, actor).catch(() => {});
                return { message: params.rebootCount === 0 ? 'Protection is suspended until it is resumed.' : `Protection is suspended for ${params.rebootCount} restart(s) and resumes automatically.` };
            }
            case 'bitlocker.resume': {
                await bridge.request(node._id, 'bitlocker.resume', params);
                await collectInner(domain, node, actor).catch(() => {});
                return { message: 'Protection resumed.' };
            }
            case 'bitlocker.rotate': {
                const { state } = await collectInner(domain, node, actor);
                const volume = findVolume(state.snapshot, params.mountPoint);
                if (!volume || volume.conversion === 'FullyDecrypted') throw new UserError('The drive is not encrypted.');
                // Escrow existing passwords first so history is complete.
                await escrowFromDevice(domain, node, volume.mountPoint, actor);
                const oldIds = volume.protectors.filter((p) => p.type === 'RecoveryPassword').map((p) => p.id);
                const added = await bridge.request(node._id, 'bitlocker.addRecoveryPassword', { mountPoint: volume.mountPoint });
                const { doc: newDoc } = await keys.escrow(domain, device, added.data, 'agent', actor.name);
                if (!await verifyOnDevice(domain, node, newDoc, actor)) throw new UserError('The new recovery password could not be verified on the device. The old passwords were kept.', 'escrow-verification-failed');
                const docs = await keys.forNode(domain, node._id);
                const removed = [];
                for (const oldId of oldIds) {
                    if (oldId === newDoc.protectorId) continue;
                    const r = await bridge.request(node._id, 'bitlocker.removeRecoveryProtector', { mountPoint: volume.mountPoint, protectorId: oldId, keepProtectorId: newDoc.protectorId });
                    if (r.data.removed) {
                        removed.push(oldId);
                        const oldDoc = docs.find((d) => d.protectorId === oldId);
                        if (oldDoc) await keys.markSuperseded(oldDoc, actor.name, `Replaced by ${newDoc.keyId}`);
                    }
                }
                const after = await collectInner(domain, node, actor).catch(() => null);
                if (after) await autoAdBackup(domain, node, after.state);
                return { newKeyId: newDoc.keyId, retired: removed.length, message: `New recovery password ${newDoc.keyId} escrowed. ${removed.length} old password(s) removed from the device and kept in escrow history.` };
            }
            case 'bitlocker.enableAutoUnlock': {
                await bridge.request(node._id, 'bitlocker.enableAutoUnlock', params);
                await collectInner(domain, node, actor).catch(() => {});
                return { message: 'Automatic unlock enabled.' };
            }
            case 'bitlocker.backupToAD': {
                const { state } = await collectInner(domain, node, actor);
                const list = normalize.adBackupKeys(state.snapshot).filter((k) => !params.mountPoint || k.mountPoint === params.mountPoint);
                if (list.length === 0) throw new UserError('This device has no recovery password to back up.');
                const records = [];
                for (const key of list) records.push(await sendKeyToAd(node, state, key, actor));
                await store.set(state);
                const failed = records.filter((r) => r.code);
                const count = list.length - failed.length;
                if (failed.length) throw new UserError(`${count} of ${list.length} recovery password(s) saved to Active Directory. ${failed[0].error}`, failed[0].code);
                return { backedUp: count, message: `${count} recovery password(s) backed up to Active Directory.` };
            }
            case 'tpm.initialize':
            case 'tpm.enableAutoProvisioning': {
                const { state } = await collectInner(domain, node, actor);
                // TPM changes can trigger BitLocker recovery; prove escrow first.
                const encrypted = (state.snapshot.bitlocker.volumes || []).filter((v) => v.conversion !== 'FullyDecrypted' && v.volumeType !== 'Removable');
                for (const v of encrypted) await ensureVerifiedRecovery(domain, node, v.mountPoint, actor, true);
                const result = await bridge.request(node._id, op, {});
                await collectInner(domain, node, actor).catch(() => {});
                const d = result.data;
                return { restartRequired: Boolean(d.restartRequired), shutdownRequired: Boolean(d.shutdownRequired), clearRequired: Boolean(d.clearRequired), message: d.clearRequired ? 'Windows reports that the TPM must be cleared. This must be done at the device.' : d.restartRequired ? 'Restart the device to finish TPM preparation.' : 'Done.' };
            }
            case 'defender.updateSignatures': {
                const result = await bridge.request(node._id, op, {}, { timeoutMs: 620000 });
                await collectInner(domain, node, actor).catch(() => {});
                return { message: `Signatures updated from ${result.data.before || '?'} to ${result.data.after || '?'}.` };
            }
            case 'defender.scan': {
                await bridge.request(node._id, op, params);
                return { message: `${params.scanType === 'FullScan' ? 'Full' : 'Quick'} scan started. Results appear after the next refresh.` };
            }
            case 'defender.setPreference':
            case 'defender.exclusion':
            case 'defender.asr':
            case 'defender.removeThreats': {
                const result = await bridge.request(node._id, op, params, { timeoutMs: op === 'defender.removeThreats' ? 320000 : 120000 });
                await collectInner(domain, node, actor).catch(() => {});
                return { message: 'Applied.', data: result.data };
            }
            case 'firewall.rules': {
                const result = await bridge.request(node._id, op, params, { timeoutMs: 200000 });
                return { total: result.data.total, truncated: Boolean(result.data.truncated), rules: (result.data.rules || []).map(normalize.normalizeRule) };
            }
            case 'firewall.setProfile': {
                const change = Object.assign({ kind: 'profile' }, params);
                delete change.ensureAgentRule;
                const result = await runFirewallChange(domain, node, change, { ensureAgentRule: params.ensureAgentRule }, actor);
                await collectInner(domain, node, actor).catch(() => {});
                return Object.assign(result, { message: 'Firewall profile updated. Agent connection confirmed.' });
            }
            case 'firewall.createRule':
            case 'firewall.updateRule':
            case 'firewall.deleteRule': {
                const kind = op.split('.')[1];
                const change = { kind, name: params.name, rule: params.rule };
                const result = await runFirewallChange(domain, node, change, { acknowledgeRemoteAccess: params.acknowledgeRemoteAccess }, actor);
                await collectInner(domain, node, actor).catch(() => {});
                return Object.assign(result, { message: 'Firewall rule updated. Agent connection confirmed.' });
            }
            default:
                throw new UserError('Unsupported operation.');
        }
    }

    function auditDetails(op, params, result) {
        const parts = [];
        const described = describeParams(U.clone(params) || {});
        if (described) parts.push(described.slice(0, 800));
        if (result && result.message) parts.push(result.message);
        return parts.join(' · ');
    }

    async function runOperation(domain, node, op, params, actor, extra) {
        const def = ops.CATALOG[op];
        if (!def) throw new UserError('Unsupported operation.');
        if (maintenanceActive) throw new UserError('A backup restore or vault maintenance is running. Try again shortly.', 'busy');
        if (host.agentPlatform(node) !== 'windows') throw new UserError('Device not found or not accessible.', 'unsupported-platform');
        return nodeLock(node._id, async () => {
            try {
                const result = await operationInner(domain, node, op, params, actor);
                if (!def.readOnly && op !== 'refresh') await audit(domain, { actor, action: op, nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: [auditDetails(op, params, result), extra && extra.note].filter(Boolean).join(' · ') });
                return result;
            } catch (error) {
                if (!def.readOnly && op !== 'refresh') await audit(domain, { actor, action: op, outcome: error.code === 'denied' ? 'refused' : 'failure', nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: [auditDetails(op, params), error.message, extra && extra.note].filter(Boolean).join(' · ') });
                throw error;
            }
        });
    }

    // ---------------- queue (offline devices) ----------------
    async function enqueue(domain, node, op, params, actor) {
        const settings = await getSettings(domain);
        const existing = (await store.all(store.TYPES.queue, domain)).find((q) => q.nodeid === node._id && q.op === op && JSON.stringify(q.params) === JSON.stringify(params));
        if (existing) return existing;
        const doc = {
            _id: store.ids.queue(domain), type: store.TYPES.queue, domain, nodeid: node._id, meshid: node.meshid, nodeName: node.name || '',
            op, params, createdBy: { id: actor.id, name: actor.name, system: Boolean(actor.system) }, createdAt: Date.now(),
            expiresAt: Date.now() + settings.queueExpiryDays * 86400000, attempts: 0
        };
        await store.set(doc);
        await audit(domain, { actor, action: `${op} queued`, nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: 'Queued. Runs when the device reconnects.' });
        return doc;
    }

    async function processQueue(domain) {
        const items = await store.all(store.TYPES.queue, domain);
        const now = Date.now();
        for (const item of items) {
            if (item.expiresAt < now) {
                await store.remove(item._id);
                await audit(domain, { actor: SYSTEM_ACTOR, action: `${item.op} expired`, outcome: 'failure', nodeid: item.nodeid, meshid: item.meshid, nodeName: item.nodeName, details: 'The device did not reconnect before the queued operation expired.' });
                continue;
            }
            if (!bridge.isOnline(item.nodeid)) continue;
            const node = await loadNode(domain, item.nodeid);
            if (!node || host.agentPlatform(node) !== 'windows') { await store.remove(item._id); continue; }
            let actor = POLICY_ACTOR;
            if (!item.createdBy.system) {
                // Re-check the requesting user's rights at execution time.
                const user = host.user(item.createdBy.id);
                const def = ops.CATALOG[item.op];
                let allowed = false;
                if (user && def) {
                    const rights = host.nodeRights(user, node.meshid, node._id);
                    const check = await host.permissions(user, { nodeid: node._id, meshid: node.meshid });
                    allowed = Boolean(rights) && check(def.permission) && (!def.rights || hasRights(rights, def.rights));
                }
                if (!allowed) {
                    await store.remove(item._id);
                    await audit(domain, { actor: SYSTEM_ACTOR, action: `${item.op} dropped`, outcome: 'refused', nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: `The user who queued it (${item.createdBy.name}) no longer has the required rights.` });
                    continue;
                }
                actor = { id: user._id, name: user.name || user._id };
            }
            await store.remove(item._id);
            runOperation(domain, node, item.op, item.params, actor).catch((error) => log(`Queued ${item.op} failed for ${node._id}: ${error.message}`));
        }
    }

    // ---------------- automatic remediation ----------------
    async function autoRemediate(domain, node, evaluation, effective, state) {
        const settings = await getSettings(domain);
        if (!settings.autoRemediationEnabled || effective.policy.remediation.mode !== 'automatic') return [];
        const planned = policyLib.plannedRemediations(evaluation, effective.policy);
        const now = Date.now();
        state.remediation = state.remediation || {};
        const started = [];
        for (const item of planned) {
            const key = `${item.op}:${JSON.stringify(item.params)}`;
            if (state.remediation[key] && now - state.remediation[key] < 24 * 3600000) continue; // at most once a day per action
            state.remediation[key] = now;
            started.push(item);
        }
        if (started.length === 0) return [];
        await store.set(state);
        for (const item of started) {
            try {
                const params = ops.validateParams(item.op, item.params);
                await runOperation(domain, node, item.op, params, POLICY_ACTOR, { note: `Automatic remediation (${item.check})` });
            } catch (error) { log(`Automatic remediation ${item.op} failed for ${node._id}: ${error.message}`); }
        }
        return started;
    }

    async function scheduledRefresh(domain, node) {
        try {
            const outcome = await runOperation(domain, node, 'refresh', {}, SYSTEM_ACTOR);
            const state = await getState(domain, node._id);
            if (state && state.compliance) {
                const effective = await policyContext(domain, state.meshid);
                await autoRemediate(domain, node, state.compliance, effective, state);
            }
            return outcome;
        } catch (error) { return null; }
    }

    // ---------------- scheduler ----------------
    // Queue every minute; refresh selection every five minutes, starting from
    // the in-memory list of connected agents rather than every node record.
    async function tick(tickOptions) {
        // MeshCentral's reloadPlugin creates a new instance without stopping
        // the old one; an inactive instance stops its own timers.
        if (options.isActive && !options.isActive()) { stop(); return; }
        if (maintenanceActive) return;
        const sweep = (tickOptions && tickOptions.force === true) || Date.now() - lastRefreshSweep >= 5 * 60000;
        if (sweep) lastRefreshSweep = Date.now();
        for (const domain of host.domains()) {
            try {
                await processQueue(domain);
                if (!sweep) continue;
                const settings = await getSettings(domain);
                if (settings.refreshConcurrency !== refreshLimit) { refreshLimit = settings.refreshConcurrency; refreshLimiter = U.createLimiter(refreshLimit); }
                const online = host.onlineNodeIds(domain);
                if (online.length === 0) continue;
                const now = Date.now();
                const intervalMs = settings.refreshIntervalHours * 3600000;
                const states = new Map((await store.all(store.TYPES.state, domain)).map(derived).map((s) => [s.nodeid, s]));
                let scheduled = 0, transitions = 0;
                for (const nodeid of online) {
                    if (scheduled >= 100) break;
                    if (queuedRefresh.has(nodeid)) continue;
                    const state = states.get(nodeid);
                    const osState = state && state.summary && state.summary.bitlocker && state.summary.bitlocker.os ? state.summary.bitlocker.os.state : null;
                    const changing = TRANSITION_STATES.has(osState);
                    const due = !state || !state.collectedAt || now - state.collectedAt >= (changing ? Math.min(intervalMs, TRANSITION_INTERVAL_MS) : intervalMs);
                    const recentlyTried = state && state.lastAttemptAt && now - state.lastAttemptAt < (changing ? 10 : 30) * 60000;
                    if (!due || recentlyTried) continue;
                    if (changing && now - state.collectedAt < intervalMs && ++transitions > TRANSITION_PER_SWEEP) continue;
                    const node = await loadNode(domain, nodeid);
                    if (!node || host.agentPlatform(node) !== 'windows') continue;
                    scheduled++;
                    queuedRefresh.add(nodeid);
                    refreshLimiter(() => scheduledRefresh(domain, node).finally(() => queuedRefresh.delete(nodeid)));
                }
            } catch (error) { log(`Scheduler error in domain "${domain}": ${error.message}`); }
        }
        if (Date.now() - lastDaily > 24 * 3600000) {
            lastDaily = Date.now();
            daily().catch((error) => log(`Daily maintenance failed: ${error.message}`));
        }
    }

    // Deletes audit entries older than the retention period (at most one year).
    async function pruneAudit(domain, days) {
        const keep = Math.min(Math.max(Number(days) || C.LIMITS.maxAuditRetentionDays, 1), C.LIMITS.maxAuditRetentionDays);
        const cutoff = Date.now() - keep * 86400000;
        let removed = 0;
        for (const entry of await store.all(store.TYPES.audit, domain)) if (entry.time < cutoff) { await store.remove(entry._id); removed++; }
        return removed;
    }

    async function daily() {
        for (const domain of host.domains()) {
            const settings = await getSettings(domain);
            await pruneAudit(domain, settings.auditRetentionDays);
            if (settings.importNativeKeys && vault.isOpen()) {
                for (const node of await store.all('node', domain)) {
                    if (host.agentPlatform(node) !== 'windows') continue;
                    try { await keys.importNative(domain, deviceOf(node), await store.get(`si${node._id}`), 'meshcentral-import'); } catch (error) { /* invalid native entries are skipped */ }
                }
            }
        }
    }

    // ---------------- lifecycle ----------------
    async function initVault() {
        if (vault.open({ create: false }) !== 'missing') return vault.status();
        // Create a vault only when no escrowed keys exist anywhere; otherwise
        // a new key would silently orphan them.
        let existing = 0;
        for (const domain of host.domains()) existing += (await store.all(store.TYPES.key, domain)).length;
        if (existing === 0) vault.open({ create: true });
        else log(`The vault key file ${vaultFile} is missing but ${existing} escrowed key record(s) exist. Escrow is disabled until the key file is restored.`);
        return vault.status();
    }

    function start() {
        if (started) return;
        started = true;
        initVault().then((status) => log(`Vault ${status.state}.`)).catch((error) => log(`Vault initialization failed: ${error.message}`));
        // Stored compliance results are re-evaluated once, so a plugin update applies to them.
        const reevaluate = setTimeout(() => {
            for (const domain of host.domains()) reevaluateDomain(domain).catch((error) => log(`Re-evaluation failed in domain "${domain}": ${error.message}`));
        }, 15000);
        if (reevaluate.unref) reevaluate.unref();
        timers.push(reevaluate);
        const first = setTimeout(() => tick().catch(() => {}), 20000);
        const interval = setInterval(() => tick().catch(() => {}), 60000);
        for (const t of [first, interval]) { if (t.unref) t.unref(); timers.push(t); }
    }

    function stop() {
        for (const t of timers) { clearTimeout(t); clearInterval(t); }
        timers.length = 0;
        bridge.shutdown();
        started = false;
    }

    // ---------------- browser API ----------------
    function publicState(state, includeSnapshot) {
        if (!state) return null;
        return {
            nodeid: state.nodeid, collectedAt: state.collectedAt || null, lastAttemptAt: state.lastAttemptAt || null,
            lastError: state.lastError || null, moduleVersion: state.moduleVersion || null, summary: state.summary || null,
            compliance: state.compliance || null, adBackup: includeSnapshot ? { status: normalize.adBackupStatus(state), records: state.adBackup || {} } : undefined, snapshot: includeSnapshot ? state.snapshot || null : undefined
        };
    }

    async function dashboard(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
        const settings = await getSettings(domain);
        const meshFilter = U.isMeshId(command.meshid, domain) ? command.meshid : null;
        const [nodes, states, keyDocs, queue] = await Promise.all([
            store.all('node', domain), store.all(store.TYPES.state, domain).then((list) => list.map(derived)), store.all(store.TYPES.key, domain), store.all(store.TYPES.queue, domain)
        ]);
        const stateBy = new Map(states.map((s) => [s.nodeid, s]));
        const keyCount = new Map();
        for (const k of keyDocs) if (k.status === 'active') keyCount.set(k.nodeid, (keyCount.get(k.nodeid) || 0) + 1);
        const queued = new Map();
        for (const q of queue) queued.set(q.nodeid, (queued.get(q.nodeid) || 0) + 1);
        const now = Date.now();
        const rows = [];
        const existing = new Set(nodes.map((node) => node._id));
        const visibleGroups = new Set();
        for (const node of nodes) {
            if (host.agentPlatform(node) !== 'windows' || !host.nodeRights(user, node.meshid, node._id)) continue;
            visibleGroups.add(node.meshid);
            if (meshFilter && node.meshid !== meshFilter) continue;
            const state = stateBy.get(node._id);
            rows.push({
                nodeid: node._id, name: node.name || node.rname || '', meshid: node.meshid, meshName: host.meshName(node.meshid),
                online: bridge.isOnline(node._id), platform: 'windows', osdesc: U.text(node.osdesc, 120),
                collectedAt: state && state.collectedAt || null, stale: Boolean(state && state.collectedAt && now - state.collectedAt > settings.staleAfterHours * 3600000),
                overall: state && state.compliance ? state.compliance.overall : 'unknown',
                counts: state && state.compliance ? state.compliance.counts : null,
                checks: state && state.compliance ? state.compliance.checks.map((c) => ({ id: c.id, status: c.status })) : [],
                summary: state && state.summary || null, lastError: state && state.lastError || null,
                keys: keyCount.get(node._id) || 0, queued: queued.get(node._id) || 0, ad: normalize.adBackupStatus(state), removed: false
            });
        }
        // Devices removed from MeshCentral keep their last-known state and keys.
        for (const state of states) {
            if (existing.has(state.nodeid) || state.platform === 'other' || !recordVisible(user, state)) continue;
            visibleGroups.add(state.meshid);
            if (meshFilter && state.meshid !== meshFilter) continue;
            rows.push({
                nodeid: state.nodeid, name: state.nodeName || '', meshid: state.meshid, meshName: host.meshName(state.meshid), online: false,
                platform: state.platform || 'windows', collectedAt: state.collectedAt || null, stale: true, overall: 'removed',
                counts: null, checks: [], summary: state.summary || null, lastError: null, keys: keyCount.get(state.nodeid) || 0, queued: 0, ad: null, removed: true
            });
        }
        rows.sort((a, b) => a.name.localeCompare(b.name));
        const meshes = host.meshesOfDomain(domain).filter((m) => visibleGroups.has(m.id) && host.nodeRights(user, m.id, null));
        return { rows, meshes, settings: { refreshIntervalHours: settings.refreshIntervalHours, staleAfterHours: settings.staleAfterHours, autoRemediationEnabled: settings.autoRemediationEnabled }, vault: { state: vault.status().state } };
    }

    async function authorizeDeviceView(user, domain, nodeid) {
        const node = await loadNode(domain, nodeid);
        if (node) return authorizeDevice(user, domain, nodeid, 'can_view', 0);
        const state = await getState(domain, nodeid);
        if (!state || state.platform === 'other' || !recordVisible(user, state)) throw new UserError('Device not found or not accessible.');
        const rights = recordRights(user, state);
        const check = await host.permissions(user, {});
        if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
        return { node: null, rights, check, state };
    }

    async function deviceDetail(user, domain, nodeid) {
        const { node, rights, check, state: removedState } = await authorizeDeviceView(user, domain, nodeid);
        const state = node ? await getState(domain, nodeid) : removedState;
        const meshid = node ? node.meshid : state.meshid;
        const [keyDocs, exceptionDoc, effective, queue] = await Promise.all([
            keys.forNode(domain, nodeid),
            store.getTyped(store.ids.exception(domain, nodeid), store.TYPES.exception, domain),
            policyContext(domain, meshid),
            store.all(store.TYPES.queue, domain)
        ]);
        let history = [];
        if (check('can_view_audit')) history = (await store.all(store.TYPES.audit, domain)).filter((a) => a.nodeid === nodeid).sort((a, b) => b.time - a.time).slice(0, 100);
        const can = {};
        for (const op of Object.keys(ops.CATALOG)) {
            const def = ops.CATALOG[op];
            can[op] = Boolean(node) && check(def.permission) && (!def.rights || hasRights(rights, def.rights));
        }
        can.revealKeys = check('can_view_recovery_keys');
        can.forget = !node && isSiteAdmin(user);
        can.managePolicies = check('can_manage_policies') && (rights === C.RIGHTS.ADMIN || hasRights(rights, 0x1));
        return {
            device: node ? { nodeid, name: node.name || node.rname || '', meshid, meshName: host.meshName(meshid), online: bridge.isOnline(nodeid), platform: host.agentPlatform(node), osdesc: U.text(node.osdesc, 160) }
                : { nodeid, name: state.nodeName || '', meshid, meshName: host.meshName(meshid), online: false, platform: state.platform || 'windows', removed: true },
            state: publicState(state, true),
            keys: keyDocs.map(keys.publicKey).sort((a, b) => (b.firstEscrowedAt || 0) - (a.firstEscrowedAt || 0)),
            exceptions: exceptionDoc && Array.isArray(exceptionDoc.items) ? exceptionDoc.items : [],
            policy: { source: effective.source, policy: effective.policy },
            queue: queue.filter((q) => q.nodeid === nodeid).map((q) => ({ id: q._id, op: q.op, createdAt: q.createdAt, expiresAt: q.expiresAt, createdBy: q.createdBy.name })),
            history: history.map(publicAudit),
            can
        };
    }

    // Takes a device that was deleted from MeshCentral off the list. Recovery
    // keys and audit entries are kept.
    async function forgetDevice(user, domain, nodeid) {
        requireSiteAdmin(user);
        if (!U.isNodeId(nodeid, domain)) throw new UserError('Invalid device.');
        if (await store.get(nodeid)) throw new UserError('This device still exists in MeshCentral. Delete it there first.');
        const state = await getState(domain, nodeid);
        if (!state) throw new UserError('Device not found or not accessible.');
        const kept = (await keys.forNode(domain, nodeid)).length;
        for (const item of await store.all(store.TYPES.queue, domain)) if (item.nodeid === nodeid) await store.remove(item._id);
        if (await store.getTyped(store.ids.exception(domain, nodeid), store.TYPES.exception, domain)) await store.remove(store.ids.exception(domain, nodeid));
        await store.remove(state._id);
        await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: 'device.forget', nodeid, meshid: state.meshid, nodeName: state.nodeName, details: `${kept} recovery key(s) kept.` });
        return { removed: true, keysKept: kept };
    }

    function publicAudit(a) {
        return { id: a._id, time: a.time, user: a.username, action: a.action, label: actionLabel(a.action), outcome: a.outcome, nodeid: a.nodeid, nodeName: a.nodeName, details: readableDetails(a.details) };
    }

    async function startOperation(user, domain, command) {
        const op = U.text(command.op, 64);
        const def = ops.CATALOG[op];
        if (!def) throw new UserError('Unsupported operation.');
        const params = ops.validateParams(op, command.params);
        ops.checkConfirmation(op, command);
        const { node } = await authorizeDevice(user, domain, command.nodeid, def.permission, def.rights);
        const actor = { id: user._id, name: user.name || user._id };
        if (!bridge.isOnline(node._id)) {
            if (def.queue && command.queueIfOffline === true) return { queued: true, item: (await enqueue(domain, node, op, params, actor))._id, message: 'Queued. It runs when the device reconnects.' };
            throw new UserError(def.queue ? 'The device is offline. Choose "Queue" to run this when it reconnects.' : 'The device is offline. This operation needs the device online.', 'offline');
        }
        return runOperation(domain, node, op, params, actor);
    }

    async function startBulk(user, domain, command, push) {
        const op = U.text(command.op, 64);
        const def = ops.CATALOG[op];
        if (!def || !def.bulk) throw new UserError('This operation is not available as a bulk action.');
        const general = await host.permissions(user, {});
        if (!general('can_bulk')) throw new UserError('Permission denied.', 'denied');
        const params = ops.validateParams(op, command.params);
        ops.checkConfirmation(op, command);
        const nodeids = Array.isArray(command.nodeids) ? Array.from(new Set(command.nodeids.filter((id) => U.isNodeId(id, domain)))) : [];
        if (nodeids.length === 0) throw new UserError('Select at least one device.');
        if (nodeids.length > C.LIMITS.maxBulkDevices) throw new UserError(`Select at most ${C.LIMITS.maxBulkDevices} devices.`);
        const actor = { id: user._id, name: user.name || user._id };
        const accepted = [];
        const refused = [];
        for (const nodeid of nodeids) {
            try {
                const { node } = await authorizeDevice(user, domain, nodeid, def.permission, def.rights);
                accepted.push(node);
            } catch (error) { refused.push({ nodeid, error: error.message }); }
        }
        const bulkId = U.randomId(8);
        await audit(domain, { actor, action: `bulk ${op}`, details: `${accepted.length} device(s) accepted, ${refused.length} refused.${describeParams(params) ? ` ${describeParams(params).slice(0, 500)}` : ''}` });
        const limiter = U.createLimiter(8);
        let done = 0;
        for (const node of accepted) {
            limiter(async () => {
                let outcome;
                try {
                    if (!bridge.isOnline(node._id)) {
                        if (def.queue && command.queueIfOffline === true) { await enqueue(domain, node, op, params, actor); outcome = { ok: true, queued: true }; }
                        else outcome = { ok: false, error: 'Offline' };
                    } else {
                        const result = await runOperation(domain, node, op, params, actor);
                        outcome = { ok: true, message: result && result.message };
                    }
                } catch (error) { outcome = { ok: false, error: error.message }; }
                done++;
                push({ event: 'bulkProgress', bulkId, nodeid: node._id, name: node.name || '', done, total: accepted.length, outcome });
            });
        }
        return { bulkId, accepted: accepted.length, refused };
    }

    function revealAllowed(userid) {
        const now = Date.now();
        const list = (revealCounters.get(userid) || []).filter((t) => now - t < 3600000);
        if (list.length >= 30) return false;
        list.push(now);
        revealCounters.set(userid, list);
        return true;
    }

    async function revealKey(user, domain, command) {
        const id = U.text(command.keyId, 200);
        if (!id.startsWith(`${store.TYPES.key}/${domain}/`)) throw new UserError('Invalid key.');
        const doc = await store.getTyped(id, store.TYPES.key, domain);
        if (!doc || !recordVisible(user, doc)) throw new UserError('Key not found or not accessible.');
        const node = await loadNode(domain, doc.nodeid);
        if (node && host.agentPlatform(node) !== 'windows') throw new UserError('Key not found or not accessible.');
        // recordVisible covers device access; keys of deleted device groups are
        // visible to full server administrators only.
        const check = await host.permissions(user, doc.meshid && host.meshExists(doc.meshid) ? { nodeid: doc.nodeid, meshid: doc.meshid } : {});
        const actor = { id: user._id, name: user.name || user._id };
        if (!check('can_view_recovery_keys')) {
            await audit(domain, { actor, action: 'keys.reveal', outcome: 'refused', nodeid: doc.nodeid, meshid: doc.meshid, nodeName: doc.nodeName, details: `Recovery key ${doc.keyId} (${doc.mountPoint})` });
            throw new UserError('Revealing recovery keys requires the "View BitLocker recovery keys" permission.', 'denied');
        }
        if (!revealAllowed(user._id)) {
            await audit(domain, { actor, action: 'keys.reveal', outcome: 'refused', nodeid: doc.nodeid, meshid: doc.meshid, nodeName: doc.nodeName, details: 'Rate limit: more than 30 reveals in one hour.' });
            throw new UserError('Too many recovery keys revealed in the last hour. Try again later.', 'rate-limited');
        }
        const password = keys.reveal(doc);
        await audit(domain, { actor, action: 'keys.reveal', nodeid: doc.nodeid, meshid: doc.meshid, nodeName: doc.nodeName, details: `Recovery key ${doc.keyId} for ${doc.mountPoint || 'drive'} (${doc.status})` });
        return { keyId: doc.keyId, protectorId: doc.protectorId, mountPoint: doc.mountPoint, nodeName: doc.nodeName, password };
    }

    async function searchKeys(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
        const query = U.text(command.query, 64).replace(/[{}]/g, '').toUpperCase();
        const [docs, excluded] = await Promise.all([store.all(store.TYPES.key, domain), nonWindowsNodeIds(domain)]);
        const all = docs.filter((doc) => !excluded.has(doc.nodeid) && recordVisible(user, doc));
        const matches = query ? all.filter((doc) => (doc.protectorId || '').toUpperCase().includes(query) || (doc.nodeName || '').toUpperCase().includes(query)) : all;
        return { keys: matches.slice(0, 500).map(keys.publicKey).map((k) => { delete k.history; return k; }), total: matches.length };
    }

    // ---------------- policies & exceptions ----------------
    async function listPolicies(user, domain) {
        const check = await host.permissions(user, {});
        if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
        const docs = await store.all(store.TYPES.policy, domain);
        const globalDoc = docs.find((d) => d._id === store.ids.globalPolicy(domain));
        const meshes = host.meshesOfDomain(domain).filter((m) => host.nodeRights(user, m.id, null));
        const groups = meshes.map((m) => {
            const doc = docs.find((d) => d._id === store.ids.meshPolicy(domain, m.id));
            const rights = host.nodeRights(user, m.id, null);
            return { meshid: m.id, name: m.name, policy: doc ? policyLib.validatePolicy(doc.policy) : null, updatedAt: doc ? doc.updatedAt : null, updatedBy: doc ? doc.updatedBy : null, canEdit: check('can_manage_policies') && (rights === C.RIGHTS.ADMIN || hasRights(rights, 0x1)) };
        });
        return {
            global: { policy: globalDoc ? policyLib.validatePolicy(globalDoc.policy) : policyLib.defaultPolicy(), configured: Boolean(globalDoc), updatedAt: globalDoc ? globalDoc.updatedAt : null, updatedBy: globalDoc ? globalDoc.updatedBy : null, canEdit: check('can_manage_policies') && isSiteAdmin(user) },
            groups,
            defaults: policyLib.defaultPolicy()
        };
    }

    async function savePolicy(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_manage_policies')) throw new UserError('Permission denied.', 'denied');
        const actor = { id: user._id, name: user.name || user._id };
        let id;
        let meshid = null;
        if (command.scope === 'global') {
            if (!isSiteAdmin(user)) throw new UserError('Only full server administrators can change the global policy.', 'denied');
            id = store.ids.globalPolicy(domain);
        } else if (command.scope === 'group' && U.isMeshId(command.meshid, domain)) {
            const rights = host.nodeRights(user, command.meshid, null);
            if (!(rights === C.RIGHTS.ADMIN || hasRights(rights, 0x1))) throw new UserError('Changing a device-group policy requires rights to edit that device group.', 'denied');
            id = store.ids.meshPolicy(domain, command.meshid);
            meshid = command.meshid;
        } else throw new UserError('Invalid policy scope.');
        if (command.remove === true) {
            if (command.scope === 'global') throw new UserError('The global policy cannot be removed.');
            await store.remove(id);
            await audit(domain, { actor, action: 'policy.remove', meshid, details: `Device-group policy removed for ${host.meshName(meshid)}; the global policy applies.` });
        } else {
            const policy = policyLib.validatePolicy(command.policy);
            const enablingAuto = policy.remediation.mode === 'automatic' && Object.values(policy.remediation.actions).some(Boolean);
            await store.set({ _id: id, type: store.TYPES.policy, domain, meshid, policy, updatedAt: Date.now(), updatedBy: actor.name });
            await audit(domain, { actor, action: 'policy.save', meshid, details: `${command.scope === 'global' ? 'Global' : `Group ${host.meshName(meshid)}`} policy saved${enablingAuto ? ' with automatic remediation' : ''}.` });
        }
        const count = await reevaluateDomain(domain, meshid ? (s) => s.meshid === meshid : null);
        return { reevaluated: count };
    }

    async function saveException(user, domain, command) {
        const { node, rights, check } = await authorizeDevice(user, domain, command.nodeid, 'can_manage_policies', 0);
        if (!(rights === C.RIGHTS.ADMIN || hasRights(rights, 0x1))) throw new UserError('Adding exceptions requires edit rights on the device group.', 'denied');
        void check;
        const checkId = U.text(command.check, 60);
        if (checkId !== '*' && !C.CHECKS.some((c) => c.id === checkId)) throw new UserError('Unknown compliance check.');
        const id = store.ids.exception(domain, node._id);
        const doc = (await store.getTyped(id, store.TYPES.exception, domain)) || { _id: id, type: store.TYPES.exception, domain, nodeid: node._id, items: [] };
        doc.meshid = node.meshid;
        const actor = { id: user._id, name: user.name || user._id };
        doc.items = doc.items.filter((item) => item.check !== checkId);
        if (command.remove !== true) {
            let expiresAt = null;
            if (command.expiresAt) {
                const t = Date.parse(command.expiresAt);
                if (!Number.isFinite(t) || t < Date.now()) throw new UserError('The expiry date must be in the future.');
                expiresAt = new Date(t).toISOString();
            }
            doc.items.push({ check: checkId, expiresAt, createdBy: actor.name, createdAt: Date.now() });
        }
        await store.set(doc);
        await audit(domain, { actor, action: command.remove === true ? 'exception.remove' : 'exception.save', nodeid: node._id, meshid: node.meshid, nodeName: node.name, details: `Check ${checkId}` });
        await reevaluateDomain(domain, (s) => s.nodeid === node._id);
        return { exceptions: doc.items };
    }

    // ---------------- audit & reports ----------------
    async function auditList(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_view_audit')) throw new UserError('Permission denied.', 'denied');
        const since = Number(command.since) || 0;
        const query = U.text(command.query, 100).toLowerCase();
        const [docs, excluded] = await Promise.all([store.all(store.TYPES.audit, domain), nonWindowsNodeIds(domain)]);
        const entries = docs
            .filter((a) => a.time >= since)
            .filter((a) => !excluded.has(a.nodeid))
            .filter((a) => a.nodeid || a.meshid ? recordVisible(user, a) : isSiteAdmin(user))
            .filter((a) => !query || `${a.action} ${actionLabel(a.action)} ${a.username} ${a.nodeName || ''} ${a.details || ''}`.toLowerCase().includes(query))
            .sort((a, b) => b.time - a.time);
        return { entries: entries.slice(0, 1000).map(publicAudit), total: entries.length };
    }

    async function report(user, domain, command) {
        const kind = command.kind;
        if (kind === 'compliance') {
            const data = await dashboard(user, domain, { meshid: command.meshid });
            const header = ['Device', 'Device group', 'Online', 'Overall', 'Last collected'].concat(C.CHECKS.map((c) => c.title));
            const rows = data.rows.map((r) => {
                const map = new Map(r.checks.map((c) => [c.id, c.status]));
                return [r.name, r.meshName, r.online ? 'yes' : 'no', r.overall, r.collectedAt ? new Date(r.collectedAt).toISOString() : ''].concat(C.CHECKS.map((c) => map.get(c.id) || ''));
            });
            return { filename: `endpoint-security-compliance-${new Date().toISOString().slice(0, 10)}.csv`, csv: U.toCsv(header, rows) };
        }
        if (kind === 'audit') {
            const data = await auditList(user, domain, { since: command.since });
            return { filename: `endpoint-security-audit-${new Date().toISOString().slice(0, 10)}.csv`, csv: U.toCsv(['Time (UTC)', 'User', 'Action', 'Outcome', 'Device', 'Details'], data.entries.map((e) => [new Date(e.time).toISOString(), e.user, e.label, e.outcome, e.nodeName || '', e.details || ''])) };
        }
        if (kind === 'keys') {
            const data = await searchKeys(user, domain, { query: '' });
            return { filename: `endpoint-security-recovery-key-inventory-${new Date().toISOString().slice(0, 10)}.csv`, csv: U.toCsv(['Device', 'Drive', 'Key ID', 'Protector ID', 'Status', 'Source', 'Escrowed (UTC)', 'Device verified (UTC)', 'Last seen on device (UTC)'], data.keys.map((k) => [k.nodeName, k.mountPoint, k.keyId, k.protectorId, k.status, k.source, k.firstEscrowedAt ? new Date(k.firstEscrowedAt).toISOString() : '', k.deviceVerifiedAt ? new Date(k.deviceVerifiedAt).toISOString() : '', k.lastSeenOnDeviceAt ? new Date(k.lastSeenOnDeviceAt).toISOString() : ''])) };
        }
        throw new UserError('Unknown report.');
    }

    // ---------------- settings & vault ----------------
    function requireSiteAdmin(user) { if (!isSiteAdmin(user)) throw new UserError('Full server administrator rights are required.', 'denied'); }

    async function saveSettings(user, domain, command) {
        requireSiteAdmin(user);
        const settings = validateSettings(command.settings);
        const before = await getSettings(domain);
        if (settings.auditRetentionDays < before.auditRetentionDays) await pruneAudit(domain, settings.auditRetentionDays);
        await store.set({ _id: store.ids.settings(domain), type: store.TYPES.settings, domain, settings, updatedAt: Date.now(), updatedBy: user.name || user._id });
        settingsCache.delete(domain);
        await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: 'settings.save', details: describeParams(Object.fromEntries(Object.keys(settings).filter((key) => before[key] !== settings[key]).map((key) => [key, settings[key]]))) || 'No changes.', always: before.auditEnabled !== settings.auditEnabled });
        return { settings };
    }

    async function vaultRotate(user, domain) {
        requireSiteAdmin(user);
        if (domain !== '') throw new UserError('The vault is shared by all domains. Rotate it from the default domain.', 'denied');
        maintenanceActive = true;
        try {
            const kid = vault.rotate();
            let count = 0;
            for (const d of host.domains()) count += await keys.reencryptDomain(d);
            await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: 'vault.rotate', details: `New vault key ${kid}; ${count} record(s) re-encrypted. Old keys remain in the key file until retired.` });
            return { activeKid: kid, reencrypted: count };
        } finally { maintenanceActive = false; }
    }

    // ---------------- backup & restore ----------------
    async function backupExport(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_backup')) throw new UserError('Permission denied.', 'denied');
        requireSiteAdmin(user);
        const types = [store.TYPES.settings, store.TYPES.policy, store.TYPES.exception, store.TYPES.key, store.TYPES.state];
        if (command.includeAudit === true) types.push(store.TYPES.audit);
        const records = [];
        let skippedRecords = 0;
        // Export only records restore accepts, so a backup is always restorable.
        for (const type of types) for (const doc of await store.all(type, domain)) {
            if (typeof doc._id === 'string' && doc._id.startsWith(`${type}/${domain}/`) && doc._id.length > `${type}/${domain}/`.length) records.push(doc);
            else skippedRecords++;
        }
        const backup = {
            format: BACKUP_FORMAT, version: 1, exportedAt: new Date().toISOString(), domain, pluginVersion: options.version || '',
            vaultKeyIds: vault.status().keyIds, records, checksum: null, wrappedVault: null
        };
        if (command.includeVaultKey === true) backup.wrappedVault = vault.exportWrapped(command.passphrase);
        backup.checksum = U.sha256Hex(JSON.stringify(backup.records));
        await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: 'backup.export', details: `${records.length} record(s)${backup.wrappedVault ? ', vault key included (passphrase protected)' : ', vault key not included'}${skippedRecords ? `, ${skippedRecords} malformed record(s) skipped` : ''}.` });
        return { skippedRecords, filename: `endpoint-security-backup-${new Date().toISOString().slice(0, 10)}.json`, backup };
    }

    async function backupRestore(user, domain, command) {
        const check = await host.permissions(user, {});
        if (!check('can_backup')) throw new UserError('Permission denied.', 'denied');
        requireSiteAdmin(user);
        if (command.confirmText !== 'RESTORE ENDPOINT SECURITY') throw new UserError('Type RESTORE ENDPOINT SECURITY to confirm.', 'confirm-required');
        const backup = command.backup;
        if (!U.isPlainObject(backup) || backup.format !== BACKUP_FORMAT || backup.version !== 1 || !Array.isArray(backup.records)) throw new UserError('This is not an Endpoint Security backup.');
        if (backup.domain !== domain) throw new UserError('This backup belongs to a different MeshCentral domain.');
        if (U.sha256Hex(JSON.stringify(backup.records)) !== backup.checksum) throw new UserError('The backup checksum does not match. The file is damaged or was modified.');
        const allowed = new Set([store.TYPES.settings, store.TYPES.policy, store.TYPES.exception, store.TYPES.key, store.TYPES.state, store.TYPES.audit]);
        for (const record of backup.records) {
            if (!U.isPlainObject(record) || !allowed.has(record.type) || record.domain !== domain || typeof record._id !== 'string' || !record._id.startsWith(`${record.type}/${domain}/`)) {
                throw new UserError(`The backup contains a record that is not allowed (${U.text(record && record._id, 80) || 'no id'}). Nothing was restored.`);
            }
        }
        maintenanceActive = true;
        try {
            if (backup.wrappedVault) {
                const imported = Vault.unwrap(backup.wrappedVault, command.passphrase);
                vault.importKeys(imported);
            }
            let restored = 0;
            let skipped = 0;
            let undecryptable = 0;
            for (const record of backup.records) {
                const existing = await store.get(record._id);
                if (record.type === store.TYPES.key) {
                    try { keys.reveal(record); } catch (error) { undecryptable++; }
                    if (existing) { skipped++; continue; } // never overwrite a live key record
                } else if (existing && (record.type === store.TYPES.audit || record.type === store.TYPES.state)) { skipped++; continue; }
                await store.set(record);
                restored++;
            }
            settingsCache.delete(domain);
            await reevaluateDomain(domain);
            await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: 'backup.restore', details: `${restored} record(s) restored, ${skipped} kept (already present), ${undecryptable} key record(s) cannot be decrypted with the current vault.` });
            return { restored, skipped, undecryptable };
        } finally { maintenanceActive = false; }
    }

    // ---------------- dispatcher ----------------
    async function bootstrap(user, domain) {
        const check = await host.permissions(user, {});
        if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
        return {
            user: { id: user._id, name: user.name || user._id, siteAdmin: isSiteAdmin(user) },
            permissions: check('_ALL_'),
            catalog: ops.catalogForBrowser(),
            checks: C.CHECKS,
            asrRules: C.ASR_RULES,
            defenderPreferences: C.DEFENDER_PREFERENCES,
            enableMethods: C.ENABLE_METHODS,
            remediationActions: policyLib.REMEDIATION_ACTIONS,
            settings: isSiteAdmin(user) ? await getSettings(domain) : null,
            auditEnabled: (await getSettings(domain)).auditEnabled,
            vault: isSiteAdmin(user) ? Object.assign(vault.status(), { file: vaultFile }) : { state: vault.status().state },
            version: options.version || ''
        };
    }

    async function handleBrowser(command, session, push) {
        const user = session.user;
        const domain = session.domain.id;
        if (!user || user.domain !== domain) throw new UserError('Invalid session.');
        switch (U.text(command.pluginaction, 64)) {
            case 'bootstrap': return bootstrap(user, domain);
            case 'dashboard': return dashboard(user, domain, command);
            case 'watch': {
                // Live updates for an open page; the page renews this every few minutes while visible.
                const check = await host.permissions(user, {});
                if (!check('can_view')) throw new UserError('Permission denied.', 'denied');
                if (typeof push === 'function') watchers.set(session, { push, domain, user, until: Date.now() + WATCH_MS });
                if (watchers.size > 500) watchers.delete(watchers.keys().next().value);
                return { ok: true };
            }
            case 'device': return deviceDetail(user, domain, command.nodeid);
            case 'device.forget': return forgetDevice(user, domain, command.nodeid);
            case 'operation': return startOperation(user, domain, command);
            case 'bulk': return startBulk(user, domain, command, push);
            case 'keys.reveal': return revealKey(user, domain, command);
            case 'keys.search': return searchKeys(user, domain, command);
            case 'policies': return listPolicies(user, domain);
            case 'policy.save': return savePolicy(user, domain, command);
            case 'exception.save': return saveException(user, domain, command);
            case 'queue.cancel': {
                const id = U.text(command.id, 200);
                const item = await store.getTyped(id, store.TYPES.queue, domain);
                if (!item) throw new UserError('Queued operation not found.');
                const def = ops.CATALOG[item.op];
                await authorizeDevice(user, domain, item.nodeid, def ? def.permission : 'can_refresh', def ? def.rights : 0);
                await store.remove(id);
                await audit(domain, { actor: { id: user._id, name: user.name || user._id }, action: `${item.op} cancelled`, nodeid: item.nodeid, meshid: item.meshid, nodeName: item.nodeName });
                return { cancelled: true };
            }
            case 'audit': return auditList(user, domain, command);
            case 'report': return report(user, domain, command);
            case 'settings.save': return saveSettings(user, domain, command);
            case 'vault.rotate': return vaultRotate(user, domain);
            case 'backup.export': return backupExport(user, domain, command);
            case 'backup.restore': return backupRestore(user, domain, command);
            default: throw new UserError('Unsupported action.');
        }
    }

    function handleAgent(command, agentNodeId) {
        return bridge.handleAgentMessage(command, agentNodeId);
    }

    return {
        start, stop, handleBrowser, handleAgent, initVault, tick, daily, authorizeDeviceView,
        // Exposed for tests and diagnostics.
        _internal: { store, vault, keys, bridge, runOperation, collectInner, ensureVerifiedRecovery, enableReadiness, getSettings, processQueue, evaluateState }
    };
}

module.exports = { createService, createHost, agentPlatform, AgentError, BACKUP_FORMAT };
