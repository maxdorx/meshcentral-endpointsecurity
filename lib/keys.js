'use strict';

// Recovery key escrow records.
//
// One record per (device, protector). Records are never deleted by normal
// operation: when a protector is rotated or disappears from the device the
// record is marked superseded/removed and kept, so keys stay available for
// lost, offline and deleted devices.
//
// "Escrow verified" means the stored record was written, read back from the
// database, decrypted, and matched the value the device reported.
// "Device verified" means the device itself confirmed, during an operation,
// that the protector with that id has exactly the stored password (compared
// by SHA-256), proving end to end that the escrowed copy unlocks the volume.

const crypto = require('crypto');
const { normalizeRecoveryPassword, normalizeProtectorId } = require('./recoverykey');
const { UserError, text } = require('./util');

const MAX_HISTORY = 50;

function keyDigest(nodeid, protectorId) {
    return crypto.createHash('sha256').update(`${nodeid}\n${protectorId}`).digest('hex').slice(0, 40);
}

function aadFor(doc) { return `${doc._id}|${doc.nodeid}|${doc.protectorId}`; }

function pushHistory(doc, event, by, details) {
    doc.history = Array.isArray(doc.history) ? doc.history : [];
    doc.history.push({ at: Date.now(), event, by: by || 'system', details: details || '' });
    if (doc.history.length > MAX_HISTORY) doc.history = doc.history.slice(-MAX_HISTORY);
}

function createKeyStore(store, vault) {
    async function forNode(domain, nodeid) {
        return (await store.all(store.TYPES.key, domain)).filter((doc) => doc.nodeid === nodeid);
    }

    // Store (or refresh) one recovery password and verify the round trip.
    async function escrow(domain, device, item, source, actor) {
        vault.assertOpen();
        const protectorId = normalizeProtectorId(item.protectorId);
        const password = normalizeRecoveryPassword(item.password);
        if (!protectorId) throw new UserError('The device reported an invalid protector identifier.');
        if (!password) throw new UserError(`The recovery password for protector ${protectorId} failed validation and was not escrowed.`);
        const id = store.ids.key(domain, keyDigest(device.nodeid, protectorId));
        const fingerprint = vault.fingerprint(password);
        const now = Date.now();
        let doc = await store.getTyped(id, store.TYPES.key, domain);
        let created = false;
        if (!doc) {
            created = true;
            doc = {
                _id: id, type: store.TYPES.key, domain, nodeid: device.nodeid, protectorId,
                firstEscrowedAt: now, status: 'active', source, history: []
            };
            pushHistory(doc, 'escrowed', actor, `Source: ${source}`);
        } else if (doc.fingerprint && doc.fingerprint !== fingerprint) {
            // A protector id never changes its password; keep the old value.
            doc.replaced = Array.isArray(doc.replaced) ? doc.replaced.slice(-4) : [];
            doc.replaced.push({ at: now, envelope: doc.envelope, fingerprint: doc.fingerprint });
            pushHistory(doc, 'value-changed', actor, 'The device reported a different password for this protector; the previous value is retained.');
        }
        doc.meshid = device.meshid || doc.meshid || '';
        doc.nodeName = text(device.name, 128) || doc.nodeName || '';
        doc.mountPoint = text(item.mountPoint, 80) || doc.mountPoint || '';
        doc.volumeId = text(item.deviceId, 120) || doc.volumeId || '';
        doc.persistentVolumeId = text(item.persistentVolumeId, 120) || doc.persistentVolumeId || '';
        doc.volumeType = item.volumeType === 0 ? 'OperatingSystem' : item.volumeType === 1 ? 'FixedData' : item.volumeType === 2 ? 'Removable' : (doc.volumeType || 'Unknown');
        doc.keyId = protectorId.slice(1, 9);
        if (source === 'agent') { doc.lastSeenOnDeviceAt = now; if (doc.status === 'removed') { doc.status = 'active'; pushHistory(doc, 'reappeared', actor); } }
        if (!doc.fingerprint || doc.fingerprint !== fingerprint || vault.needsReencrypt(doc.envelope)) {
            doc.envelope = vault.encrypt(password, aadFor(doc));
            doc.fingerprint = fingerprint;
        }
        doc.updatedAt = now;
        await store.set(doc);
        // Read back and decrypt before declaring the key escrowed.
        const stored = await store.getTyped(id, store.TYPES.key, domain);
        if (!stored || vault.decrypt(stored.envelope, aadFor(stored)) !== password) {
            throw new UserError(`Escrow verification failed for protector ${protectorId}; the key could not be read back intact.`, 'escrow-failed');
        }
        stored.escrowVerifiedAt = Date.now();
        if (created && source !== 'agent') stored.status = 'active';
        await store.set(stored);
        return { doc: stored, created };
    }

    function reveal(doc) {
        return vault.decrypt(doc.envelope, aadFor(doc));
    }

    function sha256Of(doc) {
        return crypto.createHash('sha256').update(reveal(doc), 'ascii').digest('hex');
    }

    async function markDeviceVerified(doc, actor) {
        doc.deviceVerifiedAt = Date.now();
        pushHistory(doc, 'device-verified', actor);
        await store.set(doc);
    }

    async function markSuperseded(doc, actor, reason) {
        doc.status = 'superseded';
        doc.supersededAt = Date.now();
        pushHistory(doc, 'superseded', actor, reason || 'Rotated');
        await store.set(doc);
    }

    // Reconcile records with the protectors a device reported. Only volumes
    // whose protector list was read successfully are reconciled.
    async function reconcile(domain, device, volumes, actor) {
        const docs = await forNode(domain, device.nodeid);
        const now = Date.now();
        const present = new Map();
        const readable = new Set();
        for (const v of volumes || []) {
            if (v.protectorError) continue;
            readable.add(v.deviceId);
            for (const p of v.protectors || []) if (p.type === 'RecoveryPassword') present.set(p.id, v);
        }
        for (const doc of docs) {
            const volume = present.get(doc.protectorId);
            let changed = false;
            if (volume) {
                doc.lastSeenOnDeviceAt = now;
                if (doc.status === 'removed') { doc.status = 'active'; pushHistory(doc, 'reappeared', actor); }
                if (volume.mountPoint && doc.mountPoint !== volume.mountPoint) doc.mountPoint = volume.mountPoint;
                changed = true;
            } else if (doc.status === 'active' && doc.volumeId && readable.has(doc.volumeId)) {
                doc.status = 'removed';
                doc.removedAt = now;
                pushHistory(doc, 'removed-from-device', actor, 'The protector is no longer present on the volume. The key is retained.');
                changed = true;
            }
            if (device.meshid && doc.meshid !== device.meshid) { doc.meshid = device.meshid; changed = true; }
            if (device.name && doc.nodeName !== device.name) { doc.nodeName = text(device.name, 128); changed = true; }
            if (changed) await store.set(doc);
        }
    }

    // Import keys MeshCentral itself collected into the node's sysinfo
    // document (MeshCentral 1.3+ stores them in plaintext under
    // hardware.windows.bitlocker). Existing records are left unchanged.
    async function importNative(domain, device, sysinfo, actor) {
        const windows = sysinfo && sysinfo.hardware && sysinfo.hardware.windows;
        if (!windows) return 0;
        const found = new Map();
        if (windows.bitlocker && typeof windows.bitlocker === 'object') {
            for (const id of Object.keys(windows.bitlocker)) {
                const entry = windows.bitlocker[id];
                if (entry && typeof entry.rp === 'string') found.set(id, { protectorId: id, password: entry.rp });
            }
        }
        if (windows.volumes && typeof windows.volumes === 'object') {
            for (const letter of Object.keys(windows.volumes)) {
                const v = windows.volumes[letter];
                if (!v || !v.identifier) continue;
                const entry = found.get(v.identifier) || (typeof v.recoveryPassword === 'string' ? { protectorId: v.identifier, password: v.recoveryPassword } : null);
                if (entry) { entry.mountPoint = `${letter.replace(/:$/, '')}:`; found.set(v.identifier, entry); }
            }
        }
        let imported = 0;
        const existing = new Set((await forNode(domain, device.nodeid)).map((doc) => doc.protectorId));
        for (const entry of found.values()) {
            const protectorId = normalizeProtectorId(entry.protectorId);
            if (!protectorId || existing.has(protectorId) || !normalizeRecoveryPassword(entry.password)) continue;
            await escrow(domain, device, entry, 'meshcentral', actor);
            imported++;
        }
        return imported;
    }

    function index(docs) {
        const map = new Map();
        for (const doc of docs) map.set(doc.protectorId, { escrowVerified: Boolean(doc.escrowVerifiedAt) && Boolean(doc.envelope), status: doc.status, deviceVerifiedAt: doc.deviceVerifiedAt || null });
        return map;
    }

    function publicKey(doc) {
        return {
            id: doc._id, nodeid: doc.nodeid, nodeName: doc.nodeName || '', meshid: doc.meshid || '',
            protectorId: doc.protectorId, keyId: doc.keyId || (doc.protectorId || '').slice(1, 9),
            mountPoint: doc.mountPoint || '', volumeType: doc.volumeType || 'Unknown', volumeId: doc.volumeId || '',
            status: doc.status, source: doc.source, firstEscrowedAt: doc.firstEscrowedAt || null,
            escrowVerifiedAt: doc.escrowVerifiedAt || null, deviceVerifiedAt: doc.deviceVerifiedAt || null,
            lastSeenOnDeviceAt: doc.lastSeenOnDeviceAt || null, supersededAt: doc.supersededAt || null, removedAt: doc.removedAt || null,
            vaultKeyId: doc.envelope ? doc.envelope.kid : null, history: (doc.history || []).slice(-20)
        };
    }

    // Re-encrypt all records of a domain under the active vault key.
    async function reencryptDomain(domain) {
        let count = 0;
        for (const doc of await store.all(store.TYPES.key, domain)) {
            if (!vault.needsReencrypt(doc.envelope)) continue;
            const value = reveal(doc);
            doc.envelope = vault.encrypt(value, aadFor(doc));
            if (Array.isArray(doc.replaced)) doc.replaced = doc.replaced.map((r) => { try { return Object.assign({}, r, { envelope: vault.encrypt(vault.decrypt(r.envelope, aadFor(doc)), aadFor(doc)) }); } catch (error) { return r; } });
            await store.set(doc);
            count++;
        }
        return count;
    }

    return { forNode, escrow, reveal, sha256Of, markDeviceVerified, markSuperseded, reconcile, importNative, index, publicKey, reencryptDomain, aadFor };
}

module.exports = { createKeyStore, keyDigest };
