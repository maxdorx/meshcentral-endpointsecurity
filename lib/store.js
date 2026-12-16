'use strict';

// Persistence through MeshCentral's own database API, so every backend
// MeshCentral supports (NeDB, MongoDB, MariaDB/MySQL, PostgreSQL, SQLite,
// AceBase) works without a separate plugin database. Every document carries
// `type` and `domain` because the SQL backends index on those columns.

const { nodeKey, randomId } = require('./util');

const TYPES = Object.freeze({
    state: 'esstate',
    key: 'eskey',
    policy: 'espolicy',
    exception: 'esexception',
    audit: 'esaudit',
    settings: 'essettings',
    queue: 'esqueue'
});

const OWN_TYPES = new Set(Object.values(TYPES));

// MeshCentral deletes every document whose top-level `meshid` is not an
// existing device group: at each startup (db.cleanup: NeDB/MongoDB match
// even meshid:null; SQL matches the `extra` column) and when a group is
// deleted (RemoveMeshDocuments). On SQL backends `extra` is filled from
// `meshid`, else `email`, else `nodeid`. Plugin documents must survive group
// and device deletion (recovery keys!), so they are persisted with renamed
// fields and mapped back on read. MeshCentral's own documents pass through.
const RENAMED = Object.freeze({ meshid: 'esMeshId', nodeid: 'esNodeId', email: 'esEmail' });

function toStorage(doc) {
    if (!doc || !OWN_TYPES.has(doc.type)) return doc;
    const out = Object.assign({}, doc);
    for (const field of Object.keys(RENAMED)) {
        if (Object.prototype.hasOwnProperty.call(out, field)) {
            out[RENAMED[field]] = out[field];
            delete out[field];
        }
    }
    return out;
}

function fromStorage(doc) {
    if (!doc || !OWN_TYPES.has(doc.type)) return doc;
    for (const field of Object.keys(RENAMED)) {
        if (Object.prototype.hasOwnProperty.call(doc, RENAMED[field])) {
            doc[field] = doc[RENAMED[field]];
            delete doc[RENAMED[field]];
        }
    }
    return doc;
}

function createStore(db) {
    function get(id) {
        return new Promise((resolve, reject) => {
            db.Get(id, (error, docs) => {
                if (error) return reject(error);
                resolve(Array.isArray(docs) && docs.length > 0 ? fromStorage(docs[0]) : null);
            });
        });
    }

    function all(type, domain) {
        return new Promise((resolve, reject) => {
            db.GetAllTypeNoTypeField(type, domain, (error, docs) => {
                if (error) return reject(error);
                // GetAllTypeNoTypeField projects `type` away. Restore it so a
                // document read here can be written back safely.
                resolve(Array.isArray(docs) ? docs.map((doc) => {
                    if (doc && typeof doc === 'object' && !doc.type) doc.type = type;
                    return fromStorage(doc);
                }) : []);
            });
        });
    }

    function set(doc) {
        if (!doc || typeof doc._id !== 'string' || typeof doc.type !== 'string' || typeof doc.domain !== 'string') {
            return Promise.reject(new Error('Refusing to store a document without _id, type and domain.'));
        }
        return new Promise((resolve, reject) => {
            db.Set(toStorage(doc), (error) => error ? reject(error) : resolve(doc));
        });
    }

    function remove(id) {
        return new Promise((resolve, reject) => {
            if (typeof db.Remove !== 'function') return resolve();
            db.Remove(id, (error) => error ? reject(error) : resolve());
        });
    }

    // Typed get: returns null unless the stored document has the expected
    // type and domain. Protects against id confusion across record kinds.
    async function getTyped(id, type, domain) {
        const doc = await get(id);
        if (!doc || doc.type !== type || doc.domain !== domain) return null;
        return doc;
    }

    const ids = {
        state: (domain, nodeid) => `${TYPES.state}/${domain}/${nodeKey(nodeid)}`,
        key: (domain, digest) => `${TYPES.key}/${domain}/${digest}`,
        globalPolicy: (domain) => `${TYPES.policy}/${domain}/global`,
        meshPolicy: (domain, meshid) => `${TYPES.policy}/${domain}/mesh-${nodeKey(meshid)}`,
        exception: (domain, nodeid) => `${TYPES.exception}/${domain}/${nodeKey(nodeid)}`,
        audit: (domain) => `${TYPES.audit}/${domain}/${Date.now().toString(36)}-${randomId(6)}`,
        settings: (domain) => `${TYPES.settings}/${domain}/settings`,
        queue: (domain) => `${TYPES.queue}/${domain}/${Date.now().toString(36)}-${randomId(6)}`
    };

    return { get, all, set, remove, getTyped, ids, TYPES };
}

module.exports = { createStore, TYPES, toStorage, fromStorage, RENAMED };
