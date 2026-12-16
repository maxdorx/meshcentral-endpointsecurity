'use strict';

// Recovery key vault.
//
// Secrets are encrypted with AES-256-GCM. The key material lives in a key
// file outside the MeshCentral database (default:
// meshcentral-data/endpointsecurity/vault-keys.json, mode 0600), so a copy of
// the database alone does not reveal recovery passwords. Every ciphertext is
// bound to its record through additional authenticated data (AAD), so an
// encrypted value cannot be moved to another device's record.
//
// The key file is never overwritten or regenerated once it exists. Losing it
// means losing access to every escrowed key, so operators must back it up
// separately (the backup feature can export it wrapped with a passphrase).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const FILE_FORMAT = 'meshcentral-endpointsecurity-vault';
const WRAP_FORMAT = 'meshcentral-endpointsecurity-vault-export';
const ENVELOPE_VERSION = 1;
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

function b64(buffer) { return Buffer.from(buffer).toString('base64'); }
function unb64(value, expectedLength) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error('Invalid key material encoding.');
    const buffer = Buffer.from(value, 'base64');
    if (expectedLength && buffer.length !== expectedLength) throw new Error('Invalid key material length.');
    return buffer;
}

function newKid() { return 'k' + Date.now().toString(36) + crypto.randomBytes(4).toString('hex'); }

function validateFile(data) {
    if (!data || data.format !== FILE_FORMAT || data.version !== 1) throw new Error('Vault key file has an unknown format.');
    if (!data.keys || typeof data.keys !== 'object' || !data.keys[data.activeKid]) throw new Error('Vault key file has no active key.');
    for (const kid of Object.keys(data.keys)) {
        if (!/^[A-Za-z0-9]{1,40}$/.test(kid)) throw new Error('Vault key file contains an invalid key id.');
        unb64(data.keys[kid].key, 32);
    }
    unb64(data.fingerprintKey, 32);
    return data;
}

function writeAtomic(file, data) {
    const dir = path.dirname(file);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = path.join(dir, '.' + path.basename(file) + '.' + process.pid + '.' + crypto.randomBytes(4).toString('hex'));
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600, flag: 'wx' });
    try { fs.chmodSync(tmp, 0o600); } catch (error) { /* Windows has no POSIX modes. */ }
    fs.renameSync(tmp, file);
}

class Vault {
    constructor(file) {
        this.file = file;
        this.data = null;
        this.state = 'closed';
        this.error = null;
    }

    // Open the key file. create:true creates a new file only when none exists.
    open(options) {
        const create = Boolean(options && options.create);
        try {
            if (fs.existsSync(this.file)) {
                this.data = validateFile(JSON.parse(fs.readFileSync(this.file, 'utf8')));
                this.state = 'open';
            } else if (create) {
                const kid = newKid();
                const data = {
                    format: FILE_FORMAT, version: 1, createdAt: new Date().toISOString(), activeKid: kid,
                    fingerprintKey: b64(crypto.randomBytes(32)),
                    keys: { [kid]: { key: b64(crypto.randomBytes(32)), createdAt: new Date().toISOString() } }
                };
                writeAtomic(this.file, data);
                this.data = data;
                this.state = 'open';
            } else {
                this.state = 'missing';
            }
            this.error = null;
        } catch (error) {
            this.state = 'error';
            this.error = error.message;
            this.data = null;
        }
        return this.state;
    }

    isOpen() { return this.state === 'open' && this.data !== null; }

    assertOpen() {
        if (!this.isOpen()) {
            const reason = this.state === 'missing'
                ? 'The recovery key vault key file is missing. Restore it before escrowing or revealing recovery keys.'
                : 'The recovery key vault is unavailable' + (this.error ? ': ' + this.error : '.');
            const error = new Error(reason);
            error.userError = true;
            throw error;
        }
    }

    status() {
        return {
            state: this.state,
            error: this.error,
            file: this.file,
            activeKid: this.isOpen() ? this.data.activeKid : null,
            keyIds: this.isOpen() ? Object.keys(this.data.keys) : []
        };
    }

    encrypt(plaintext, aad) {
        this.assertOpen();
        const kid = this.data.activeKid;
        const key = unb64(this.data.keys[kid].key, 32);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        cipher.setAAD(Buffer.from(String(aad), 'utf8'));
        const ct = Buffer.concat([cipher.update(Buffer.from(String(plaintext), 'utf8')), cipher.final()]);
        return { v: ENVELOPE_VERSION, alg: 'A256GCM', kid, iv: b64(iv), tag: b64(cipher.getAuthTag()), ct: b64(ct) };
    }

    decrypt(envelope, aad) {
        this.assertOpen();
        if (!envelope || envelope.v !== ENVELOPE_VERSION || envelope.alg !== 'A256GCM') throw new Error('Unsupported recovery key envelope.');
        const entry = this.data.keys[envelope.kid];
        if (!entry) {
            const error = new Error('This recovery key was encrypted with a vault key that is not present (' + envelope.kid + ').');
            error.userError = true;
            throw error;
        }
        const decipher = crypto.createDecipheriv('aes-256-gcm', unb64(entry.key, 32), unb64(envelope.iv, 12));
        decipher.setAAD(Buffer.from(String(aad), 'utf8'));
        decipher.setAuthTag(unb64(envelope.tag, 16));
        return Buffer.concat([decipher.update(unb64(envelope.ct)), decipher.final()]).toString('utf8');
    }

    // Keyed fingerprint used to compare secrets without decrypting them.
    fingerprint(value) {
        this.assertOpen();
        return crypto.createHmac('sha256', unb64(this.data.fingerprintKey, 32)).update(String(value)).digest('hex');
    }

    needsReencrypt(envelope) {
        return this.isOpen() && envelope && envelope.kid !== this.data.activeKid;
    }

    // Add a new active key. Old keys stay so existing envelopes still decrypt;
    // the caller re-encrypts records and may then retire old keys.
    rotate() {
        this.assertOpen();
        const next = JSON.parse(JSON.stringify(this.data));
        const kid = newKid();
        next.keys[kid] = { key: b64(crypto.randomBytes(32)), createdAt: new Date().toISOString() };
        next.activeKid = kid;
        writeAtomic(this.file, next);
        this.data = next;
        return kid;
    }

    retireKeys(keepKids) {
        this.assertOpen();
        const keep = new Set(keepKids.concat([this.data.activeKid]));
        const next = JSON.parse(JSON.stringify(this.data));
        for (const kid of Object.keys(next.keys)) if (!keep.has(kid)) delete next.keys[kid];
        writeAtomic(this.file, next);
        this.data = next;
    }

    // Export all key material wrapped with a passphrase (scrypt + AES-GCM).
    exportWrapped(passphrase) {
        this.assertOpen();
        if (typeof passphrase !== 'string' || passphrase.length < 12) {
            const error = new Error('The vault export passphrase must be at least 12 characters.');
            error.userError = true;
            throw error;
        }
        const salt = crypto.randomBytes(16);
        const key = crypto.scryptSync(passphrase, salt, 32, SCRYPT);
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
        cipher.setAAD(Buffer.from(WRAP_FORMAT));
        const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(this.data))), cipher.final()]);
        return { format: WRAP_FORMAT, version: 1, kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: b64(salt), iv: b64(iv), tag: b64(cipher.getAuthTag()), ct: b64(ct) };
    }

    static unwrap(wrapped, passphrase) {
        if (!wrapped || wrapped.format !== WRAP_FORMAT || wrapped.version !== 1 || wrapped.kdf !== 'scrypt') throw new Error('Unknown vault export format.');
        if (wrapped.N !== SCRYPT.N || wrapped.r !== SCRYPT.r || wrapped.p !== SCRYPT.p) throw new Error('Unsupported vault export parameters.');
        const key = crypto.scryptSync(String(passphrase || ''), unb64(wrapped.salt, 16), 32, SCRYPT);
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, unb64(wrapped.iv, 12));
        decipher.setAAD(Buffer.from(WRAP_FORMAT));
        decipher.setAuthTag(unb64(wrapped.tag, 16));
        let plain;
        try { plain = Buffer.concat([decipher.update(unb64(wrapped.ct)), decipher.final()]).toString('utf8'); } catch (error) {
            const failure = new Error('The vault export passphrase is wrong or the export is damaged.');
            failure.userError = true;
            throw failure;
        }
        return validateFile(JSON.parse(plain));
    }

    // Merge keys from an unwrapped export. Never removes existing keys and
    // never changes the fingerprint key of an existing vault.
    importKeys(imported, options) {
        const data = validateFile(imported);
        if (this.isOpen()) {
            const next = JSON.parse(JSON.stringify(this.data));
            for (const kid of Object.keys(data.keys)) if (!next.keys[kid]) next.keys[kid] = data.keys[kid];
            if (next.fingerprintKey !== data.fingerprintKey && !(options && options.allowFingerprintMismatch)) {
                const error = new Error('The imported vault keys belong to a different vault. Fingerprints would not match.');
                error.userError = true;
                throw error;
            }
            writeAtomic(this.file, next);
            this.data = next;
        } else {
            if (fs.existsSync(this.file)) throw new Error('Refusing to replace an unreadable vault key file. Move it aside first.');
            writeAtomic(this.file, data);
            this.data = data;
            this.state = 'open';
            this.error = null;
        }
        return Object.keys(this.data.keys);
    }
}

module.exports = { Vault, FILE_FORMAT, WRAP_FORMAT };
