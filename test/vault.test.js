'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { Vault } = require('../lib/vault');
const { tempDir } = require('./helpers');

function openVault() {
    const file = path.join(tempDir(), 'vault-keys.json');
    const vault = new Vault(file);
    assert.equal(vault.open({ create: true }), 'open');
    return { vault, file };
}

test('encrypts and decrypts with AES-256-GCM bound to the record AAD', () => {
    const { vault } = openVault();
    const envelope = vault.encrypt('secret-value', 'record-a');
    assert.equal(envelope.alg, 'A256GCM');
    assert.notEqual(envelope.ct, Buffer.from('secret-value').toString('base64'));
    assert.equal(vault.decrypt(envelope, 'record-a'), 'secret-value');
    assert.throws(() => vault.decrypt(envelope, 'record-b'), 'ciphertext moved to another record must not decrypt');
    const tampered = Object.assign({}, envelope, { ct: Buffer.from('x' + Buffer.from(envelope.ct, 'base64').toString('binary').slice(1), 'binary').toString('base64') });
    assert.throws(() => vault.decrypt(tampered, 'record-a'));
});

test('never creates a key file unless asked and never overwrites one', () => {
    const file = path.join(tempDir(), 'k', 'vault-keys.json');
    const vault = new Vault(file);
    assert.equal(vault.open({ create: false }), 'missing');
    assert.throws(() => vault.encrypt('x', 'y'), /missing/);
    assert.equal(vault.open({ create: true }), 'open');
    const before = fs.readFileSync(file, 'utf8');
    const again = new Vault(file);
    assert.equal(again.open({ create: true }), 'open');
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    fs.writeFileSync(file, '{not json');
    const broken = new Vault(file);
    assert.equal(broken.open({ create: true }), 'error');
    assert.equal(fs.readFileSync(file, 'utf8'), '{not json', 'a damaged key file is left for the operator');
});

test('rotation keeps old keys so existing envelopes still decrypt', () => {
    const { vault, file } = openVault();
    const old = vault.encrypt('v1', 'aad');
    const kid = vault.rotate();
    assert.notEqual(kid, old.kid);
    assert.equal(vault.decrypt(old, 'aad'), 'v1');
    assert.equal(vault.needsReencrypt(old), true);
    const reopened = new Vault(file);
    reopened.open();
    assert.equal(reopened.decrypt(old, 'aad'), 'v1');
    assert.equal(reopened.status().activeKid, kid);
});

test('passphrase-wrapped export restores into an empty location', () => {
    const { vault } = openVault();
    const envelope = vault.encrypt('recover-me', 'aad');
    const wrapped = vault.exportWrapped('correct horse battery staple');
    assert.throws(() => vault.exportWrapped('short'), /12 characters/);
    assert.throws(() => Vault.unwrap(wrapped, 'wrong passphrase!!'), /passphrase/);
    const target = new Vault(path.join(tempDir(), 'restored.json'));
    target.open({ create: false });
    target.importKeys(Vault.unwrap(wrapped, 'correct horse battery staple'));
    assert.equal(target.decrypt(envelope, 'aad'), 'recover-me');
    assert.equal(target.fingerprint('abc'), vault.fingerprint('abc'));
});

test('importing keys from a different vault is refused', () => {
    const { vault } = openVault();
    const { vault: other } = openVault();
    assert.throws(() => vault.importKeys(Vault.unwrap(other.exportWrapped('another long passphrase'), 'another long passphrase')), /different vault/);
});
