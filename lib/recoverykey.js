'use strict';

// BitLocker recovery password and protector identifier validation.
//
// A recovery password is 48 digits in eight groups of six. Each group encodes
// 16 bits of key material multiplied by 11, so every group is divisible by 11
// and smaller than 65536 * 11 = 720896. This catches truncation, transcription
// and parsing errors before a value is escrowed.

const GROUP_LIMIT = 65536 * 11;

function normalizeRecoveryPassword(value) {
    if (typeof value !== 'string') return null;
    const digits = value.replace(/[\s-]/g, '');
    if (!/^\d{48}$/.test(digits)) return null;
    const groups = digits.match(/\d{6}/g);
    for (const group of groups) {
        const number = Number(group);
        if (number % 11 !== 0 || number >= GROUP_LIMIT) return null;
    }
    return groups.join('-');
}

function isValidRecoveryPassword(value) {
    return normalizeRecoveryPassword(value) !== null;
}

function normalizeProtectorId(value) {
    if (typeof value !== 'string') return null;
    const match = value.trim().match(/^\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?$/);
    return match ? '{' + match[1].toUpperCase() + '}' : null;
}

// Accepts drive letters ("C:") and volume GUID paths.
function normalizeMountPoint(value) {
    if (typeof value !== 'string') return null;
    const trimmed = value.trim();
    const letter = trimmed.match(/^([A-Za-z]):\\?$/);
    if (letter) return letter[1].toUpperCase() + ':';
    const guid = trimmed.match(/^\\\\\?\\Volume\{([0-9a-fA-F-]{36})\}\\$/);
    if (guid) return '\\\\?\\Volume{' + guid[1].toLowerCase() + '}\\';
    return null;
}

module.exports = { normalizeRecoveryPassword, isValidRecoveryPassword, normalizeProtectorId, normalizeMountPoint };
