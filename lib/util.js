'use strict';

const crypto = require('crypto');

function text(value, max) {
    if (value === null || value === undefined) return '';
    const limit = Number.isInteger(max) ? max : 256;
    // Remove control characters except tab; keep printable Unicode.
    return String(value).replace(/[\u0000-\u0008\u000a-\u001f\u007f]/g, '').trim().slice(0, limit);
}

function isPlainObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value)
        && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function randomId(bytes) {
    return crypto.randomBytes(bytes || 16).toString('hex');
}

function clone(value) {
    return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function nodeKey(nodeid) {
    const parts = String(nodeid || '').split('/');
    return parts.length === 3 ? parts[2] : '';
}

function domainOfId(id) {
    const parts = String(id || '').split('/');
    return parts.length >= 3 ? parts[1] : null;
}

function isNodeId(value, domain) {
    if (typeof value !== 'string' || value.length > 160) return false;
    const parts = value.split('/');
    if (parts.length !== 3 || parts[0] !== 'node' || !parts[2]) return false;
    return domain === undefined || parts[1] === domain;
}

function isMeshId(value, domain) {
    if (typeof value !== 'string' || value.length > 160) return false;
    const parts = value.split('/');
    if (parts.length !== 3 || parts[0] !== 'mesh' || !parts[2]) return false;
    return domain === undefined || parts[1] === domain;
}

// Escape a CSV cell and neutralize spreadsheet formula injection.
function csvCell(value) {
    let s = value === null || value === undefined ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
}

function toCsv(header, rows) {
    return [header.map(csvCell).join(',')].concat(rows.map((row) => row.map(csvCell).join(','))).join('\r\n') + '\r\n';
}

function safeJsonForHtml(value) {
    return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')
        .replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
}

// Serialize asynchronous work per key so operations against one device or
// one record never interleave.
function createKeyedQueue() {
    const tails = new Map();
    return function run(key, work) {
        const previous = tails.get(key) || Promise.resolve();
        const next = previous.catch(() => {}).then(work);
        const tail = next.catch(() => {});
        tails.set(key, tail);
        tail.then(() => { if (tails.get(key) === tail) tails.delete(key); });
        return next;
    };
}

// Limit concurrency of asynchronous jobs.
function createLimiter(limit) {
    let active = 0;
    const waiting = [];
    function pump() {
        while (active < limit && waiting.length > 0) {
            const job = waiting.shift();
            active++;
            Promise.resolve().then(job.work).then(job.resolve, job.reject).finally(() => { active--; pump(); });
        }
    }
    return function schedule(work) {
        return new Promise((resolve, reject) => { waiting.push({ work, resolve, reject }); pump(); });
    };
}

class UserError extends Error {
    constructor(message, code) { super(message); this.userError = true; this.code = code || 'error'; }
}

module.exports = {
    text, isPlainObject, randomId, clone, sha256Hex, nodeKey, domainOfId, isNodeId, isMeshId,
    csvCell, toCsv, safeJsonForHtml, createKeyedQueue, createLimiter, UserError
};
