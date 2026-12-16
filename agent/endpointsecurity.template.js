/*
 * Endpoint Security MeshAgent module.
 * Copyright maxdorx and contributors. Licensed under the Apache License 2.0.
 *
 * GENERATED FILE: edit agent/endpointsecurity.template.js and agent/ps/*.ps1,
 * then run `npm run build`. Runs inside MeshAgent (Duktape, ES5).
 *
 * Trust model
 * -----------
 * MeshCentral can deliver a "plugin" command to this module in four ways:
 *   1. from the server plugin over the agent control channel (trusted),
 *   2. from a browser user with routeToNode:true (the server adds userid,
 *      sessionid and rights; view-only remote desktop rights are enough),
 *   3. through a relay tunnel (parent is the tunnel, not MeshAgent),
 *   4. from the agent console ("plugin endpointsecurity ...").
 * Only (1) is accepted. Every operation is a fixed, named script compiled
 * into this module; the server sends an operation name and parameters,
 * never script text.
 */
'use strict';

var MODULE_VERSION = '__VERSION__';
var PROTOCOL_VERSION = __PROTOCOL__;
var PRELUDE = __PRELUDE__;
var SCRIPTS = __SCRIPTS__;

var OPS = {
    'ping': { family: null },
    'collect': { family: 'collect', timeout: 170000 },
    'firewall.rules': { family: 'firewall', timeout: 170000 },
    'firewall.apply': { family: 'firewall', timeout: 170000 },
    'firewall.commit': { family: 'firewall', timeout: 60000 },
    'firewall.rollback': { family: 'firewall', timeout: 60000 },
    'bitlocker.readRecoveryPasswords': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.addRecoveryPassword': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.verifyRecoveryPassword': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.enable': { family: 'bitlocker', timeout: 170000 },
    'bitlocker.disable': { family: 'bitlocker', timeout: 120000 },
    'bitlocker.suspend': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.resume': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.removeRecoveryProtector': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.enableAutoUnlock': { family: 'bitlocker', timeout: 90000 },
    'bitlocker.backupToAD': { family: 'bitlocker', timeout: 120000 },
    'tpm.initialize': { family: 'tpm', timeout: 120000 },
    'tpm.enableAutoProvisioning': { family: 'tpm', timeout: 90000 },
    'defender.updateSignatures': { family: 'defender', timeout: 590000 },
    'defender.scan': { family: 'defender', timeout: 90000 },
    'defender.setPreference': { family: 'defender', timeout: 90000 },
    'defender.exclusion': { family: 'defender', timeout: 90000 },
    'defender.asr': { family: 'defender', timeout: 90000 },
    'defender.removeThreats': { family: 'defender', timeout: 300000 }
};

var MAX_CONCURRENT = 2;
var MAX_OUTPUT = 8 * 1024 * 1024;
var active = 0;
var waiting = [];
var firewallTimers = {};

// MeshAgent's Duktape runtime garbage-collects timers, child processes and
// sockets that no live object references, and their callbacks then never run.
// Everything asynchronous is therefore held here until it completes.
var held = {};
var heldSeq = 0;
function keep(obj) { var id = 'k' + (++heldSeq); held[id] = obj; return id; }
function drop(id) { if (id) delete held[id]; }
function later(fn, ms) {
    var id = 't' + (++heldSeq);
    held[id] = setTimeout(function () { delete held[id]; fn(); }, ms);
    return id;
}
function cancel(id) { if (id && held[id]) { try { clearTimeout(held[id]); } catch (e) { } delete held[id]; } }

function meshAgent() { return require('MeshAgent'); }

function send(message) {
    message.action = 'plugin';
    message.plugin = 'endpointsecurity';
    try { meshAgent().SendCommand(message); } catch (e) { }
}

function reply(rid, ok, data, error, code) {
    send({ pluginaction: 'result', rid: rid, ok: ok, data: data || null, error: error || null, code: code || null, mv: MODULE_VERSION, pv: PROTOCOL_VERSION });
}

function errorText(e) {
    if (e && typeof e === 'object') {
        if (e.message) return String(e.message);
        if (e.code) return String(e.code);
        try { return JSON.stringify(e).substring(0, 200); } catch (x) { }
    }
    return String(e);
}

function isArray(value) { return Object.prototype.toString.call(value) === '[object Array]'; }

function trusted(args, rights, sessionid, parent) {
    if (!args || typeof args !== 'object') return false;
    if (isArray(args['_'])) return false;                                  // agent console
    if (!parent || typeof parent.SendCommand !== 'function') return false; // relay tunnel
    if (rights != null || sessionid != null) return false;                 // routed by a browser
    if (args.userid !== undefined || args.sessionid !== undefined || args.rights !== undefined || args.username !== undefined) return false;
    return true;
}

function randomHex(bytes) {
    var s = '';
    for (var i = 0; i < bytes * 2; i++) s += Math.floor(Math.random() * 16).toString(16);
    return s;
}

function workDir() {
    var exe = process.execPath;
    var dir = exe.substring(0, exe.lastIndexOf('\\')) + '\\endpointsecurity';
    try { require('fs').mkdirSync(dir); } catch (e) { }
    return dir;
}

function runScript(op, params, callback) {
    var def = OPS[op];
    var fs = require('fs');
    var path = workDir() + '\\es-' + randomHex(12) + '.ps1';
    var paramsB64 = Buffer.from(JSON.stringify(params || {})).toString('base64');
    try { fs.writeFileSync(path, PRELUDE + '\r\n' + SCRIPTS[def.family]); } catch (e) {
        callback('Unable to stage the operation script: ' + e, null);
        return;
    }
    // The bootstrap is fed through stdin to `powershell -Command -`, the same
    // way MeshAgent runs its own commands. Nothing encoded appears on the
    // command line (Defender flags -EncodedCommand launched by services), and
    // execution policy does not apply to stdin commands or to script blocks
    // created from text, so AllSigned policies cannot break these fixed
    // scripts. AMSI still scans the plain script text.
    var bootstrap = "$EsParamsB64='" + paramsB64 + "'; $EsOp='" + op + "'; $EsScript=[IO.File]::ReadAllText('" + path.replace(/'/g, "''") + "'); try { . ([ScriptBlock]::Create($EsScript)) } catch { if (Get-Command Es-Fail -ErrorAction SilentlyContinue) { Es-Fail ('Unexpected error: ' + $_.Exception.Message) 'script-error' } else { throw } }";
    var child;
    try {
        child = require('child_process').execFile(process.env['windir'] + '\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
            ['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '-'], {});
    } catch (e) {
        try { fs.unlinkSync(path); } catch (x) { }
        callback('Unable to start PowerShell: ' + e, null);
        return;
    }
    var stdout = '', stderr = '', finished = false, exitTimer = null;
    var childRef = keep(child);
    child.stdout.on('data', function (chunk) { if (stdout.length < MAX_OUTPUT) stdout += chunk.toString(); });
    child.stderr.on('data', function (chunk) { if (stderr.length < 8192) stderr += chunk.toString(); });
    var timer = later(function () {
        try { child.kill(); } catch (e) { }
        finish('The operation timed out on the device.');
    }, def.timeout || 120000);
    // Short grace period so output still buffered when the process exits is read.
    child.on('exit', function () { if (!exitTimer) exitTimer = later(function () { finish(null); }, 300); });
    try { child.stdin.write(bootstrap + '\r\nexit\r\n'); } catch (e) { finish('Unable to send the operation to PowerShell: ' + e); }

    function finish(failure) {
        if (finished) return;
        finished = true;
        cancel(timer);
        cancel(exitTimer);
        drop(childRef);
        try { fs.unlinkSync(path); } catch (e) { }
        if (failure) { callback(failure, null); return; }
        var start = stdout.indexOf('@@ESJSON@@');
        var end = stdout.lastIndexOf('@@ESJSON@@');
        if (start < 0 || end <= start) {
            var detail = (stderr || stdout || '').replace(/\s+/g, ' ').substring(0, 600);
            callback('PowerShell returned no result' + (detail ? ': ' + detail : '.'), null);
            return;
        }
        var result;
        try { result = JSON.parse(stdout.substring(start + 10, end)); } catch (e) {
            callback('PowerShell returned an unreadable result.', null);
            return;
        }
        callback(null, result);
    }
}

function serverTarget() {
    var url = '';
    try { url = String(meshAgent().ServerUrl || ''); } catch (e) { }
    var m = url.match(/^wss?:\/\/(\[[^\]]+\]|[^\/:]+)(?::(\d+))?/i);
    if (!m) return null;
    var secure = url.toLowerCase().indexOf('wss:') === 0;
    return { host: m[1].replace(/^\[|\]$/g, ''), port: m[2] ? parseInt(m[2], 10) : (secure ? 443 : 80) };
}

// Opens a NEW TCP connection from the agent process to the server. The
// existing control channel survives new firewall rules, so it cannot prove
// that the agent will be able to reconnect.
function testConnection(target, attempt, callback) {
    var done = false, socket = null, socketRef = null;
    function complete(ok, detail) {
        if (done) return;
        done = true;
        cancel(guard);
        try { if (socket) socket.end(); } catch (e) { }
        drop(socketRef);
        if (!ok && attempt < 3) { later(function () { testConnection(target, attempt + 1, callback); }, 2000); return; }
        callback(ok, detail);
    }
    var guard = later(function () { complete(false, 'timed out'); }, 8000);
    try {
        socket = require('net').createConnection({ host: target.host, port: target.port }, function () { complete(true, 'connected'); });
        socketRef = keep(socket);
        socket.on('error', function (e) { complete(false, errorText(e)); });
    } catch (e) { complete(false, errorText(e)); }
}

function firewallRollback(token, callback) {
    if (firewallTimers[token]) { cancel(firewallTimers[token]); delete firewallTimers[token]; }
    runScript('firewall.rollback', { token: token, workDir: workDir() }, function (error, result) {
        if (callback) callback(!error && result && result.rolledBack === true);
    });
}

function firewallApply(rid, params, done) {
    var target = serverTarget();
    if (!target) { reply(rid, false, null, 'The MeshCentral server address could not be determined on the device.', 'agent-error'); done(); return; }
    var request = params || {};
    request.workDir = workDir();
    request.agent = { program: process.execPath, service: request.agentService || 'Mesh Agent', serverHost: target.host, serverPort: target.port };
    runScript('firewall.apply', request, function (error, result) {
        if (error) { reply(rid, false, null, error, 'agent-error'); done(); return; }
        if (!result || result.ok !== true) { reply(rid, false, result, result && result.error, result && result.code); done(); return; }
        var token = result.token;
        var windowMs = Math.max(30000, (Number(request.rollbackSeconds) || 180) * 1000 - 15000);
        firewallTimers[token] = later(function () { delete firewallTimers[token]; firewallRollback(token, null); }, windowMs);
        if (request.connectivityTest === false) { result.connectivity = 'skipped'; reply(rid, true, result); done(); return; }
        later(function () {
            testConnection(target, 1, function (ok, detail) {
                if (ok) { result.connectivity = 'verified'; reply(rid, true, result); done(); return; }
                firewallRollback(token, function (restored) {
                    reply(rid, false, { rolledBack: restored, token: token }, 'New connections to the MeshCentral server failed after the change (' + detail + '). ' + (restored ? 'The previous firewall policy was restored.' : 'Automatic restore failed; the scheduled rollback is still armed.'), 'connectivity-lost');
                    done();
                });
            });
        }, 1500);
    });
}

function execute(rid, op, params, done) {
    if (op === 'ping') {
        reply(rid, true, { platform: process.platform, arch: process.arch, moduleVersion: MODULE_VERSION, protocol: PROTOCOL_VERSION });
        done();
        return;
    }
    if (process.platform !== 'win32') { reply(rid, false, null, 'Endpoint Security currently supports Windows devices only.', 'unsupported-platform'); done(); return; }
    if (op === 'firewall.apply') { firewallApply(rid, params, done); return; }
    var request = params || {};
    if (op === 'firewall.commit' || op === 'firewall.rollback') {
        if (typeof request.token !== 'string' || !/^[0-9a-f]{16,64}$/.test(request.token)) { reply(rid, false, null, 'Invalid change token.', 'invalid-params'); done(); return; }
        if (firewallTimers[request.token]) { cancel(firewallTimers[request.token]); delete firewallTimers[request.token]; }
        request.workDir = workDir();
    }
    runScript(op, request, function (error, result) {
        if (error) reply(rid, false, null, error, 'agent-error');
        else if (!result || result.ok !== true) reply(rid, false, result, (result && result.error) || 'The operation failed.', (result && result.code) || 'error');
        else reply(rid, true, result);
        done();
    });
}

function pump() {
    while (active < MAX_CONCURRENT && waiting.length > 0) {
        var job = waiting.shift();
        active++;
        execute(job.rid, job.op, job.params, function () { active--; pump(); });
    }
}

function consoleaction(args, rights, sessionid, parent) {
    if (args && isArray(args['_'])) return 'Endpoint Security ' + MODULE_VERSION + ' accepts commands only from the MeshCentral server plugin.';
    if (!trusted(args, rights, sessionid, parent)) return;
    if (args.pluginaction !== 'run') return;
    var rid = args.rid;
    if (typeof rid !== 'string' || !/^[0-9a-f]{32}$/.test(rid)) return;
    if (typeof args.op !== 'string' || !OPS.hasOwnProperty(args.op)) { reply(rid, false, null, 'Unknown operation.', 'unknown-op'); return; }
    if (args.pv !== PROTOCOL_VERSION) { reply(rid, false, null, 'Protocol version mismatch; the agent module will update with the next agent core update.', 'protocol-mismatch'); return; }
    if (waiting.length > 20) { reply(rid, false, null, 'The device is busy. Try again shortly.', 'busy'); return; }
    waiting.push({ rid: rid, op: args.op, params: (args.params && typeof args.params === 'object') ? args.params : {} });
    pump();
}

// Remove operation scripts left behind if the agent stopped mid-run.
try {
    if (process.platform === 'win32') {
        var staleDir = workDir();
        var entries = require('fs').readdirSync(staleDir);
        for (var i = 0; i < entries.length; i++) {
            if (/^es-[0-9a-f]+\.ps1$/.test(entries[i])) { try { require('fs').unlinkSync(staleDir + '\\' + entries[i]); } catch (e) { } }
        }
    }
} catch (e) { }

module.exports = { consoleaction: consoleaction };
