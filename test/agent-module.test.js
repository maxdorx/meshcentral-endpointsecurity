'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { EventEmitter } = require('events');

const SOURCE = fs.readFileSync(path.resolve(__dirname, '..', 'modules_meshcore', 'endpointsecurity.js'), 'utf8');

function load(options) {
    const opts = options || {};
    const sent = [];
    const files = {};
    const children = [];
    const meshAgent = { SendCommand(message) { sent.push(message); }, ServerUrl: 'wss://mc.example.com:8443/agent.ashx' };
    const fsStub = {
        mkdirSync() {}, writeFileSync(p, data) { files[p] = data; }, unlinkSync(p) { delete files[p]; },
        readdirSync() { return ['es-0a1b2c.ps1', 'fw-keep.wfw', 'notes.txt']; }
    };
    fsStub.removedAtLoad = [];
    const originalUnlink = fsStub.unlinkSync;
    fsStub.unlinkSync = function (p) { fsStub.removedAtLoad.push(p); originalUnlink(p); };
    const childProcess = {
        execFile(file, args) {
            const child = new EventEmitter();
            child.stdout = new EventEmitter();
            child.stderr = new EventEmitter();
            child.input = '';
            child.stdin = { write(text) { child.input += text; } };
            child.kill = () => { child.killed = true; };
            child.file = file; child.args = args;
            children.push(child);
            if (opts.autoReply) setImmediate(() => { opts.autoReply(child); });
            return child;
        }
    };
    const sandbox = {
        module: { exports: {} },
        require(name) {
            if (name === 'MeshAgent') return meshAgent;
            if (name === 'fs') return fsStub;
            if (name === 'child_process') return childProcess;
            if (name === 'net') return opts.net || { createConnection() { throw new Error('no net'); } };
            throw new Error('unexpected module ' + name);
        },
        process: { platform: opts.platform || 'win32', arch: 'x64', execPath: 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe', env: { windir: 'C:\\Windows' } },
        Buffer, Math, JSON, setTimeout, clearTimeout, Object, String, Number, parseInt
    };
    vm.runInNewContext(SOURCE, sandbox);
    return { api: sandbox.module.exports, sent, files, children, meshAgent, fsStub };
}

const RID = '0123456789abcdef0123456789abcdef';
const flush = () => new Promise((r) => setTimeout(r, 400));

test('the module exports consoleaction and cleans stale scripts on load', () => {
    const { api, fsStub } = load();
    assert.equal(typeof api.consoleaction, 'function');
    assert.deepEqual(fsStub.removedAtLoad, ['C:\\Program Files\\Mesh Agent\\endpointsecurity\\es-0a1b2c.ps1']);
});

test('agent console invocations are refused', async () => {
    const { api, sent, children, meshAgent } = load();
    const response = api.consoleaction({ _: ['endpointsecurity', 'run'], pluginaction: 'run', rid: RID, op: 'collect', pv: 1 }, 0xFFFFFFFF, 'session', meshAgent);
    assert.match(response, /only from the MeshCentral server plugin/);
    await flush();
    assert.equal(sent.length, 0);
    assert.equal(children.length, 0);
});

test('browser-routed commands (routeToNode) are ignored', async () => {
    const { api, sent, children, meshAgent } = load();
    const routed = { action: 'plugin', plugin: 'endpointsecurity', pluginaction: 'run', rid: RID, op: 'collect', pv: 1, userid: 'user//viewer', sessionid: 'abc', rights: 0x100, username: 'viewer' };
    api.consoleaction(routed, routed.rights, routed.sessionid, meshAgent);
    const sneaky = { pluginaction: 'run', rid: RID, op: 'collect', pv: 1, userid: 'user//viewer' };
    api.consoleaction(sneaky, undefined, undefined, meshAgent);
    await flush();
    assert.equal(sent.length, 0);
    assert.equal(children.length, 0);
});

test('relay tunnel commands are ignored', async () => {
    const { api, sent, children } = load();
    const tunnel = { write() {} };
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'bitlocker.disable', pv: 1, params: { mountPoint: 'C:' } }, null, null, tunnel);
    await flush();
    assert.equal(sent.length, 0);
    assert.equal(children.length, 0);
});

test('server commands: unknown operations, bad ids and protocol mismatches are rejected', async () => {
    const { api, sent, meshAgent } = load();
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'runArbitraryScript', pv: 1 }, undefined, undefined, meshAgent);
    api.consoleaction({ pluginaction: 'run', rid: 'not-hex', op: 'ping', pv: 1 }, undefined, undefined, meshAgent);
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'ping', pv: 99 }, undefined, undefined, meshAgent);
    await flush();
    assert.equal(sent.length, 2);
    assert.equal(sent[0].code, 'unknown-op');
    assert.equal(sent[1].code, 'protocol-mismatch');
    assert.ok(sent.every((m) => m.action === 'plugin' && m.plugin === 'endpointsecurity' && m.pluginaction === 'result'));
});

test('ping answers with the module version', async () => {
    const { api, sent, meshAgent } = load({ platform: 'linux' });
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'ping', pv: 1 }, undefined, undefined, meshAgent);
    await flush();
    assert.equal(sent[0].ok, true);
    assert.equal(sent[0].data.platform, 'linux');
    assert.equal(sent[0].mv, require('../config.json').version);
});

test('non-Windows devices report an unsupported platform', async () => {
    const { api, sent, children, meshAgent } = load({ platform: 'linux' });
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'collect', pv: 1 }, undefined, undefined, meshAgent);
    await flush();
    assert.equal(sent[0].code, 'unsupported-platform');
    assert.equal(children.length, 0);
});

test('Windows execution uses stdin (no -EncodedCommand), parses the marked result and deletes the script', async () => {
    let scriptPath = null;
    const harness = load({
        autoReply(child) {
            child.stdout.emit('data', Buffer.from('noise before @@ESJSON@@{"ok":true,"value":42}@@ESJSON@@ trailing'));
            child.emit('exit', 0);
        }
    });
    const { api, sent, children, files, meshAgent } = harness;
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'collect', pv: 1, params: {} }, undefined, undefined, meshAgent);
    await new Promise((r) => setImmediate(r));
    scriptPath = Object.keys(files)[0];
    assert.match(scriptPath, /^C:\\Program Files\\Mesh Agent\\endpointsecurity\\es-[0-9a-f]+\.ps1$/);
    assert.match(files[scriptPath], /function Es-Out/);
    await flush();
    const child = children[0];
    assert.equal(child.file, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
    assert.deepEqual(Array.from(child.args), ['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '-']);
    assert.equal(child.args.join(' ').includes('EncodedCommand'), false);
    assert.match(child.input, /^\$EsParamsB64='[A-Za-z0-9+/=]*'; \$EsOp='collect'; /);
    assert.match(child.input, /\r\nexit\r\n$/);
    assert.equal(sent[0].ok, true);
    assert.equal(sent[0].data.value, 42);
    assert.equal(files[scriptPath], undefined, 'script removed after the run');
});

test('a script failure result is reported with its error code', async () => {
    const { api, sent, meshAgent } = load({
        autoReply(child) { child.stdout.emit('data', '@@ESJSON@@{"ok":false,"error":"Group Policy manages this","code":"policy-managed"}@@ESJSON@@'); child.emit('exit', 0); }
    });
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'defender.asr', pv: 1, params: { ruleId: 'x', action: 'Enabled' } }, undefined, undefined, meshAgent);
    await flush();
    assert.equal(sent[0].ok, false);
    assert.equal(sent[0].code, 'policy-managed');
});

test('firewall changes roll back when a new connection to the server fails', async () => {
    let call = 0;
    const net = { createConnection() { const s = new EventEmitter(); s.end = () => {}; setImmediate(() => s.emit('error', new Error('ECONNREFUSED'))); return s; } };
    const { api, sent, children, meshAgent } = load({
        net,
        autoReply(child) {
            call++;
            const op = (child.input.match(/\$EsOp='([^']+)'/) || [])[1];
            if (op === 'firewall.apply') child.stdout.emit('data', '@@ESJSON@@{"ok":true,"token":"00112233445566778899aabbccddeeff","pending":true}@@ESJSON@@');
            else if (op === 'firewall.rollback') child.stdout.emit('data', '@@ESJSON@@{"ok":true,"rolledBack":true}@@ESJSON@@');
            child.emit('exit', 0);
        }
    });
    api.consoleaction({ pluginaction: 'run', rid: RID, op: 'firewall.apply', pv: 1, params: { token: '00112233445566778899aabbccddeeff', rollbackSeconds: 180, change: { kind: 'profile' } } }, undefined, undefined, meshAgent);
    await new Promise((r) => setTimeout(r, 9000));
    assert.equal(sent.length, 1);
    assert.equal(sent[0].ok, false);
    assert.equal(sent[0].code, 'connectivity-lost');
    assert.equal(sent[0].data.rolledBack, true);
    const ran = children.map((c) => (c.input.match(/\$EsOp='([^']+)'/) || [])[1]);
    assert.deepEqual(ran, ['firewall.apply', 'firewall.rollback']);
    const params = JSON.parse(Buffer.from(children[0].input.match(/\$EsParamsB64='([^']*)'/)[1], 'base64').toString());
    assert.equal(params.agent.serverHost, 'mc.example.com');
    assert.equal(params.agent.serverPort, 8443);
    assert.equal(params.agent.program, 'C:\\Program Files\\Mesh Agent\\MeshAgent.exe');
    assert.equal(params.workDir, 'C:\\Program Files\\Mesh Agent\\endpointsecurity');
    assert.ok(call >= 2);
});

test('the generated agent module is plain ES5, which MeshAgent\'s Duktape engine requires', () => {
    const acorn = require('acorn');
    const source = require('fs').readFileSync(require('path').join(__dirname, '..', 'modules_meshcore', 'endpointsecurity.js'), 'utf8');
    assert.doesNotThrow(() => acorn.parse(source, { ecmaVersion: 5, sourceType: 'script' }));
    assert.ok(/^[\x00-\x7F]*$/.test(source), 'ASCII only');
});
