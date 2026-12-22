'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { execFileSync } = require('child_process');
const { createDb, tempDir } = require('./helpers');

const root = path.resolve(__dirname, '..');
const config = JSON.parse(fs.readFileSync(path.join(root, 'config.json'), 'utf8'));
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

function fakePluginHandler(overrides) {
    const registered = {};
    const handler = Object.assign({
        parent: { db: createDb(), datapath: tempDir(), webserver: { wsagents: {}, meshes: {}, users: {} }, config: { domains: { '': {} } }, DispatchEvent() {} },
        plugins: {},
        registerPermissions(name, perms) { registered[name] = perms; },
        getAccessPermissions(name, user) { return Promise.resolve((p) => p === '_ALL_' ? ['can_view'] : (user && user.allowed || []).includes(p)); }
    }, overrides || {});
    handler.registered = registered;
    return handler;
}

test('manifest satisfies MeshCentral isValidConfig and matches package.json', () => {
    for (const field of ['name', 'shortName', 'version', 'description', 'homepage', 'changelogUrl', 'configUrl', 'meshCentralCompat']) {
        assert.equal(typeof config[field], 'string', field);
        assert.ok(config[field].length > 0, field);
    }
    assert.equal(typeof config.hasAdminPanel, 'boolean');
    assert.equal(config.repository.type, 'git');
    assert.equal(typeof config.repository.url, 'string');
    assert.equal(typeof config.downloadUrl, 'string');
    assert.match(config.shortName, /^[A-Za-z0-9]+$/, 'MeshCentral requires an alphanumeric short name (pin)');
    assert.equal(config.version, pkg.version);
    assert.equal(pkg.license, 'Apache-2.0');
    assert.match(fs.readFileSync(path.join(root, 'LICENSE'), 'utf8'), /Apache License\s+Version 2\.0/);
    assert.match(fs.readFileSync(path.join(root, 'CHANGELOG.md'), 'utf8'), new RegExp(`## ${config.version.replace(/\./g, '\\.')} `));
});

test('manifest URLs all point at the published release branch', () => {
    // MeshCentral checks configUrl for new versions and installs from
    // downloadUrl. If they pointed at different refs, an unreleased version
    // number on main could be "upgraded" to with the old ZIP.
    const base = 'https://raw.githubusercontent.com/maxdorx/meshcentral-endpointsecurity/endpointsecurity-current/';
    assert.equal(config.configUrl, base + 'config.json');
    assert.equal(config.changelogUrl, base + 'CHANGELOG.md');
    assert.equal(config.downloadUrl, base + 'release-assets/MeshCentral-EndpointSecurity.zip', 'stable name: MeshCentral reuses the installed download URL on upgrade');
    assert.ok(fs.readFileSync(path.join(root, 'README.md'), 'utf8').includes(config.configUrl), 'README shows the install URL');
    assert.equal(config.meshCentralCompat, '>=1.3.2', 'declare only tested MeshCentral versions');
});

test('the committed agent module is built from the current sources', () => {
    const { build } = require('../scripts/build-agent');
    assert.equal(fs.readFileSync(path.join(root, 'modules_meshcore', 'endpointsecurity.js'), 'utf8'), build(), 'run npm run build');
});

test('agent module name matches the plugin short name, because meshcore calls require(plugin)', () => {
    assert.ok(fs.existsSync(path.join(root, 'modules_meshcore', `${config.shortName}.js`)));
    assert.equal(fs.readdirSync(path.join(root, 'modules_meshcore')).length, 1);
});

test('plugin loads, registers permissions and exposes the hooks MeshCentral calls', () => {
    const handler = fakePluginHandler();
    const plugin = require('../endpointsecurity').endpointsecurity(handler);
    assert.deepEqual(Object.keys(handler.registered.endpointsecurity), Object.keys(require('../lib/constants').PERMISSIONS));
    assert.equal(handler.registered.endpointsecurity.can_view_recovery_keys.default, 'denied');
    for (const fn of ['server_startup', 'serveraction', 'handleAdminReq']) assert.equal(typeof plugin[fn], 'function', fn);
    for (const name of plugin.exports) assert.equal(typeof plugin[name], 'function', name);
    assert.equal(plugin.hook_agentCoreIsStable, undefined, 'no work on agent connection');
    assert.equal(plugin.hook_processAgentData, undefined);
});

test('browser-side exports are self-contained (they are serialized into the web UI)', () => {
    const plugin = require('../endpointsecurity').endpointsecurity(fakePluginHandler());
    const serverOnly = ['service', 'manifest', 'createService', 'createHost', 'sendToSession', 'registerPermissions', 'log(', 'U.', 'C.'];
    for (const name of plugin.exports) {
        const source = plugin[name].toString();
        for (const identifier of serverOnly) assert.equal(source.includes(identifier), false, `${name} references ${identifier}`);
        assert.doesNotThrow(() => new Function(`return (${source});`), name);
    }
});

test('the device tab is registered only for devices classified as Windows', () => {
    const handler = fakePluginHandler();
    handler.parent.meshAgentsArchitectureNumbers = { 4: { platform: 'win32' }, 6: { platform: 'linux' }, 29: { platform: 'osx' } };
    const plugin = require('../endpointsecurity').endpointsecurity(handler);
    const nodes = {
        windows: { agent: { id: 4 } },
        linux: { agent: { id: 6 }, osdesc: 'Windows' },
        mac: { agent: { id: 29 } },
        fallback: { osdesc: 'Microsoft Windows 11 Pro' },
        unknown: { agent: { id: 999 } }
    };
    const tabs = [];
    const browserHandler = {
        endpointsecurity: { deviceAgentPlatform: new Function(`return (${plugin.deviceAgentPlatform.toString()});`)() },
        registerPluginTab: (tab) => tabs.push(tab.tabId)
    };
    const refresh = new Function('pluginHandler', 'getNodeFromId', 'document', `return (${plugin.onDeviceRefreshEnd.toString()});`)(
        browserHandler, (id) => nodes[id], { getElementById: () => null }
    );
    for (const id of Object.keys(nodes)) refresh(id);
    refresh('missing');
    assert.deepEqual(tabs, ['pluginEndpointSecurity', 'pluginEndpointSecurity']);
});

test('serveraction routes agent results to the bridge and answers browsers', async () => {
    const handler = fakePluginHandler();
    const plugin = require('../endpointsecurity').endpointsecurity(handler);
    let handled = null;
    plugin.service.handleAgent = (command, nodeid) => { handled = { command, nodeid }; };
    plugin.serveraction({ action: 'plugin', plugin: 'endpointsecurity', pluginaction: 'result', rid: 'x' }, { dbNodeKey: 'node//pc1' });
    assert.equal(handled.nodeid, 'node//pc1');

    const sent = [];
    const user = { _id: 'user//u', name: 'u', domain: '', siteadmin: 0, allowed: [] };
    plugin.serveraction({ action: 'plugin', plugin: 'endpointsecurity', pluginaction: 'bootstrap', requestId: 'r1' }, { user, domain: { id: '' }, ws: { send: (m) => sent.push(JSON.parse(m)) } });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sent[0].method, 'receiveMessage');
    assert.equal(sent[0].requestId, 'r1');
    assert.equal(sent[0].ok, false);
    assert.equal(sent[0].error, 'Permission denied.');
});

test('the page refuses users without view permission and validates the node id', async () => {
    const handler = fakePluginHandler();
    handler.parent.webserver.GetNodeRights = () => 0x8;
    handler.parent.meshAgentsArchitectureNumbers = { 4: { platform: 'win32' }, 6: { platform: 'linux' } };
    for (const [id, agentId] of [['node//pc1', 4], ['node//linux', 6]]) {
        handler.parent.db.docs.set(id, { _id: id, type: 'node', domain: '', meshid: 'mesh//group', agent: { id: agentId } });
    }
    const plugin = require('../endpointsecurity').endpointsecurity(handler);
    function run(user, query) {
        return new Promise((resolve) => {
            const res = { status: null, rendered: null, set() {}, sendStatus(code) { this.status = code; resolve(this); }, render(view, data) { this.rendered = { view, data }; resolve(this); } };
            plugin.handleAdminReq({ query: query || {} }, res, user);
        });
    }
    assert.equal((await run({ _id: 'user//x', domain: '', allowed: [] })).status, 403);
    const ok = await run({ _id: 'user//y', domain: '', allowed: ['can_view'] }, { nodeid: 'node//pc1' });
    assert.equal(ok.rendered.view, path.join(root, 'views', 'endpointsecurity'));
    assert.match(ok.rendered.data.boot, /"mode":"device"/);
    assert.equal((await run({ _id: 'user//y', domain: '', allowed: ['can_view'] }, { nodeid: 'node//linux' })).status, 404);
    assert.equal((await run({ _id: 'user//y', domain: '', allowed: ['can_view'] }, { nodeid: 'node/otherdomain/pc1' })).status, 400);
    const injected = await run({ _id: 'user//y', domain: '', allowed: ['can_view'] }, {});
    assert.equal(injected.rendered.data.boot.includes('<'), false);
});

test('the page renders its own view when another plugin page is requested at the same time', async () => {
    // MeshCentral points Express's one global "views" folder at the requested
    // plugin before each call, so it can change while this plugin awaits its
    // permission and device checks. Resolve names as Express's View.lookup does.
    const handler = fakePluginHandler();
    handler.parent.webserver.GetNodeRights = () => 0x8;
    handler.parent.meshAgentsArchitectureNumbers = { 4: { platform: 'win32' } };
    handler.parent.db.docs.set('node//pc1', { _id: 'node//pc1', type: 'node', domain: '', meshid: 'mesh//group', agent: { id: 4 } });
    const plugin = require('../endpointsecurity').endpointsecurity(handler);
    for (const query of [{}, { nodeid: 'node//pc1' }]) {
        let views = path.join(root, 'views');
        const file = await new Promise((resolve, reject) => {
            const res = { set() {}, sendStatus(code) { reject(new Error(`status ${code}`)); }, render(name) { resolve(path.resolve(views, `${name}.handlebars`)); } };
            plugin.handleAdminReq({ query }, res, { _id: 'user//y', domain: '', allowed: ['can_view'] });
            views = path.join(root, '..', 'inventory', 'views');
        });
        assert.equal(file, path.join(root, 'views', 'endpointsecurity.handlebars'));
    }
});

test('view template has no stray Handlebars expressions and its script parses', () => {
    const view = fs.readFileSync(path.join(root, 'views', 'endpointsecurity.handlebars'), 'utf8');
    const expressions = view.match(/\{\{[^}]*\}\}\}?/g) || [];
    assert.deepEqual(expressions, ['{{{boot}}}']);
    const scripts = view.split('<script>').slice(1).map((part) => part.split('</script>')[0]), script = scripts.at(-1);
    assert.equal(scripts.length, 3);
    for (const source of [scripts[0], script]) assert.doesNotThrow(() => new Function(source));
    assert.equal(/\.innerHTML\s*=\s*(?!['"]<i class="fa)/.test(script.replace("$('esTabs').innerHTML = ''", '')), false, 'data is rendered with textContent');
});

function readZipEntries(file) {
    const data = fs.readFileSync(file);
    let eocd = data.length - 22;
    while (eocd >= 0 && data.readUInt32LE(eocd) !== 0x06054b50) eocd--;
    const count = data.readUInt16LE(eocd + 10);
    let offset = data.readUInt32LE(eocd + 16);
    const entries = [];
    for (let i = 0; i < count; i++) {
        const nameLength = data.readUInt16LE(offset + 28);
        const extra = data.readUInt16LE(offset + 30);
        const comment = data.readUInt16LE(offset + 32);
        const localOffset = data.readUInt32LE(offset + 42);
        const method = data.readUInt16LE(offset + 10);
        const compressedSize = data.readUInt32LE(offset + 20);
        entries.push({ name: data.toString('utf8', offset + 46, offset + 46 + nameLength), localOffset, method, compressedSize });
        offset += 46 + nameLength + extra + comment;
    }
    entries.read = (entry) => {
        const start = entry.localOffset + 30 + data.readUInt16LE(entry.localOffset + 26) + data.readUInt16LE(entry.localOffset + 28);
        const raw = data.subarray(start, start + entry.compressedSize);
        return entry.method === 8 ? zlib.inflateRawSync(raw) : raw;
    };
    return entries;
}

// The files package.ps1 ships, read from the script itself.
function releaseFiles() {
    const script = fs.readFileSync(path.join(root, 'scripts', 'package.ps1'), 'utf8');
    const block = script.slice(script.indexOf('$files = @('), script.indexOf(')', script.indexOf('$files = @(')));
    return Array.from(block.matchAll(/'([^']+)'/g)).map((m) => m[1].replace(/\\/g, '/'));
}

test('the committed release ZIP contains exactly the current release files', () => {
    // MeshCentral installs and upgrades from this file, so a stale ZIP would
    // ship old code under a new version number.
    const entries = readZipEntries(path.join(root, 'release-assets', 'MeshCentral-EndpointSecurity.zip'));
    const files = entries.filter((e) => !e.name.endsWith('/')).map((e) => e.name.replace(/^endpointsecurity\//, '')).sort();
    assert.deepEqual(files, releaseFiles().sort(), 'file list matches package.ps1');
    for (const entry of entries.filter((e) => !e.name.endsWith('/'))) {
        const relative = entry.name.replace(/^endpointsecurity\//, '');
        assert.ok(entries.read(entry).equals(fs.readFileSync(path.join(root, relative))), `${relative} in release-assets/ is out of date: run npm run package`);
    }
});

test('release ZIP has the layout MeshCentral installs and current file contents', { skip: process.platform !== 'win32' && 'packaging uses Windows PowerShell' }, () => {
    execFileSync('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(root, 'scripts', 'package.ps1'), '-NoChannel'], { cwd: root, stdio: 'pipe' });
    const entries = readZipEntries(path.join(root, 'dist', 'MeshCentral-EndpointSecurity.zip'));
    const names = entries.map((e) => e.name);
    assert.equal(names[0], 'endpointsecurity/');
    assert.ok(names.every((n) => n.startsWith('endpointsecurity/') && !n.includes('\\')));
    for (const dir of ['lib/', 'modules_meshcore/', 'views/']) {
        const dirIndex = names.indexOf(`endpointsecurity/${dir}`);
        assert.ok(dirIndex > 0, dir);
        assert.ok(names.filter((n) => n.startsWith(`endpointsecurity/${dir}`) && n !== `endpointsecurity/${dir}`).every((n) => names.indexOf(n) > dirIndex), `${dir} entry precedes its files`);
    }
    for (const required of ['endpointsecurity.js', 'config.json', 'LICENSE', 'lib/service.js', 'modules_meshcore/endpointsecurity.js', 'views/endpointsecurity.handlebars']) {
        const entry = entries.find((e) => e.name === `endpointsecurity/${required}`);
        assert.ok(entry, required);
        assert.equal(entries.read(entry).toString('utf8'), fs.readFileSync(path.join(root, required), 'utf8'), `${required} is current`);
    }
    assert.equal(names.some((n) => /test\/|agent\/ps|\.git/.test(n)), false, 'no development files');
});

test('the interface uses MeshCentral classes: Bootstrap in the modern UI, style.css in the classic UI', () => {
    const view = fs.readFileSync(path.join(__dirname, '..', 'views', 'endpointsecurity.handlebars'), 'utf8');
    const start = view.indexOf('function nativeClass(');
    assert.ok(start >= 0, 'nativeClass exists in the view');
    let depth = 0, end = -1;
    for (let i = view.indexOf('{', start); i < view.length; i++) {
        if (view[i] === '{') depth++;
        else if (view[i] === '}' && --depth === 0) { end = i + 1; break; }
    }
    const nativeClass = new Function(`${view.slice(start, end)}\nreturn nativeClass;`)();
    const m = (v, tag, type) => nativeClass(v, tag || 'div', type, 'modern');
    const c = (v, tag, type) => nativeClass(v, tag || 'div', type, 'classic');
    assert.match(m('es-btn primary', 'button'), /\bbtn btn-sm btn-primary\b/);
    assert.match(m('es-btn danger', 'button'), /\bbtn-danger\b/);
    assert.match(m('es-table', 'table'), /\btable table-sm table-hover\b/);
    assert.match(m('es-select', 'select'), /\bform-select\b/);
    assert.match(m('es-badge ok', 'span'), /\bbadge text-bg-success\b/);
    assert.match(m('es-note warn'), /\balert\b.*\balert-warning\b/);
    assert.match(m('es-tabs', 'nav'), /\bnav nav-tabs\b/);
    assert.match(m('', 'input', 'checkbox'), /form-check-input/);
    assert.match(m('es-btn', 'button'), /\bes-btn\b/, 'layout class is kept');
    assert.equal(c('es-btn primary', 'button'), '', 'classic buttons are plain browser buttons');
    assert.match(c('es-tabs', 'nav'), /\bdtab\b/);
    assert.match(c('es-note bad'), /\bwarningbox\b/);
    assert.match(c('', 'th'), /\bstyle3x\b/);
    assert.match(c('', 'h2'), /\bareaHead\b/);
    const layout = view.slice(view.indexOf('<style id="esLayout">'), view.indexOf('</style>'));
    assert.doesNotMatch(layout, /--es-|#[0-9a-f]{6}\b(?![^{]*es-classic)|font-family:\s*var|border-radius/i, 'no plugin palette, fonts or rounded boxes of its own');
});
