'use strict';

// Developer tool: run one agent operation locally on Windows using the exact
// script text and bootstrap compiled into modules_meshcore/endpointsecurity.js.
// Only read-only operations run unless --allow-mutation is given.
//
//   node scripts/dev-run-op.js collect
//   node scripts/dev-run-op.js firewall.rules '{"direction":"Inbound","limit":20}'

const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { execFileSync } = require('child_process');

const READ_ONLY = new Set(['collect', 'firewall.rules']);

function loadModule() {
    const source = fs.readFileSync(path.resolve(__dirname, '..', 'modules_meshcore', 'endpointsecurity.js'), 'utf8');
    const sandbox = { module: { exports: {} }, require() { throw new Error('not available'); }, process: { platform: 'linux' }, Buffer, Math, JSON, setTimeout, clearTimeout };
    vm.runInNewContext(source + '\nmodule.exports.__internals = { PRELUDE: PRELUDE, SCRIPTS: SCRIPTS, OPS: OPS };', sandbox);
    return sandbox.module.exports.__internals;
}

function run(op, params) {
    const { PRELUDE, SCRIPTS, OPS } = loadModule();
    if (!OPS[op] || !OPS[op].family) throw new Error(`Unknown script operation: ${op}`);
    const file = path.join(os.tmpdir(), `es-dev-${process.pid}.ps1`);
    fs.writeFileSync(file, PRELUDE + '\r\n' + SCRIPTS[OPS[op].family]);
    const paramsB64 = Buffer.from(JSON.stringify(params || {})).toString('base64');
    const bootstrap = `$EsParamsB64='${paramsB64}'; $EsOp='${op}'; $EsScript=[IO.File]::ReadAllText('${file.replace(/'/g, "''")}'); . ([ScriptBlock]::Create($EsScript))`;
    try {
        const stdout = execFileSync(path.join(process.env.windir, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
            ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '-'],
            { input: bootstrap + '\r\nexit\r\n', encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 300000 });
        const start = stdout.indexOf('@@ESJSON@@');
        const end = stdout.lastIndexOf('@@ESJSON@@');
        if (start < 0 || end <= start) throw new Error('No result markers in output:\n' + stdout.slice(0, 2000));
        return JSON.parse(stdout.slice(start + 10, end));
    } finally {
        try { fs.unlinkSync(file); } catch (error) { /* ignore */ }
    }
}

if (require.main === module) {
    const op = process.argv[2];
    const params = process.argv[3] ? JSON.parse(process.argv[3]) : {};
    if (!READ_ONLY.has(op) && !process.argv.includes('--allow-mutation')) {
        console.error(`${op} changes device state. Pass --allow-mutation to run it on this machine.`);
        process.exit(2);
    }
    const started = Date.now();
    const result = run(op, params);
    console.log(JSON.stringify(result, null, 2));
    console.error(`Completed in ${Date.now() - started} ms`);
}

module.exports = { run, loadModule };
