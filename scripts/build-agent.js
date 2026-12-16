'use strict';

// Builds modules_meshcore/endpointsecurity.js from the agent template and
// the PowerShell sources. `node scripts/build-agent.js --check` exits with
// status 1 when the committed module is out of date.

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const FAMILIES = ['collect', 'bitlocker', 'tpm', 'defender', 'firewall'];

function readAscii(file) {
    const text = fs.readFileSync(file, 'utf8').replace(/^﻿/, '').replace(/\r\n/g, '\n');
    const bad = text.search(/[^\x09\x0a\x20-\x7e]/);
    if (bad >= 0) throw new Error(`${path.relative(root, file)} contains a non-ASCII character at offset ${bad}. MeshCentral embeds agent modules as binary strings; keep sources ASCII.`);
    return text;
}

function build() {
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'config.json'), 'utf8'));
    const { PROTOCOL_VERSION } = require('../lib/constants');
    const template = readAscii(path.join(root, 'agent', 'endpointsecurity.template.js'));
    const prelude = readAscii(path.join(root, 'agent', 'ps', '_prelude.ps1'));
    const scripts = {};
    for (const family of FAMILIES) scripts[family] = readAscii(path.join(root, 'agent', 'ps', `${family}.ps1`));
    // Function replacements: PowerShell text is full of `$`, which string
    // replacements would interpret as `$&`, `$'` and similar patterns.
    const output = template
        .replace("'__VERSION__'", () => JSON.stringify(manifest.version))
        .replace('__PROTOCOL__', () => String(PROTOCOL_VERSION))
        .replace('__PRELUDE__', () => JSON.stringify(prelude))
        .replace('__SCRIPTS__', () => JSON.stringify(scripts, null, 1));
    for (const marker of ['__VERSION__', '__PROTOCOL__', '__PRELUDE__', '__SCRIPTS__']) {
        if (output.includes(marker)) throw new Error(`Template marker ${marker} was not replaced.`);
    }
    return output;
}

if (require.main === module) {
    const target = path.join(root, 'modules_meshcore', 'endpointsecurity.js');
    const output = build();
    if (process.argv.includes('--check')) {
        const current = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : '';
        if (current !== output) {
            console.error('modules_meshcore/endpointsecurity.js is out of date. Run `npm run build`.');
            process.exit(1);
        }
        console.log('Agent module is up to date.');
    } else {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, output);
        console.log(`Wrote ${path.relative(root, target)} (${output.length} bytes).`);
    }
}

module.exports = { build, FAMILIES };
