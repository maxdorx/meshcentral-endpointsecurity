'use strict';

// Operation catalog and parameter validation.
//
// Every browser-initiated operation is described here: which plugin
// permission and device-group rights it needs, its risk, whether it may run
// in bulk or be queued for an offline device, and what confirmation the
// server requires. Parameters are validated and rebuilt from scratch, so no
// unexpected field ever reaches a device.

const net = require('net');
const C = require('./constants');
const { UserError, text, isPlainObject } = require('./util');
const { normalizeMountPoint } = require('./recoverykey');

const R = C.RIGHTS;

// confirm: 'none' | 'confirm' (confirm:true) | phrase (confirmText must match)
const CATALOG = Object.freeze({
    'refresh': { permission: 'can_refresh', rights: 0, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Refresh security status' },
    'bitlocker.escrow': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Escrow recovery keys' },
    'bitlocker.enable': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'high', bulk: false, queue: false, confirm: 'ENABLE BITLOCKER', label: 'Enable BitLocker' },
    'bitlocker.enableOs': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'high', bulk: true, queue: false, confirm: 'ENABLE BITLOCKER', label: 'Enable BitLocker on the OS volume' },
    'bitlocker.disable': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'critical', bulk: false, queue: false, confirm: 'DISABLE BITLOCKER', label: 'Disable BitLocker (decrypt)' },
    'bitlocker.suspend': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Suspend BitLocker' },
    'bitlocker.resume': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Resume BitLocker' },
    'bitlocker.rotate': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Rotate recovery password' },
    'bitlocker.enableAutoUnlock': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'low', bulk: false, queue: false, confirm: 'none', label: 'Enable automatic unlock' },
    'bitlocker.backupToAD': { permission: 'can_manage_bitlocker', rights: R.REMOTECOMMAND, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Back up recovery passwords to Active Directory' },
    'tpm.initialize': { permission: 'can_manage_tpm', rights: R.REMOTECOMMAND, risk: 'medium', bulk: false, queue: false, confirm: 'confirm', label: 'Prepare (initialize) TPM' },
    'tpm.enableAutoProvisioning': { permission: 'can_manage_tpm', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Enable TPM auto-provisioning' },
    'defender.updateSignatures': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Update Defender signatures' },
    'defender.scan': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'low', bulk: true, queue: true, confirm: 'none', label: 'Start Defender scan' },
    'defender.setPreference': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Change Defender setting' },
    'defender.exclusion': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Change Defender exclusion' },
    'defender.asr': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: false, confirm: 'confirm', label: 'Configure ASR rule' },
    'defender.removeThreats': { permission: 'can_manage_defender', rights: R.REMOTECOMMAND, risk: 'medium', bulk: true, queue: true, confirm: 'confirm', label: 'Remove active threats' },
    'firewall.rules': { permission: 'can_view', rights: 0, risk: 'low', bulk: false, queue: false, confirm: 'none', label: 'List firewall rules', readOnly: true },
    'firewall.setProfile': { permission: 'can_manage_firewall', rights: R.REMOTECOMMAND, risk: 'high', bulk: true, queue: false, confirm: 'confirm', label: 'Change firewall profile' },
    'firewall.createRule': { permission: 'can_manage_firewall', rights: R.REMOTECOMMAND, risk: 'high', bulk: true, queue: false, confirm: 'confirm', label: 'Create firewall rule' },
    'firewall.updateRule': { permission: 'can_manage_firewall', rights: R.REMOTECOMMAND, risk: 'high', bulk: false, queue: false, confirm: 'confirm', label: 'Change firewall rule' },
    'firewall.deleteRule': { permission: 'can_manage_firewall', rights: R.REMOTECOMMAND, risk: 'high', bulk: false, queue: false, confirm: 'confirm', label: 'Delete firewall rule' }
});

function requireMount(params) {
    const mountPoint = normalizeMountPoint(params.mountPoint);
    if (!mountPoint) throw new UserError('A valid volume (for example C:) is required.');
    return mountPoint;
}

function list(value, max) {
    let items = value;
    if (typeof items === 'string') items = items.split(',');
    if (items === undefined || items === null) return [];
    if (!Array.isArray(items)) throw new UserError('Expected a list.');
    const result = items.map((item) => text(item, 120)).filter(Boolean);
    if (result.length > max) throw new UserError(`At most ${max} entries are allowed.`);
    return result;
}

const PORT_KEYWORDS = ['RPC', 'RPCEPMap', 'IPHTTPS', 'IPHTTPSIn', 'IPHTTPSOut', 'Teredo', 'PlayToDiscovery', 'mDNS', 'DHCP'];
const ADDRESS_KEYWORDS = ['LocalSubnet', 'LocalSubnet4', 'LocalSubnet6', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice', 'CaptivePortal'];

function validPort(item) {
    if (item === 'Any' || PORT_KEYWORDS.includes(item)) return true;
    const range = item.match(/^(\d{1,5})-(\d{1,5})$/);
    if (range) return Number(range[1]) >= 1 && Number(range[2]) <= 65535 && Number(range[1]) <= Number(range[2]);
    return /^\d{1,5}$/.test(item) && Number(item) >= 1 && Number(item) <= 65535;
}

function validAddress(item) {
    if (item === 'Any' || ADDRESS_KEYWORDS.includes(item)) return true;
    const cidr = item.match(/^([^/]+)\/(\d{1,3})$/);
    if (cidr) {
        const family = net.isIP(cidr[1]);
        return family !== 0 && Number(cidr[2]) <= (family === 4 ? 32 : 128);
    }
    const range = item.match(/^([^-]+)-([^-]+)$/);
    if (range) return net.isIP(range[1]) !== 0 && net.isIP(range[1]) === net.isIP(range[2]);
    return net.isIP(item) !== 0;
}

function validProgram(value) {
    if (value === 'Any') return true;
    return value.length <= 260 && !/["'<>|*?\u0000-\u001f]/.test(value) && /^([A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\)/.test(value);
}

function anyList(items) { return items.length === 0 ? ['Any'] : (items.includes('Any') ? ['Any'] : items); }

function validateRule(input, partial) {
    if (!isPlainObject(input)) throw new UserError('Rule details are required.');
    const rule = {};
    if (!partial || input.displayName !== undefined) {
        rule.displayName = text(input.displayName, 200);
        if (!rule.displayName) throw new UserError('A rule name is required.');
    }
    if (input.description !== undefined) rule.description = text(input.description, 500);
    if (!partial || input.direction !== undefined) {
        if (!['Inbound', 'Outbound'].includes(input.direction)) throw new UserError('Direction must be Inbound or Outbound.');
        rule.direction = input.direction;
    }
    if (!partial || input.action !== undefined) {
        if (!['Allow', 'Block'].includes(input.action)) throw new UserError('Action must be Allow or Block.');
        rule.action = input.action;
    }
    if (!partial || input.enabled !== undefined) rule.enabled = input.enabled !== false;
    if (!partial || input.profiles !== undefined) {
        const profiles = list(input.profiles, 3);
        if (profiles.some((p) => !C.FIREWALL_PROFILES.includes(p) && p !== 'Any')) throw new UserError('Unknown firewall profile.');
        rule.profiles = profiles.length === 0 || profiles.includes('Any') ? ['Any'] : profiles;
    }
    if (!partial || input.protocol !== undefined) {
        const protocol = text(input.protocol || 'Any', 10);
        if (!['TCP', 'UDP', 'ICMPv4', 'ICMPv6', 'Any'].includes(protocol) && !(/^\d{1,3}$/.test(protocol) && Number(protocol) <= 255)) throw new UserError('Unsupported protocol.');
        rule.protocol = protocol;
    }
    for (const key of ['localPorts', 'remotePorts']) {
        if (partial && input[key] === undefined) continue;
        const items = list(input[key], 50);
        if (items.some((item) => !validPort(item))) throw new UserError('Ports must be numbers, ranges such as 5000-5100, or Any.');
        rule[key] = anyList(items);
    }
    const protocol = rule.protocol || (partial ? null : 'Any');
    if (protocol && !['TCP', 'UDP', '6', '17'].includes(protocol)) {
        for (const key of ['localPorts', 'remotePorts']) {
            if (rule[key] && !(rule[key].length === 1 && rule[key][0] === 'Any')) throw new UserError('Ports can only be set for TCP or UDP rules.');
        }
    }
    for (const key of ['localAddresses', 'remoteAddresses']) {
        if (partial && input[key] === undefined) continue;
        const items = list(input[key], 100);
        if (items.some((item) => !validAddress(item))) throw new UserError('Addresses must be IP addresses, subnets, ranges, keywords or Any.');
        rule[key] = anyList(items);
    }
    if (!partial || input.program !== undefined) {
        const program = text(input.program || 'Any', 260);
        if (!validProgram(program)) throw new UserError('The program must be Any or an absolute path without quotes or wildcards.');
        rule.program = program;
    }
    if (!partial || input.service !== undefined) {
        const service = text(input.service || 'Any', 80);
        if (service !== 'Any' && service !== '*' && !/^[A-Za-z0-9_.\- ]{1,80}$/.test(service)) throw new UserError('Invalid service name.');
        rule.service = service;
    }
    if (partial && Object.keys(rule).length === 0) throw new UserError('No rule change was supplied.');
    return rule;
}

function validateExclusion(params) {
    const action = params.action === 'remove' ? 'remove' : params.action === 'add' ? 'add' : null;
    const kind = ['path', 'extension', 'process', 'ip'].includes(params.kind) ? params.kind : null;
    const value = text(params.value, 260);
    if (!action || !kind || !value) throw new UserError('Choose add or remove, an exclusion type and a value.');
    if (kind === 'extension' && !/^\.?[A-Za-z0-9_\-]{1,20}$/.test(value)) throw new UserError('Invalid file extension.');
    if (kind === 'ip' && !validAddress(value)) throw new UserError('Invalid IP address or subnet.');
    if ((kind === 'path' || kind === 'process') && /[\u0000-\u001f"<>|]/.test(value)) throw new UserError('Invalid path.');
    if (action === 'add' && (kind === 'path' || kind === 'process')) {
        // Refuse exclusions that switch scanning off for whole drives or everything.
        const v = value.replace(/\//g, '\\');
        if (/^\*+$/.test(v) || /^[A-Za-z]:\\?\**$/.test(v) || /^%[A-Za-z]+%\\?\**$/.test(v) || /^\\\\\*/.test(v)) throw new UserError('Excluding an entire drive or every file is not allowed.');
    }
    return { action, kind, value };
}

function validateParams(op, input) {
    const params = isPlainObject(input) ? input : {};
    switch (op) {
        case 'refresh':
        case 'tpm.initialize':
        case 'tpm.enableAutoProvisioning':
        case 'defender.updateSignatures':
        case 'defender.removeThreats':
            return {};
        case 'bitlocker.escrow':
            return params.mountPoint ? { mountPoint: requireMount(params) } : {};
        case 'bitlocker.enable': {
            const method = C.ENABLE_METHODS.includes(params.encryptionMethod) ? params.encryptionMethod : 'XtsAes256';
            return { mountPoint: requireMount(params), encryptionMethod: method, usedSpaceOnly: params.usedSpaceOnly !== false };
        }
        case 'bitlocker.enableOs': {
            const method = C.ENABLE_METHODS.includes(params.encryptionMethod) ? params.encryptionMethod : 'XtsAes256';
            return { encryptionMethod: method, usedSpaceOnly: params.usedSpaceOnly !== false };
        }
        case 'bitlocker.disable':
        case 'bitlocker.resume':
        case 'bitlocker.rotate':
        case 'bitlocker.enableAutoUnlock':
            return { mountPoint: requireMount(params) };
        case 'bitlocker.backupToAD':
            return params.mountPoint ? { mountPoint: requireMount(params) } : {};
        case 'bitlocker.suspend': {
            const count = Number(params.rebootCount);
            if (!Number.isInteger(count) || count < 0 || count > 15) throw new UserError('Reboot count must be 0 to 15 (0 suspends until resumed).');
            if (count === 0 && params.indefinite !== true) throw new UserError('Suspending until manually resumed must be confirmed explicitly.');
            return { mountPoint: requireMount(params), rebootCount: count };
        }
        case 'defender.scan': {
            const scanType = ['QuickScan', 'FullScan', 'CustomScan'].includes(params.scanType) ? params.scanType : 'QuickScan';
            const result = { scanType };
            if (scanType === 'CustomScan') {
                result.path = text(params.path, 260);
                if (!/^[A-Za-z]:\\/.test(result.path) || /[\u0000-\u001f"<>|*?]/.test(result.path)) throw new UserError('A custom scan needs an absolute local path.');
            }
            return result;
        }
        case 'defender.setPreference': {
            const rule = C.DEFENDER_PREFERENCES[params.name];
            if (!rule) throw new UserError('That Defender setting is not managed by Endpoint Security.');
            let value = params.value;
            if (rule.kind === 'bool') { if (typeof value !== 'boolean') throw new UserError('A true or false value is required.'); }
            else {
                value = Number(value);
                if (!Number.isInteger(value)) throw new UserError('A whole number is required.');
                if (rule.kind === 'enum' && !rule.values.includes(value)) throw new UserError('Unsupported value.');
                if (rule.kind === 'int' && (value < rule.min || value > rule.max)) throw new UserError('Value out of range.');
            }
            return { name: params.name, value };
        }
        case 'defender.exclusion':
            return validateExclusion(params);
        case 'defender.asr': {
            const ruleId = text(params.ruleId, 40).toLowerCase();
            const rule = C.ASR_RULES.find((item) => item.id === ruleId);
            if (!rule) throw new UserError('Unknown ASR rule.');
            if (!C.ASR_ACTION_NAMES.includes(params.action)) throw new UserError('ASR action must be Disabled, Enabled, AuditMode or Warn.');
            if (params.action === 'Warn' && !rule.warn) throw new UserError('This ASR rule does not support Warn mode.');
            return { ruleId, action: params.action };
        }
        case 'firewall.rules':
            return { direction: ['Inbound', 'Outbound'].includes(params.direction) ? params.direction : '', search: text(params.search, 100), limit: 3000 };
        case 'firewall.setProfile': {
            const profiles = list(params.profiles, 3);
            if (profiles.length === 0 || profiles.some((p) => !C.FIREWALL_PROFILES.includes(p))) throw new UserError('Choose one or more of Domain, Private and Public.');
            const result = { profiles, ensureAgentRule: params.ensureAgentRule === true };
            for (const key of ['enabled', 'notifyOnListen', 'logBlocked', 'logAllowed']) if (typeof params[key] === 'boolean') result[key] = params[key];
            for (const key of ['defaultInboundAction', 'defaultOutboundAction']) {
                if (params[key] === undefined || params[key] === null || params[key] === '') continue;
                if (!['Block', 'Allow', 'NotConfigured'].includes(params[key])) throw new UserError('Default actions must be Block, Allow or NotConfigured.');
                result[key] = params[key];
            }
            if (Object.keys(result).length <= 2) throw new UserError('No profile setting was changed.');
            return result;
        }
        case 'firewall.createRule':
            return { rule: validateRule(params.rule, false), acknowledgeRemoteAccess: params.acknowledgeRemoteAccess === true };
        case 'firewall.updateRule': {
            const name = text(params.name, 260);
            if (!name) throw new UserError('Choose a rule.');
            return { name, rule: validateRule(params.rule, true), acknowledgeRemoteAccess: params.acknowledgeRemoteAccess === true };
        }
        case 'firewall.deleteRule': {
            const name = text(params.name, 260);
            if (!name) throw new UserError('Choose a rule.');
            return { name, acknowledgeRemoteAccess: params.acknowledgeRemoteAccess === true };
        }
        default:
            throw new UserError('Unsupported operation.');
    }
}

function checkConfirmation(op, command) {
    const def = CATALOG[op];
    if (!def || def.confirm === 'none') return;
    if (def.confirm === 'confirm') {
        if (command.confirm !== true) throw new UserError('This operation must be confirmed.', 'confirm-required');
        return;
    }
    if (command.confirmText !== def.confirm) throw new UserError(`Type ${def.confirm} to confirm this operation.`, 'confirm-required');
}

function catalogForBrowser() {
    const result = {};
    for (const op of Object.keys(CATALOG)) {
        const def = CATALOG[op];
        result[op] = { label: def.label, permission: def.permission, risk: def.risk, bulk: def.bulk, queue: def.queue, confirm: def.confirm };
    }
    return result;
}

module.exports = { CATALOG, validateParams, validateRule, validateExclusion, checkConfirmation, catalogForBrowser };
