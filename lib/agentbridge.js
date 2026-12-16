'use strict';

// Request/response transport to the Endpoint Security agent module over the
// existing MeshAgent control channel. Each request carries a random 128-bit
// id; a reply is accepted only from the same node the request was sent to.

const crypto = require('crypto');
const C = require('./constants');

class AgentError extends Error {
    constructor(message, code, data) { super(message); this.code = code || 'agent-error'; this.data = data || null; this.userError = true; }
}

function createAgentBridge(options) {
    const getAgent = options.getAgent;          // nodeid -> agent connection or null
    const log = options.log || (() => {});
    const pending = new Map();
    const defaultTimeout = options.timeoutMs || 180000;

    function isOnline(nodeid) { return Boolean(getAgent(nodeid)); }

    function request(nodeid, op, params, requestOptions) {
        const agent = getAgent(nodeid);
        if (!agent) return Promise.reject(new AgentError('The device is offline.', 'offline'));
        const payload = JSON.stringify(params || {});
        if (Buffer.byteLength(payload) > C.LIMITS.maxParamsBytes) return Promise.reject(new AgentError('The operation parameters are too large.', 'invalid-params'));
        const rid = crypto.randomBytes(16).toString('hex');
        const timeoutMs = (requestOptions && requestOptions.timeoutMs) || defaultTimeout;
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                pending.delete(rid);
                reject(new AgentError('The device did not answer in time. If the Endpoint Security plugin was installed or updated recently, the agent may still be receiving its updated core.', 'timeout'));
            }, timeoutMs);
            if (timer.unref) timer.unref();
            pending.set(rid, { nodeid, op, resolve, reject, timer, startedAt: Date.now() });
            try {
                agent.send(JSON.stringify({ action: 'plugin', plugin: C.PLUGIN, pluginaction: 'run', rid, op, params: params || {}, pv: C.PROTOCOL_VERSION }));
            } catch (error) {
                clearTimeout(timer);
                pending.delete(rid);
                reject(new AgentError('Sending the request to the device failed.', 'send-failed'));
            }
        });
    }

    // Called for agent-originated plugin messages. agentNodeId is the
    // authenticated node id of the sending connection (agent.dbNodeKey).
    function handleAgentMessage(command, agentNodeId) {
        if (!command || command.pluginaction !== 'result' || typeof command.rid !== 'string') return false;
        const entry = pending.get(command.rid);
        if (!entry) return false;
        if (entry.nodeid !== agentNodeId) {
            log(`Ignored a result for ${entry.nodeid} sent by ${agentNodeId}.`);
            return false;
        }
        pending.delete(command.rid);
        clearTimeout(entry.timer);
        const meta = { moduleVersion: typeof command.mv === 'string' ? command.mv.slice(0, 20) : null, protocol: command.pv };
        if (command.ok === true) entry.resolve({ data: command.data || {}, meta });
        else entry.reject(new AgentError(typeof command.error === 'string' ? command.error.slice(0, 1000) : 'The operation failed on the device.', typeof command.code === 'string' ? command.code.slice(0, 40) : 'agent-error', command.data || null));
        return true;
    }

    function shutdown() {
        for (const [rid, entry] of pending) {
            clearTimeout(entry.timer);
            entry.reject(new AgentError('The plugin is shutting down.', 'shutdown'));
            pending.delete(rid);
        }
    }

    return { request, handleAgentMessage, isOnline, shutdown, pendingCount: () => pending.size };
}

module.exports = { createAgentBridge, AgentError };
