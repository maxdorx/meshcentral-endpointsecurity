'use strict';

// MeshCentral Endpoint Security plugin entry point.
// Copyright maxdorx and contributors. Licensed under the Apache License 2.0.

module.exports.endpointsecurity = function endpointSecurityPlugin(pluginHandler) {
    const C = require('./lib/constants');
    const U = require('./lib/util');
    const manifest = require('./config.json');
    const { createService, createHost } = require('./lib/service');
    const plugin = {};

    function log(message) { console.log(`[endpointsecurity] ${message}`); }

    let permissionsRegistered = false;
    function registerPermissions() {
        if (permissionsRegistered || typeof pluginHandler.registerPermissions !== 'function') return;
        pluginHandler.registerPermissions(C.PLUGIN, C.PERMISSIONS);
        permissionsRegistered = true;
    }
    registerPermissions();

    const service = createService({
        host: createHost(pluginHandler),
        version: manifest.version,
        log,
        isActive: () => !pluginHandler.plugins || !pluginHandler.plugins[C.PLUGIN] || pluginHandler.plugins[C.PLUGIN] === plugin
    });
    plugin.service = service;

    function sendToSession(session, message) {
        try {
            session.ws.send(JSON.stringify(Object.assign({ action: 'plugin', plugin: C.PLUGIN, method: 'receiveMessage' }, message)));
        } catch (error) { /* The browser disconnected. */ }
    }

    plugin.server_startup = function serverStartup() {
        registerPermissions();
        service.start();
    };

    // Messages from browsers (session has .user) and from agents (agent
    // connection has .dbNodeKey and no .user).
    plugin.serveraction = function serveraction(command, obj) {
        if (!command || typeof command !== 'object') return;
        if (obj && obj.user == null) {
            if (typeof obj.dbNodeKey === 'string') service.handleAgent(command, obj.dbNodeKey);
            return;
        }
        if (!obj || !obj.user || !obj.domain || !obj.ws) return;
        const requestId = U.text(command.requestId, 128);
        service.handleBrowser(command, obj, (event) => sendToSession(obj, { event: event.event, data: event }))
            .then((result) => sendToSession(obj, { requestId, ok: true, result }))
            .catch((error) => {
                if (!error || !error.userError) log(`Request ${U.text(command.pluginaction, 64)} failed: ${error && error.stack ? error.stack : error}`);
                sendToSession(obj, { requestId, ok: false, error: error && error.userError ? error.message : 'The request failed. See the MeshCentral server log for details.', code: error && error.code || 'error' });
            });
    };

    plugin.handleAdminReq = function handleAdminReq(req, res, user) {
        const domain = user ? user.domain : null;
        Promise.resolve(createHost(pluginHandler).permissions(user, {})).then((check) => {
            if (!user || !check('can_view')) return res.sendStatus(403);
            const nodeid = U.text(req.query.nodeid, 160);
            if (nodeid && !U.isNodeId(nodeid, domain)) return res.sendStatus(400);
            res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
            res.render('endpointsecurity', { layout: false, boot: U.safeJsonForHtml({ mode: nodeid ? 'device' : 'dashboard', nodeid, version: manifest.version }) });
        }).catch((error) => {
            log(`Unable to render the page: ${error.stack || error}`);
            res.sendStatus(500);
        });
    };

    // ------------------------------------------------------------------
    // Browser-side functions. MeshCentral serializes these with
    // Function.prototype.toString into the web UI, so they must be self
    // contained and reach each other through pluginHandler.endpointsecurity.
    // ------------------------------------------------------------------

    plugin.onWebUIStartupEnd = function onWebUIStartupEnd() {
        pluginHandler.endpointsecurity.installNavigation();
        try {
            var params = new URLSearchParams(window.location.search);
            if (params.get('viewmode') === '43' && params.get('endpointsecurity') === '1') pluginHandler.endpointsecurity.openSecurity();
        } catch (error) { /* URL restoration is best effort. */ }
    };

    plugin.installNavigation = function installNavigation() {
        if (!document.getElementById('MainMenuEndpointSecurity')) {
            var row = document.querySelector('#MainMenuSpan tr');
            if (row) {
                var cell = document.createElement('td');
                cell.id = 'MainMenuEndpointSecurity';
                cell.tabIndex = 0;
                cell.className = 'topbar_td style3x';
                cell.textContent = 'Security';
                cell.onmouseup = function () { return pluginHandler.endpointsecurity.openSecurity(); };
                cell.onkeypress = function (event) { if (event.key === 'Enter') pluginHandler.endpointsecurity.openSecurity(); };
                var anchor = document.getElementById('MainMenuInventory') || document.getElementById('MainMenuMyDevices');
                row.insertBefore(cell, anchor && anchor.parentNode === row ? anchor.nextSibling : row.querySelector('.topbar_td_end'));
            }
        }
        if (!document.getElementById('LeftMenuEndpointSecurity')) {
            var devices = document.getElementById('LeftMenuMyDevices');
            if (devices && devices.parentNode) {
                var item = devices.cloneNode(false);
                item.id = 'LeftMenuEndpointSecurity';
                item.title = 'Security';
                item.className = devices.className.replace(/lbbuttonsel2?/g, '').replace(/\bactive\b/g, '');
                item.removeAttribute('data-target');
                item.removeAttribute('onmouseup');
                item.removeAttribute('onkeypress');
                item.innerHTML = '<i class="fa-solid fa-shield-halved me-2"></i>';
                item.onclick = function (event) { if (event) event.preventDefault(); return pluginHandler.endpointsecurity.openSecurity(); };
                var leftAnchor = document.getElementById('LeftMenuInventory') || devices;
                leftAnchor.parentNode.insertBefore(item, leftAnchor.nextSibling);
            }
        }
    };

    plugin.setSecuritySelected = function setSecuritySelected(enabled) {
        var top = document.getElementById('MainMenuEndpointSecurity');
        if (top) { top.classList.toggle('style3sel', enabled === true); if (!enabled) top.classList.remove('fullselect', 'semiselect'); }
        var left = document.getElementById('LeftMenuEndpointSecurity');
        if (left) { left.classList.toggle('active', enabled === true); left.classList.toggle('lbbuttonsel', enabled === true); }
        try {
            var url = new URL(window.location.href);
            if (enabled) { url.searchParams.set('viewmode', '43'); url.searchParams.set('endpointsecurity', '1'); }
            else url.searchParams.delete('endpointsecurity');
            window.history.replaceState({}, document.title, url.pathname + url.search + url.hash);
        } catch (error) { /* History updates are best effort. */ }
    };

    plugin.fitSecurityFrame = function fitSecurityFrame() {
        var frame = document.getElementById('p43iframe');
        if (!frame || (frame.getAttribute('src') || '').indexOf('pin=endpointsecurity') < 0) return;
        var top = frame.getBoundingClientRect().top;
        var height = Math.max(320, Math.floor(window.innerHeight - Math.max(0, top))) + 'px';
        if (frame.style.height !== height) frame.style.height = height;
    };

    plugin.openSecurity = function openSecurity() {
        if (typeof goPlugin !== 'function') return false;
        goPlugin('endpointsecurity', 'Security');
        pluginHandler.endpointsecurity.setSecuritySelected(true);
        setTimeout(pluginHandler.endpointsecurity.fitSecurityFrame, 0);
        if (!window.__endpointSecurityResize) {
            window.__endpointSecurityResize = true;
            window.addEventListener('resize', function () { pluginHandler.endpointsecurity.fitSecurityFrame(); });
        }
        return false;
    };

    plugin.goPageStart = function goPageStart(page) {
        if (page !== 43) pluginHandler.endpointsecurity.setSecuritySelected(false);
        else {
            // Page 43 is shared by all server plugins; only stay selected
            // while it shows Endpoint Security.
            setTimeout(function () {
                var frame = document.getElementById('p43iframe');
                if (frame && (frame.getAttribute('src') || '').indexOf('pin=endpointsecurity') < 0) pluginHandler.endpointsecurity.setSecuritySelected(false);
            }, 0);
        }
    };

    plugin.onDeviceRefreshEnd = function onDeviceRefreshEnd(nodeid) {
        pluginHandler.registerPluginTab({ tabId: 'pluginEndpointSecurity', tabTitle: 'Security' });
        var panel = document.getElementById('pluginEndpointSecurity');
        if (!panel) return;
        var frame = panel.querySelector('iframe.endpointsecurity-frame');
        if (!frame) {
            frame = document.createElement('iframe');
            frame.className = 'endpointsecurity-frame';
            frame.setAttribute('frameborder', '0');
            frame.style.width = '100%';
            frame.style.height = 'calc(100vh - 190px)';
            frame.style.minHeight = '560px';
            panel.appendChild(frame);
        }
        // The tab container is reused across devices; reload on change.
        if (frame.getAttribute('data-nodeid') !== nodeid) {
            frame.setAttribute('data-nodeid', nodeid);
            frame.src = '/pluginadmin.ashx?pin=endpointsecurity&nodeid=' + encodeURIComponent(nodeid);
        }
    };

    plugin.receiveMessage = function receiveMessage(server, message) {
        var frames = [];
        var main = document.getElementById('p43iframe');
        if (main) frames.push(main);
        var embedded = document.querySelectorAll('iframe.endpointsecurity-frame');
        for (var i = 0; i < embedded.length; i++) frames.push(embedded[i]);
        for (var j = 0; j < frames.length; j++) {
            try {
                var app = frames[j].contentWindow && frames[j].contentWindow.EndpointSecurityApp;
                if (app && app.receive(message) === true && message.requestId) break;
            } catch (error) { /* Ignore frames that are loading or cross-origin. */ }
        }
    };

    plugin.exports = [
        'onWebUIStartupEnd',
        'installNavigation',
        'setSecuritySelected',
        'fitSecurityFrame',
        'openSecurity',
        'goPageStart',
        'onDeviceRefreshEnd',
        'receiveMessage'
    ];

    return plugin;
};
