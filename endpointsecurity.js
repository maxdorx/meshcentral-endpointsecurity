'use strict';

// MeshCentral Endpoint Security plugin entry point.
// Copyright maxdorx and contributors. Licensed under the Apache License 2.0.

module.exports.endpointsecurity = function endpointSecurityPlugin(pluginHandler) {
    const path = require('path');
    const C = require('./lib/constants');
    const U = require('./lib/util');
    const manifest = require('./config.json');
    const { createService, createHost, agentPlatform } = require('./lib/service');
    // Absolute, because MeshCentral changes Express's global view folder on every
    // plugin page request, possibly while this plugin is awaiting its checks.
    const PAGE_VIEW = path.join(__dirname, 'views', 'endpointsecurity');
    const plugin = {};

    function log(message) { console.log(`[endpointsecurity] ${message}`); }

    let permissionsRegistered = false;
    function registerPermissions() {
        if (permissionsRegistered || typeof pluginHandler.registerPermissions !== 'function') return;
        pluginHandler.registerPermissions(C.PLUGIN, C.PERMISSIONS);
        permissionsRegistered = true;
    }
    registerPermissions();

    const host = createHost(pluginHandler);
    const service = createService({
        host,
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
        host.permissions(user, {}).then(async (check) => {
            if (!user || !check('can_view')) return res.sendStatus(403);
            const nodeid = U.text(req.query.nodeid, 160);
            if (nodeid && !U.isNodeId(nodeid, domain)) return res.sendStatus(400);
            if (nodeid) {
                try { await service.authorizeDeviceView(user, domain, nodeid); }
                catch (error) {
                    if (error.userError) return res.sendStatus(404);
                    throw error;
                }
            }
            res.set({ 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
            res.render(PAGE_VIEW, { layout: false, boot: U.safeJsonForHtml({ mode: nodeid ? 'device' : 'dashboard', nodeid, version: manifest.version }) });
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


    // MeshCentral 1.3.2's Plugin Permissions dialog (My Server > Plugins) has
    // hard-coded light colours, so night mode shows light text on white. Map
    // them to the theme's colours. Shared id: added once by whichever plugin loads first.
    plugin.fixPermissionModal = function fixPermissionModal() {
        if (!document.head || document.getElementById('PluginPermissionDialogFix')) return;
        var style = document.createElement('style');
        style.id = 'PluginPermissionDialogFix';
        style.textContent = 'html[data-bs-theme] #pluginPermModal [style*="background:#fff"] { background: var(--bs-body-bg) !important; color: var(--bs-body-color) !important; }' +
            ' html[data-bs-theme] #pluginPermModal [style*="background:#f8f9fa"] { background: var(--bs-tertiary-bg) !important; }' +
            ' html[data-bs-theme] #pluginPermModal [style*="background:#eee"] { background: var(--bs-secondary-bg) !important; }' +
            ' html[data-bs-theme] #pluginPermModal [style*="#dee2e6"] { border-color: var(--bs-border-color) !important; }' +
            ' html[data-bs-theme] #pluginPermModal [style*="color:#666"] { color: var(--bs-secondary-color) !important; }' +
            ' html:not([data-bs-theme]) body.night #pluginPermModal [style*="background:#fff"] { background: #2b2b2b !important; color: #ddd !important; }' +
            ' html:not([data-bs-theme]) body.night #pluginPermModal [style*="background:#f8f9fa"], html:not([data-bs-theme]) body.night #pluginPermModal [style*="background:#eee"] { background: #383838 !important; }' +
            ' html:not([data-bs-theme]) body.night #pluginPermModal [style*="color:#666"] { color: #aaa !important; }';
        document.head.appendChild(style);
    };

    plugin.onWebUIStartupEnd = function onWebUIStartupEnd() {
        pluginHandler.endpointsecurity.fixPermissionModal();
        pluginHandler.endpointsecurity.installNavigation();
        try {
            var params = new URLSearchParams(window.location.search);
            var lastPage43 = null;
            try { lastPage43 = window.localStorage.getItem('meshcentral.page43plugin'); } catch (error) { /* Storage can be disabled. */ }
            var otherMarker = function (mine) { return ['endpointsecurity', 'inventoryplugin', 'scripttaskplugin', 'inventorytab', 'inventoryasset'].some(function (name) { return name.indexOf(mine) !== 0 && params.has(name); }); };
            if (params.get('viewmode') === '43' && (params.get('endpointsecurity') === '1' || (lastPage43 === 'endpointsecurity' && !otherMarker('endpointsecurity')))) pluginHandler.endpointsecurity.openSecurity();
            // MeshCentral's sign-in redirect keeps viewmode=43 but drops each plugin's
            // own URL parameter. The plugin that was open last reopens itself (see
            // rememberPage43); the shared plugin page is never left empty.
            if (params.get('viewmode') === '43') window.setTimeout(function () {
                var frame = document.getElementById('p43iframe');
                var current = -1;
                try { current = xxcurrentView; } catch (error) { /* Host page state is best effort. */ }
                if (current === 43 && frame && !frame.getAttribute('src') && typeof go === 'function') go(1);
            }, 2500);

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

    // Security is shown in MeshCentral's plugin page (43). While it is open,
    // the page looks like a top-level page: its own menu entry selected, no
    // "My Server Plugins" header, back button or My Server sub-menu, and a
    // heading styled like "My Devices". This is done with a class on <body>
    // and one stylesheet, never by editing MeshCentral's elements, because
    // other plugins on page 43 save and restore those elements' styles.
    plugin.setPageChrome = function setPageChrome(enabled) {
        var page = document.getElementById('p43');
        if (!page || !document.body) return;
        if (!document.getElementById('EndpointSecurityHostStyle')) {
            var style = document.createElement('style');
            style.id = 'EndpointSecurityHostStyle';
            style.textContent = 'body.endpointsecurity-page #p43 > h1:not([id$="Title"]), body.endpointsecurity-page #p43BackButton, body.endpointsecurity-page #ServerSubMenuSpan { display: none !important; }' +
                ' body:not(.endpointsecurity-page) #EndpointSecuritySubMenuSpan, body:not(.endpointsecurity-page) #p43EndpointSecurityTitle { display: none !important; } #EndpointSecuritySubMenuSpan td.topbar_td { padding-left: 8px; padding-right: 8px; }';
            document.head.appendChild(style);
        }
        if (!document.getElementById('p43EndpointSecurityTitle')) {
            var modern = Boolean(document.getElementById('theme-stylesheet'));
            var title = document.createElement(modern ? 'div' : 'h1');
            title.id = 'p43EndpointSecurityTitle';
            if (modern) title.className = 'fs-4 fw-bold';
            title.textContent = 'Security';
            page.insertBefore(title, document.getElementById('p43iframe'));
        }
        document.body.classList.toggle('endpointsecurity-page', enabled === true);
        if (!enabled) return;
        var clearOthers = function () {
            var names = ['MyDevices', 'MyAccount', 'MyEvents', 'MyFiles', 'MyUsers', 'MyServer', 'Inventory', 'ScriptTask'];
            for (var j = 0; j < names.length; j++) {
                var m = document.getElementById('MainMenu' + names[j]);
                if (m) m.classList.remove('fullselect', 'semiselect', 'style3sel');
                var l = document.getElementById('LeftMenu' + names[j]);
                if (l) l.classList.remove('lbbuttonsel', 'lbbuttonsel2', 'active');
            }
        };
        clearOthers();
        // Other plugins update their own menu entries right after a page change.
        setTimeout(clearOthers, 0);
    };

    // The Security page's sections (Devices, Recovery keys, ...) appear in a
    // sub-menu row under the main menu, built like MeshCentral's own sub-menus.
    // A click is passed to the page in the frame.
    plugin.setSubMenu = function setSubMenu(tabs, active) {
        var span = document.getElementById('EndpointSecuritySubMenuSpan');
        var server = document.getElementById('ServerSubMenuSpan');
        if (!span) {
            if (!server || !server.parentNode) return false;
            span = document.createElement('div');
            span.id = 'EndpointSecuritySubMenuSpan';
            span.innerHTML = '<table cellpadding="0" cellspacing="0" class="style1"><tr></tr></table>';
            server.parentNode.insertBefore(span, server.nextSibling);
        }
        var row = span.querySelector('tr');
        while (row.firstChild) row.removeChild(row.firstChild);
        if (!tabs || !tabs.length) { span.style.display = 'none'; setTimeout(pluginHandler.endpointsecurity.fitSecurityFrame, 0); return true; }
        tabs.forEach(function (tab) {
            var cell = document.createElement('td');
            cell.tabIndex = 0;
            cell.className = 'topbar_td ' + (tab.id === active ? 'style3sel' : 'style3x');
            cell.textContent = tab.label;
            var select = function () {
                var frame = document.getElementById('p43iframe');
                try { frame.contentWindow.EndpointSecurityApp.selectTab(tab.id); } catch (error) { /* Frame not ready. */ }
            };
            cell.onmouseup = select;
            cell.onkeypress = function (event) { if (event.key === 'Enter') select(); };
            row.appendChild(cell);
        });
        var end = document.createElement('td');
        end.className = 'topbar_td_end style3';
        end.innerHTML = '&nbsp;';
        row.appendChild(end);
        span.style.display = '';
        setTimeout(pluginHandler.endpointsecurity.fitSecurityFrame, 0);
        setTimeout(pluginHandler.endpointsecurity.fitSecurityFrame, 0);
        return true;
    };

    plugin.setSecuritySelected = function setSecuritySelected(enabled) {
        var top = document.getElementById('MainMenuEndpointSecurity');
        if (top) { top.classList.remove('style3sel', 'fullselect', 'semiselect'); if (enabled) top.classList.add('fullselect'); }
        var left = document.getElementById('LeftMenuEndpointSecurity');
        if (left) { left.classList.remove('lbbuttonsel', 'lbbuttonsel2', 'active'); if (enabled) left.classList.add('lbbuttonsel2', 'active'); }
        pluginHandler.endpointsecurity.setPageChrome(enabled === true);
        try {
            var url = new URL(window.location.href);
            if (enabled) { url.searchParams.set('viewmode', '43'); url.searchParams.set('endpointsecurity', '1'); }
            else url.searchParams.delete('endpointsecurity');
            window.history.replaceState({}, document.title, url.pathname + url.search + url.hash);
        } catch (error) { /* History updates are best effort. */ }
    };

    // The plugin frame fills the window below the menus. MeshCentral rewrites
    // the frame's inline height when its layout changes (footer, menus), and
    // the sub-menu row appears after the page opens, so the fit is reapplied
    // whenever the frame's style or source changes.
    plugin.fitSecurityFrame = function fitSecurityFrame() {
        var frame = document.getElementById('p43iframe');
        if (!frame) return;
        if ((frame.getAttribute('src') || '').indexOf('pin=endpointsecurity') < 0) {
            if (frame.getAttribute('data-endpointsecurity-fit') === '1') { frame.removeAttribute('data-endpointsecurity-fit'); frame.style.maxHeight = ''; }
            return;
        }
        var top = frame.getBoundingClientRect().top;
        var height = Math.max(320, Math.floor(window.innerHeight - Math.max(0, top))) + 'px';
        frame.setAttribute('data-endpointsecurity-fit', '1');
        if (frame.style.height !== height) frame.style.height = height;
        if (frame.style.maxHeight !== height) frame.style.maxHeight = height;
        if (frame.getAttribute('data-endpointsecurity-watch') !== '1') {
            frame.setAttribute('data-endpointsecurity-watch', '1');
            try {
                new MutationObserver(function () { setTimeout(pluginHandler.endpointsecurity.fitSecurityFrame, 0); })
                    .observe(frame, { attributes: true, attributeFilter: ['style', 'src'] });
            } catch (error) { /* Older browsers keep the fit from page open and resize. */ }
        }
    };

    plugin.openSecurity = function openSecurity() {
        if (typeof goPlugin !== 'function') return false;
        goPlugin('endpointsecurity', 'Security');
        try { window.localStorage.setItem('meshcentral.page43plugin', 'endpointsecurity'); } catch (error) { /* Storage can be disabled. */ }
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

    // MeshCentral rebuilds the device tabs synchronously. Serialize just the
    // platform fields from its agent table and reuse the server's classifier.
    plugin.deviceAgentPlatform = host.agentPlatform;
    plugin.deviceAgentPlatform.toString = function () {
        const table = pluginHandler.parent.meshAgentsArchitectureNumbers || {};
        const platforms = Object.fromEntries(Object.entries(table)
            .filter(([, agent]) => agent && agent.platform)
            .map(([id, agent]) => [id, { platform: agent.platform }]));
        return `function (node) { return (${agentPlatform.toString()})(node, ${JSON.stringify(platforms)}); }`;
    };

    plugin.onDeviceRefreshEnd = function onDeviceRefreshEnd(nodeid) {
        var node = typeof getNodeFromId === 'function' ? getNodeFromId(nodeid) : null;
        if (pluginHandler.endpointsecurity.deviceAgentPlatform(node) !== 'windows') return;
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
        'fixPermissionModal',
        'installNavigation',
        'setPageChrome',
        'setSubMenu',
        'setSecuritySelected',
        'fitSecurityFrame',
        'openSecurity',
        'goPageStart',
        'deviceAgentPlatform',
        'onDeviceRefreshEnd',
        'receiveMessage'
    ];

    return plugin;
};
