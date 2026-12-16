const test = require('node:test');
const assert = require('node:assert/strict');
const {
    policyEndpoint,
    signOutEndpoint,
    installationFingerprint,
    buildSignInUrl,
    parseAuthCallbackQuery,
    parseExtensionPolicy,
    policyRemovals,
    installedExtensionPayload
} = require('../orgPolicy');
const { renderParts } = require('../ui/paneHtml');

// Mirrors the request body cap in telemetry.js.
const MAX_INVENTORY_JSON = 80 * 1024;

test('policy endpoint and browser sign-in URL derive from the telemetry endpoint', () => {
    assert.equal(
        policyEndpoint('https://www.pkgscan.dev/api/telemetry/dev-guard'),
        'https://www.pkgscan.dev/api/telemetry/dev-guard/policy'
    );
    assert.equal(
        policyEndpoint('http://127.0.0.1:3001/api/telemetry/dev-guard'),
        'http://127.0.0.1:3001/api/telemetry/dev-guard/policy'
    );
    assert.equal(
        signOutEndpoint('http://127.0.0.1:3001/api/telemetry/dev-guard'),
        'http://127.0.0.1:3001/api/telemetry/dev-guard/sign-out'
    );
    assert.equal(
        buildSignInUrl(
            'http://127.0.0.1:3001/api/telemetry/dev-guard',
            'cursor://yeeth.dev-guard/auth',
            'abc123'
        ),
        'http://127.0.0.1:3001/auth/dev-guard?redirect_uri=cursor%3A%2F%2Fyeeth.dev-guard%2Fauth&state=abc123'
    );
});

test('installation fingerprint is a stable hash of machine and IDE', () => {
    const cursor = installationFingerprint('machine-a', 'Cursor');
    const code = installationFingerprint('machine-a', 'Visual Studio Code');
    const other = installationFingerprint('machine-b', 'Cursor');
    assert.equal(cursor, installationFingerprint('machine-a', 'cursor'));
    assert.match(cursor, /^[a-f0-9]{64}$/);
    assert.notEqual(cursor, code);
    assert.notEqual(cursor, other);
    assert.equal(installationFingerprint('', 'Cursor'), null);
});

test('auth URI callback verifies CSRF state and extracts session key', () => {
    const sessionKey = `dg_session_${'ab'.repeat(32)}`;
    assert.deepEqual(
        parseAuthCallbackQuery(`key=${sessionKey}&state=s1`, 's1'),
        { ok: true, sessionKey }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`sessionKey=${sessionKey}&state=s1`, 's1'),
        { ok: false, reason: 'missing_key' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`key=${sessionKey}&state=wrong`, 's1'),
        { ok: false, reason: 'state_mismatch' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('state=s1', 's1'),
        { ok: false, reason: 'missing_key' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`key=${sessionKey}ff&state=s1`, 's1'),
        { ok: false, reason: 'invalid_key' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('key=not-a-session-key&state=s1', 's1'),
        { ok: false, reason: 'invalid_key' }
    );
});

test('auth URI callback is refused when this window started no sign-in', () => {
    for (const query of ['key=attacker_key', 'key=attacker_key&state=', 'key=attacker_key&state=guess']) {
        assert.deepEqual(parseAuthCallbackQuery(query, ''), { ok: false, reason: 'state_mismatch' });
    }
});

test('an unknown policy registry is dropped and open-vsx is normalized', () => {
    const policy = parseExtensionPolicy({
        extensionPolicy: {
            allow: [{ id: 'ok.ext', registry: 'open-vsx' }, { id: 'wide.ext', registry: 'nope' }],
            deny: [{ id: 'bad.ext', registry: 'not-a-registry' }, { id: 'any.ext' }],
            remove: []
        }
    });
    assert.deepEqual(policy.allow, [{ id: 'ok.ext', registry: 'openvsx' }]);
    assert.deepEqual(policy.deny, [{ id: 'any.ext', registry: 'all' }]);
    const removals = policyRemovals(
        [{ id: 'ok.ext', registry: 'openvsx' }, { id: 'wide.ext', registry: 'vscode-marketplace' }],
        policy
    );
    assert.deepEqual(removals.map(ext => ext.id), []);
});

test('a malformed policy body yields empty lists instead of throwing', () => {
    assert.equal(parseExtensionPolicy(null), null);
    assert.equal(parseExtensionPolicy({ extensionPolicy: 'deny-all' }), null);
    const policy = parseExtensionPolicy({
        extensionPolicy: { allow: 'ok.ext', deny: ['Evil.Ext', 42, '../x', null], remove: { id: 'a.b' } }
    });
    assert.deepEqual(policy.allow, []);
    assert.deepEqual(policy.deny, [{ id: 'evil.ext', registry: 'all' }]);
});

test('setup section renders Sign in when signed out and Sign out when signed in', () => {
    const signedOut = renderParts({ status: { signedIn: false }, runs: [] }).setup;
    assert.ok(signedOut.includes('id="signIn"'));
    assert.ok(signedOut.includes('Not signed in'));
    assert.ok(!signedOut.includes('id="signOut"'));

    const signedIn = renderParts({ status: { signedIn: true }, runs: [] }).setup;
    assert.ok(signedIn.includes('id="signOut"'));
    assert.ok(signedIn.includes('Signed in to pkgscan.dev'));
    assert.ok(signedIn.includes('Sharing installed extensions'));
    const telemetryOff = renderParts({ status: { signedIn: true, inventorySync: false }, runs: [] }).setup;
    assert.ok(telemetryOff.includes('Telemetry is off, so your installed extensions are not shared'));
    assert.ok(!signedIn.includes('id="signIn"'));
});

test('deny list removals skip the allow list and builtin extensions', () => {
    const installed = [
        { id: 'evil.ext', packageJSON: { version: '1.0.0' } },
        { id: 'ok.ext', packageJSON: { version: '2.0.0' } },
        { id: 'vscode.git', packageJSON: { isBuiltin: true, version: '1.0.0' } }
    ];
    const removals = policyRemovals(installed, parseExtensionPolicy({
        extensionPolicy: {
            allow: ['ok.ext'],
            deny: ['evil.ext', 'ok.ext'],
            remove: ['evil.ext', 'ok.ext', 'vscode.git']
        }
    }));
    assert.deepEqual(removals.map(ext => ext.id), ['evil.ext']);
});

test('a marketplace deny does not remove the same extension from another marketplace', () => {
    const installed = [
        { id: 'shared.ext', registry: 'cursor-marketplace' },
        { id: 'shared.ext', registry: 'vscode-marketplace' },
        { id: 'shared.ext', source: 'vsix' }
    ];
    const removals = policyRemovals(installed, parseExtensionPolicy({
        extensionPolicy: {
            allow: [],
            deny: [{ id: 'shared.ext', registry: 'cursor-marketplace' }],
            remove: []
        }
    }));
    assert.equal(removals.length, 1);
    assert.equal(removals[0].registry, 'cursor-marketplace');
});

test('installed payload keeps id, version, enablement, install date, hash, and source', () => {
    const hash = 'a'.repeat(64);
    const payload = installedExtensionPayload([
        {
            id: 'ms-python.python',
            packageJSON: { version: '2024.1.0', displayName: 'Python' },
            enabled: true,
            installedAt: '2026-01-02T00:00:00.000Z',
            sha256: hash.toUpperCase(),
            source: 'gallery',
            registry: 'cursor-marketplace'
        },
        { id: 'gone.ext', packageJSON: { version: '1.0.0' }, source: 'unknown', sha256: 'nope' },
        { id: 'local.vsix', packageJSON: { version: '1.0.0' }, source: 'vsix', registry: 'vscode-marketplace' },
        { id: '../secret', packageJSON: { version: '1' } }
    ]);
    assert.deepEqual(payload, [
        {
            id: 'ms-python.python',
            version: '2024.1.0',
            enabled: true,
            installedAt: '2026-01-02T00:00:00.000Z',
            sha256: hash,
            source: 'gallery',
            registry: 'cursor-marketplace'
        },
        { id: 'gone.ext', version: '1.0.0', enabled: true },
        { id: 'local.vsix', version: '1.0.0', enabled: true, source: 'vsix' }
    ]);
});

test('installed payload includes every extension past the old 200 row cap', () => {
    const extensions = Array.from({ length: 201 }, (_, i) => ({
        id: `pub.ext${i}`,
        packageJSON: { version: '1.0.0' }
    }));
    assert.equal(installedExtensionPayload(extensions).length, 201);
});

test('telemetry flush omits the session key and extensions when the key is empty, and attaches them with GET policy when set', async () => {
    const Module = require('module');
    const vscodeStub = {
        version: '1.145.1',
        UIKind: { Desktop: 1, Web: 2 },
        env: {
            appName: 'Cursor',
            appHost: 'desktop',
            uiKind: 1,
            isTelemetryEnabled: true,
            machineId: 'machine-a'
        },
        workspace: {
            getConfiguration: () => ({ get: () => true })
        }
    };
    const originalLoad = Module._load;
    Module._load = function (request, ...rest) {
        if (request === 'vscode') return vscodeStub;
        return originalLoad.call(this, request, ...rest);
    };
    delete require.cache[require.resolve('../telemetry')];
    const { createTelemetry } = require('../telemetry');
    Module._load = originalLoad;

    const store = new Map([['devGuard.installId', '00000000-0000-4000-8000-000000000001']]);
    const context = {
        extension: { packageJSON: { version: '0.1.3' } },
        globalState: {
            get: k => store.get(k),
            update: (k, v) => { store.set(k, v); return Promise.resolve(); }
        }
    };

    const requests = [];
    const sessionKey = `dg_session_${'ab'.repeat(32)}`;
    const otherSessionKey = `dg_session_${'cd'.repeat(32)}`;
    let currentToken = '';
    let policyMode = 'ok';
    let holdPolicyGet = false;
    let releasePolicyGet = () => {};
    let policyGate = new Promise(resolve => { releasePolicyGet = resolve; });
    let holdPost = false;
    let releasePost = () => {};
    let postGate = Promise.resolve();
    const sha = 'b'.repeat(64);
    let inventoryThrows = false;
    let bigInventory = null;
    const telemetry = createTelemetry(context, {
        vscodeApi: vscodeStub,
        autoFlushMs: 0,
        getSessionKey: () => currentToken,
        getInstalledExtensions: () => {
            if (inventoryThrows) throw new Error('inventory failed');
            if (bigInventory) return bigInventory;
            return [
                {
                    id: 'good.ext',
                    packageJSON: { version: '1.2.3' },
                    installedAt: '2026-01-02T00:00:00.000Z',
                    sha256: sha,
                    source: 'gallery'
                }
            ];
        },
        fetchImpl: async (url, init) => {
            if (init.method === 'GET' && holdPolicyGet) await policyGate;
            if (init.method === 'POST' && holdPost) await postGate;
            if (policyMode === 'throw') throw new Error('network');
            requests.push({ url, method: init.method, headers: init.headers, body: init.body ? JSON.parse(init.body) : null });
            if (init.method === 'GET') {
                if (policyMode === 'denied') return { ok: false, status: 401, json: async () => ({}) };
                if (policyMode === 'down') return { ok: false, status: 503, json: async () => ({}) };
                return {
                    ok: true,
                    status: 200,
                    json: async () => ({
                        extensionPolicy: {
                            allow: ['allowed.ext'],
                            deny: ['denied.ext'],
                            remove: ['Denied.Ext']
                        }
                    })
                };
            }
            return { ok: true, status: 200 };
        }
    });

    // Empty session key: session key, fingerprint, and extensions are omitted, and GET policy does not fire.
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(requests.length, 1);
    assert.equal('sessionKey' in requests[0].body, false);
    assert.equal('fingerprint' in requests[0].body, false);
    assert.equal('extensions' in requests[0].body, false);
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'signed_out', policy: null });
    assert.equal(telemetry.hasSessionKey(), false);
    assert.equal(requests.length, 1);

    // Non-empty session key: POST includes sessionKey + extensions (with sha256, source, enabled: true),
    // and GET /policy sends Authorization: Bearer <token>.
    currentToken = sessionKey;
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(requests.length, 2);
    assert.equal(requests[1].body.sessionKey, sessionKey);
    assert.equal('inventoryTruncated' in requests[1].body, false);
    assert.equal(requests[1].body.fingerprint, installationFingerprint('machine-a', 'Cursor'));
    assert.deepEqual(requests[1].body.extensions, [
        {
            id: 'good.ext',
            version: '1.2.3',
            enabled: true,
            installedAt: '2026-01-02T00:00:00.000Z',
            sha256: sha,
            source: 'gallery'
        }
    ]);

    const policy = await telemetry.pullExtensionPolicy();
    assert.equal(requests.length, 3);
    assert.equal(requests[2].method, 'GET');
    assert.match(requests[2].url, /\/api\/telemetry\/dev-guard\/policy$/);
    assert.equal(requests[2].headers.authorization, `Bearer ${sessionKey}`);
    assert.equal(requests[2].headers['x-devguard-fingerprint'], installationFingerprint('machine-a', 'Cursor'));
    const expectedPolicy = {
        allow: [{ id: 'allowed.ext', registry: 'all' }],
        deny: [{ id: 'denied.ext', registry: 'all' }]
    };
    assert.deepEqual(policy, { status: 'ok', policy: expectedPolicy });
    assert.equal(telemetry.hasSessionKey(), true);

    // A failed refresh reuses the last good policy for this session key.
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: expectedPolicy });

    // A 401 for a request that started before the key changed must not drop the new session's cache.
    policyMode = 'denied';
    holdPolicyGet = true;
    policyGate = new Promise(resolve => { releasePolicyGet = resolve; });
    const staleDenial = telemetry.pullExtensionPolicy();
    await new Promise(resolve => setImmediate(resolve));
    currentToken = otherSessionKey;
    releasePolicyGet();
    assert.deepEqual(await staleDenial, { status: 'signed_out', policy: null });
    currentToken = sessionKey;
    holdPolicyGet = false;
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: expectedPolicy });

    // A 401 for the current key clears the cache, so the next outage applies nothing.
    policyMode = 'denied';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unauthorized', policy: null });
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: null });

    // Inventory failure still sends the batch, with an empty extension list.
    inventoryThrows = true;
    policyMode = 'ok';
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    const last = requests[requests.length - 1];
    assert.equal(last.method, 'POST');
    assert.equal(last.body.sessionKey, sessionKey);
    assert.deepEqual(last.body.extensions, []);

    // An inventory over the body cap keeps the longest prefix that fits and flags the cut.
    inventoryThrows = false;
    bigInventory = Array.from({ length: 1000 }, (_, i) => ({
        id: `publisher${i}.extension-with-a-long-name-${i}`,
        packageJSON: { version: `1.0.${i}` },
        installedAt: '2026-01-02T00:00:00.000Z',
        sha256: sha,
        source: 'gallery',
        registry: 'openvsx'
    }));
    const fullRows = installedExtensionPayload(bigInventory);
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    const truncated = requests[requests.length - 1].body;
    const kept = truncated.extensions.length;
    assert.equal(truncated.inventoryTruncated, true);
    assert.ok(kept > 0 && kept < fullRows.length);
    assert.deepEqual(truncated.extensions, fullRows.slice(0, kept));
    assert.ok(JSON.stringify(truncated).length <= MAX_INVENTORY_JSON);
    const oneMore = { ...truncated, extensions: fullRows.slice(0, kept + 1) };
    assert.ok(JSON.stringify(oneMore).length > MAX_INVENTORY_JSON);
    bigInventory = null;

    // Events queued while a flush is waiting are sent by that flush, not dropped.
    inventoryThrows = false;
    holdPost = true;
    postGate = new Promise(resolve => { releasePost = resolve; });
    const postsBefore = requests.filter(r => r.method === 'POST').length;
    telemetry.record('audit_completed', { trigger: 'manual' });
    const firstFlush = telemetry.flush();
    await new Promise(resolve => setImmediate(resolve));
    telemetry.record('poll_completed', { trigger: 'manual' });
    assert.equal(telemetry.flush(), firstFlush);
    releasePost();
    await firstFlush;
    const posts = requests.filter(r => r.method === 'POST').slice(postsBefore);
    assert.equal(posts.length, 2);
    assert.equal(posts[0].body.events[0].name, 'audit_completed');
    assert.equal(posts[1].body.events[0].name, 'poll_completed');
    holdPost = false;

    // A network error after the key changed must not apply the previous workspace's cache.
    policyMode = 'ok';
    currentToken = sessionKey;
    await telemetry.pullExtensionPolicy();
    policyMode = 'throw';
    holdPolicyGet = true;
    policyGate = new Promise(resolve => { releasePolicyGet = resolve; });
    const failedRefresh = telemetry.pullExtensionPolicy();
    await new Promise(resolve => setImmediate(resolve));
    currentToken = otherSessionKey;
    releasePolicyGet();
    assert.deepEqual(await failedRefresh, { status: 'signed_out', policy: null });
});

test('audit cycle uninstalls workspace-denied extension and skips workspace-allowed advisory match', async () => {
    const Module = require('module');
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devguard-org-policy-'));
    const uninstalled = [];
    const warnings = [];
    let removalMode = 'warn';
    const fakeVscode = {
        extensions: {
            all: [
                { id: 'Denied.Ext', packageJSON: { version: '1.0.0' } },
                { id: 'Allowed.ByOrg', packageJSON: { version: '2.0.0' } },
                { id: 'Both.InPolicy', packageJSON: { version: '3.0.0' } },
                { id: 'yeeth.dev-guard', packageJSON: { version: '0.1.4' } }
            ]
        },
        workspace: {
            getConfiguration: () => ({
                get: (key, fallback) => {
                    if (key === 'removalMode') return removalMode;
                    if (key === 'allowlist') return ['Denied.Ext']; // local allowlist must NOT override workspace deny
                    return fallback;
                }
            })
        },
        window: {
            showErrorMessage: () => new Promise(() => {}),
            showInformationMessage: () => Promise.resolve(undefined),
            // Never resolves, like a toast the user has not closed. The scan must go on.
            showWarningMessage: msg => { warnings.push(msg); return new Promise(() => {}); }
        },
        env: { appRoot: tmpDir, appName: 'Test', uriScheme: 'test' },
        commands: {
            executeCommand: async (cmd, arg) => {
                if (cmd === 'workbench.extensions.uninstallExtension') uninstalled.push(arg);
            }
        },
        Uri: {}
    };

    const originalLoad = Module._load;
    Module._load = function (request, ...rest) {
        if (request === 'vscode') return fakeVscode;
        if (request === './advisories/sync') {
            return {
                mergeAdvisories: (a, b) => [...a, ...b],
                fetchPkgscanAdvisories: async () => {
                    if (syncThrows) throw new Error('advisory sync failed');
                    return {
                        entries: advisoryEntries,
                        rawItems: [],
                        etag: null,
                        minWaitMs: 0
                    };
                }
            };
        }
        return originalLoad.call(this, request, ...rest);
    };
    delete require.cache[require.resolve('../extension')];
    const { checkAndReportMaliciousExtensions } = require('../extension');
    Module._load = originalLoad;

    const store = new Map();
    let syncThrows = false;
    const context = {
        extension: { id: 'Yeeth.Dev-Guard' },
        extensionPath: tmpDir,
        globalState: {
            get: k => store.get(k),
            update: (k, v) => { store.set(k, v); return Promise.resolve(); }
        }
    };
    const events = [];
    let advisoryEntries = [
        { extensionId: 'allowed.byorg', version: '*', severity: 'critical', registry: null }
    ];
    const workspacePolicy = parseExtensionPolicy({
        extensionPolicy: {
            allow: ['allowed.byorg', 'both.inpolicy'],
            deny: ['denied.ext', 'both.inpolicy', 'yeeth.dev-guard'],
            remove: ['Denied.Ext', 'Both.InPolicy', 'yeeth.dev-guard']
        }
    });
    const telemetry = {
        record: (name, props) => events.push({ name, props }),
        flush: async () => {},
        hasSessionKey: () => true,
        pullExtensionPolicy: async () => ({ status: 'ok', policy: workspacePolicy })
    };
    const auditEvents = [];
    const audit = { record: event => auditEvents.push(event) };

    try {
        await checkAndReportMaliciousExtensions(context, telemetry, { show() {}, appendLine() {} }, 'manual', null, audit);

        // Denied.Ext is uninstalled even though it was in local devGuard.allowlist;
        // Both.InPolicy is skipped because it is also in workspace allow.
        assert.deepEqual(uninstalled, ['Denied.Ext']);
        assert.equal(uninstalled.includes('yeeth.dev-guard'), false);
        assert.equal(warnings.length, 1);
        assert.match(warnings[0], /DevGuard removed 1 extension on your workspace deny list/);
        assert.deepEqual(
            auditEvents.filter(e => e.type === 'removed'),
            [{ type: 'removed', id: 'Denied.Ext', version: '1.0.0', detail: 'workspace deny list' }]
        );
        assert.ok(events.some(e => e.name === 'policy_uninstalled'));
        // The scan finished even though the removal toast is still open.
        assert.ok(events.some(e => e.name === 'audit_completed'));
        // Allowed.ByOrg matches the advisory feed, but workspace allow suppresses it.
        assert.equal(events.some(e => e.name === 'malicious_found'), false);

        // Advisory sync throws after the deny list has already been enforced.
        syncThrows = true;
        uninstalled.length = 0;
        await checkAndReportMaliciousExtensions(context, telemetry, { show() {}, appendLine() {} }, 'manual', null, audit);
        assert.deepEqual(uninstalled, ['Denied.Ext']);
        syncThrows = false;

        // The server is down, but the last good policy is still applied.
        events.length = 0;
        uninstalled.length = 0;
        warnings.length = 0;
        const cached = {
            record: (name, props) => events.push({ name, props }),
            flush: async () => {},
            hasSessionKey: () => true,
            pullExtensionPolicy: async () => ({ status: 'unavailable', policy: workspacePolicy })
        };
        await checkAndReportMaliciousExtensions(context, cached, { show() {}, appendLine() {} }, 'manual', null, audit);
        assert.deepEqual(uninstalled, ['Denied.Ext']);

        // A rejected key signs the editor out and does not uninstall from that response.
        let rejected = false;
        uninstalled.length = 0;
        const rejectedTelemetry = {
            record: () => {},
            flush: async () => {},
            hasSessionKey: () => false,
            pullExtensionPolicy: async () => ({ status: 'unauthorized', policy: null })
        };
        await checkAndReportMaliciousExtensions(
            context, rejectedTelemetry, { show() {}, appendLine() {} }, 'manual', null, audit,
            { onSessionRejected: () => { rejected = true; } }
        );
        assert.equal(rejected, true);
        assert.deepEqual(uninstalled, []);

        // A clean signed-out change stays on the daily heartbeat. Signed in, it records now.
        advisoryEntries = [
            { extensionId: 'not.installed', version: '*', severity: 'high', registry: null }
        ];
        fs.rmSync(path.join(tmpDir, '.pkgscan-advisories-cache.json'), { force: true });
        const heartbeats = [];
        const signedOutChange = {
            record: (name, props) => events.push({ name, props }),
            recordOnce: (_key, name) => heartbeats.push(name),
            flush: async () => {},
            hasSessionKey: () => false,
            pullExtensionPolicy: async () => ({ status: 'signed_out', policy: null })
        };
        events.length = 0;
        await checkAndReportMaliciousExtensions(context, signedOutChange, { show() {}, appendLine() {} }, 'change', null, audit);
        assert.equal(events.some(e => e.name === 'audit_completed'), false);
        assert.ok(heartbeats.includes('audit_completed'));

        heartbeats.length = 0;
        events.length = 0;
        const signedInChange = {
            ...signedOutChange,
            hasSessionKey: () => true,
            pullExtensionPolicy: async () => ({ status: 'ok', policy: workspacePolicy })
        };
        await checkAndReportMaliciousExtensions(context, signedInChange, { show() {}, appendLine() {} }, 'change', null, audit);
        assert.ok(events.some(e => e.name === 'audit_completed'));
        assert.equal(heartbeats.length, 0);

        // A deny-list extension that also matches an advisory is uninstalled once.
        removalMode = 'auto';
        fakeVscode.extensions.all.push({ id: 'Feed.And.Deny', packageJSON: { version: '4.0.0' } });
        workspacePolicy.deny.push({ id: 'feed.and.deny', registry: 'all' });
        advisoryEntries = [
            { extensionId: 'feed.and.deny', version: '*', severity: 'critical', title: 'bad', registry: null }
        ];
        uninstalled.length = 0;
        events.length = 0;
        auditEvents.length = 0;
        await checkAndReportMaliciousExtensions(context, signedInChange, { show() {}, appendLine() {} }, 'manual', null, audit);
        assert.deepEqual(uninstalled, ['Denied.Ext', 'Feed.And.Deny']);
        assert.equal(events.filter(e => e.name === 'auto_uninstalled').length, 0);
        assert.equal(events.filter(e => e.name === 'malicious_found').length, 0);
        assert.equal(auditEvents.filter(e => e.type === 'removed' && e.id === 'Feed.And.Deny').length, 1);

        // A deny-list uninstall that keeps failing is retried every scan but reported once.
        fakeVscode.extensions.all.push({ id: 'Stuck.Ext', packageJSON: { version: '5.0.0' } });
        workspacePolicy.deny.push({ id: 'stuck.ext', registry: 'all' });
        const executeCommand = fakeVscode.commands.executeCommand;
        fakeVscode.commands.executeCommand = async (cmd, arg) => {
            await executeCommand(cmd, arg);
            if (arg === 'Stuck.Ext') throw new Error('another extension depends on it');
        };
        uninstalled.length = 0;
        warnings.length = 0;
        auditEvents.length = 0;
        await checkAndReportMaliciousExtensions(context, signedInChange, { show() {}, appendLine() {} }, 'manual', null, audit);
        await checkAndReportMaliciousExtensions(context, signedInChange, { show() {}, appendLine() {} }, 'poll', null, audit);
        assert.equal(uninstalled.filter(id => id === 'Stuck.Ext').length, 2);
        assert.deepEqual(
            auditEvents.filter(e => e.type === 'policy_failed'),
            [{ type: 'policy_failed', id: 'Stuck.Ext', version: '5.0.0', detail: 'workspace deny list' }]
        );
        assert.equal(warnings.filter(w => /could not uninstall/.test(w)).length, 1);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});


