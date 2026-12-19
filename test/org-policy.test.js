const test = require('node:test');
const assert = require('node:assert/strict');
const {
    policyEndpoint,
    signOutEndpoint,
    sessionExchangeEndpoint,
    SESSION_SECRET_KEY,
    installationFingerprint,
    buildSignInUrl,
    parseAuthCallbackQuery,
    parseExtensionPolicy,
    policyRemovals,
    installedExtensionPayload,
    disabledExtensionRows
} = require('../orgPolicy');
const { createSession, PENDING_SIGN_IN_KEY, PENDING_SIGN_IN_TTL_MS } = require('../session');
const { createHistoryStore } = require('../history');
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
        sessionExchangeEndpoint('https://www.pkgscan.dev/api/telemetry/dev-guard/'),
        'https://www.pkgscan.dev/api/telemetry/dev-guard/session/exchange'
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

test('auth URI callback verifies CSRF state and extracts the one-time code', () => {
    const code = `dg_code_${'ab'.repeat(32)}`;
    assert.deepEqual(
        parseAuthCallbackQuery(`code=${code}&state=s1`, 's1'),
        { ok: true, code }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`key=dg_session_${'ab'.repeat(32)}&state=s1`, 's1'),
        { ok: false, reason: 'missing_code' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`code=${code}&state=wrong`, 's1'),
        { ok: false, reason: 'state_mismatch' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('state=s1', 's1'),
        { ok: false, reason: 'missing_code' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`code=${code}ff&state=s1`, 's1'),
        { ok: false, reason: 'invalid_code' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery(`code=dg_session_${'ab'.repeat(32)}&state=s1`, 's1'),
        { ok: false, reason: 'invalid_code' }
    );
});

test('auth URI callback is refused when this window started no sign-in', () => {
    const code = `dg_code_${'ab'.repeat(32)}`;
    for (const query of [`code=${code}`, `code=${code}&state=`, `code=${code}&state=guess`]) {
        assert.deepEqual(parseAuthCallbackQuery(query, ''), { ok: false, reason: 'not_pending' });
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
    assert.deepEqual(policy.allow, [{ id: 'ok.ext', registry: 'openvsx', advisoryOverrides: [] }]);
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

test('advisory overrides keep trimmed, bounded, unique string ids and merge across duplicate allow entries', () => {
    const policy = parseExtensionPolicy({
        extensionPolicy: {
            allow: [
                { id: 'Ok.Ext', advisoryOverrides: [' adv-1 ', 'adv-1', '', '   ', 42, null, { id: 'adv-x' }, 'a'.repeat(129), 'a'.repeat(128)] },
                { id: 'ok.ext', registry: 'all', advisoryOverrides: ['adv-2', 'adv-1'] },
                { id: 'other.ext', advisoryOverrides: 'adv-3' },
                'legacy.ext',
                { id: 'many.ext', advisoryOverrides: Array.from({ length: 300 }, (_, i) => `adv-${i}`) }
            ],
            deny: [{ id: 'bad.ext', advisoryOverrides: ['adv-9'] }]
        }
    });
    assert.deepEqual(policy.allow.slice(0, 3), [
        { id: 'ok.ext', registry: 'all', advisoryOverrides: ['adv-1', 'a'.repeat(128), 'adv-2'] },
        { id: 'other.ext', registry: 'all', advisoryOverrides: [] },
        { id: 'legacy.ext', registry: 'all', advisoryOverrides: [] }
    ]);
    assert.equal(policy.allow[3].advisoryOverrides.length, 256);
    assert.equal(policy.allow[3].advisoryOverrides[255], 'adv-255');
    assert.deepEqual(policy.deny, [{ id: 'bad.ext', registry: 'all' }]);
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
    const telemetryOff = renderParts({ status: { signedIn: true, usageTelemetry: false }, runs: [] }).setup;
    assert.ok(telemetryOff.includes('Installed extensions, a hashed machine ID, and editor and OS versions are still shared'));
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

test('an openvsx deny removes a Cursor gallery install and leaves a VS Marketplace install and a sideload', () => {
    const ext = { id: 'shared.ext', packageJSON: { version: '1.0.0' } };
    const policy = parseExtensionPolicy({
        extensionPolicy: { deny: [{ id: 'shared.ext', registry: 'openvsx' }], allow: [], remove: [] }
    });
    const removed = policyRemovals([ext], policy, {
        provenance: new Map([['shared.ext', { source: 'gallery' }]]),
        editorRegistry: 'cursor-marketplace'
    });
    assert.deepEqual(removed.map(item => item.id), ['shared.ext']);
    assert.deepEqual(policyRemovals([ext], policy, {
        provenance: new Map([['shared.ext', { source: 'gallery' }]]),
        editorRegistry: 'vscode-marketplace'
    }), []);
    assert.deepEqual(policyRemovals([ext], policy, {
        provenance: new Map([['shared.ext', { source: 'vsix' }]]),
        editorRegistry: 'cursor-marketplace'
    }), []);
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

test('a disabled install stays disabled in the payload and an uninstalled leftover is omitted', () => {
    const manifest = [
        {
            identifier: { id: 'ms-python.python' },
            version: '2024.1.0',
            relativeLocation: 'ms-python.python-2024.1.0',
            metadata: { source: 'gallery', installedTimestamp: Date.parse('2026-01-02T00:00:00.000Z') }
        },
        {
            identifier: { id: 'off.ext' },
            version: '1.2.0',
            relativeLocation: 'off.ext-1.2.0',
            metadata: { source: 'vsix', installedTimestamp: Date.parse('2026-02-01T00:00:00.000Z') }
        },
        {
            identifier: { id: 'quiet.ext' },
            version: '3.0.0',
            relativeLocation: 'quiet.ext-3.0.0',
            metadata: { source: 'gallery', installedTimestamp: Date.parse('2026-03-01T00:00:00.000Z') }
        },
        {
            identifier: { id: 'missing.ext' },
            version: '1.0.0',
            relativeLocation: 'missing.ext-1.0.0',
            metadata: { source: 'file' }
        },
        {
            identifier: { id: 'builtin.ext' },
            version: '1.0.0',
            relativeLocation: 'builtin.ext-1.0.0',
            metadata: { isBuiltin: true, source: 'gallery' }
        },
        {
            identifier: { id: 'gone.ext' },
            version: '1.0.0',
            relativeLocation: 'gone.ext-1.0.0',
            metadata: { source: 'gallery' }
        },
        {
            identifier: { id: 'old.ext' },
            version: '9.0.0',
            relativeLocation: '../secret',
            metadata: { source: 'vsix' }
        }
    ];
    const present = new Set(['off.ext-1.2.0', 'quiet.ext-3.0.0', 'ms-python.python-2024.1.0']);
    const rows = disabledExtensionRows(manifest, ['MS-Python.Python'], {
        editorRegistry: 'cursor-marketplace',
        obsolete: { 'gone.ext-1.0.0': true },
        exists: (folder) => present.has(folder)
    });
    assert.deepEqual(installedExtensionPayload(rows), [
        {
            id: 'off.ext',
            version: '1.2.0',
            enabled: false,
            installedAt: '2026-02-01T00:00:00.000Z',
            source: 'vsix'
        },
        {
            id: 'quiet.ext',
            version: '3.0.0',
            enabled: false,
            installedAt: '2026-03-01T00:00:00.000Z',
            source: 'gallery',
            registry: 'cursor-marketplace'
        }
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
    let postOk = true;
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
                if (policyMode === 'blank') return { ok: true, status: 200, json: async () => ({}) };
                if (policyMode === 'cleared') {
                    return { ok: true, status: 200, json: async () => ({ extensionPolicy: { allow: [], deny: [], remove: [] } }) };
                }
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
            return { ok: postOk, status: postOk ? 200 : 503 };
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
        allow: [{ id: 'allowed.ext', registry: 'all', advisoryOverrides: [] }],
        deny: [{ id: 'denied.ext', registry: 'all' }]
    };
    assert.deepEqual(policy, { status: 'ok', policy: expectedPolicy });
    assert.equal(telemetry.hasSessionKey(), true);

    // A 200 without a policy means the workspace has none. Later outages apply none either.
    policyMode = 'blank';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'ok', policy: null });
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: null });

    // An explicit empty policy replaces the cache too.
    policyMode = 'cleared';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'ok', policy: { allow: [], deny: [] } });
    policyMode = 'ok';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'ok', policy: expectedPolicy });

    // A failed refresh reuses the last good policy for this session key.
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: expectedPolicy });

    // A cache stored without advisory overrides is parsed again when a new window loads it.
    const stored = store.get('devGuard.extensionPolicyCache');
    store.set('devGuard.extensionPolicyCache', {
        ...stored,
        policy: { allow: [{ id: 'allowed.ext', registry: 'all' }], deny: stored.policy.deny }
    });
    const nextWindow = createTelemetry(context, {
        vscodeApi: vscodeStub,
        autoFlushMs: 0,
        getSessionKey: () => currentToken,
        getInstalledExtensions: () => [],
        fetchImpl: async () => ({ ok: false, status: 503, json: async () => ({}) })
    });
    assert.deepEqual(await nextWindow.pullExtensionPolicy(), { status: 'unavailable', policy: expectedPolicy });
    nextWindow.dispose();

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
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unauthorized', policy: null, sessionKey });
    policyMode = 'down';
    assert.deepEqual(await telemetry.pullExtensionPolicy(), { status: 'unavailable', policy: null });

    // Inventory failure still sends the batch, without a list, so pkgscan keeps the stored one.
    inventoryThrows = true;
    policyMode = 'ok';
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    const last = requests[requests.length - 1];
    assert.equal(last.method, 'POST');
    assert.equal(last.body.sessionKey, sessionKey);
    assert.equal('extensions' in last.body, false);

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
    const fullRows = installedExtensionPayload(bigInventory).sort((a, b) => a.id.localeCompare(b.id));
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

    // The same full list is not posted again. Repeating the prefix would not
    // deliver the rows that did not fit.
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    const repeated = requests[requests.length - 1].body;
    assert.equal('extensions' in repeated, false);
    assert.equal('inventoryTruncated' in repeated, false);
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
    // The list changed since the truncated one, so it is sent once; the next post leaves it out.
    assert.deepEqual(posts[0].body.extensions.map(row => row.id), ['good.ext']);
    assert.equal('extensions' in posts[1].body, false);
    holdPost = false;

    // A list pkgscan did not accept is sent again, and so is one for a new session key.
    const lastPost = () => requests.filter(r => r.method === 'POST').pop().body;
    bigInventory = [{ id: 'other.ext', packageJSON: { version: '2.0.0' } }];
    postOk = false;
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.deepEqual(lastPost().extensions, [{ id: 'other.ext', version: '2.0.0', enabled: true }]);
    // The failed batch is still queued, so the next flush sends it without a new event.
    postOk = true;
    await telemetry.flush();
    assert.deepEqual(lastPost().extensions, [{ id: 'other.ext', version: '2.0.0', enabled: true }]);
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal('extensions' in lastPost(), false);
    currentToken = otherSessionKey;
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(lastPost().sessionKey, otherSessionKey);
    assert.deepEqual(lastPost().extensions, [{ id: 'other.ext', version: '2.0.0', enabled: true }]);
    currentToken = sessionKey;
    bigInventory = null;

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

/**
 * Loads extension.js against a fake editor and advisory feed. Change `state`
 * between scans; `setAdvisories` also drops the on-disk advisory cache.
 */
function loadAuditHarness({ extensions, policy, advisories = [], removalMode = 'auto', allowlist = [] }) {
    const Module = require('module');
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devguard-org-policy-'));
    const state = { removalMode, allowlist, policy, advisoryEntries: advisories, syncThrows: false };
    const uninstalled = [];
    const warnings = [];
    const toasts = [];
    const output = [];
    const fakeVscode = {
        extensions: { all: extensions },
        workspace: {
            getConfiguration: () => ({
                get: (key, fallback) => {
                    if (key === 'removalMode') return state.removalMode;
                    if (key === 'allowlist') return state.allowlist;
                    return fallback;
                }
            })
        },
        window: {
            showErrorMessage: msg => { toasts.push(msg); return new Promise(() => {}); },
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
                    if (state.syncThrows) throw new Error('advisory sync failed');
                    return {
                        entries: state.advisoryEntries,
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
    const context = {
        extension: { id: 'Yeeth.Dev-Guard' },
        extensionPath: tmpDir,
        globalState: {
            get: k => store.get(k),
            update: (k, v) => { store.set(k, v); return Promise.resolve(); }
        }
    };
    const events = [];
    const telemetry = {
        record: (name, props) => events.push({ name, props }),
        flush: async () => {},
        hasSessionKey: () => true,
        pullExtensionPolicy: async () => ({ status: 'ok', policy: state.policy })
    };
    const auditEvents = [];
    const audit = { record: event => auditEvents.push(event) };
    return {
        state, vscode: fakeVscode, context, tmpDir, uninstalled, warnings, toasts, output, events, auditEvents,
        setAdvisories(entries) {
            state.advisoryEntries = entries;
            fs.rmSync(path.join(tmpDir, '.pkgscan-advisories-cache.json'), { force: true });
        },
        scan(trigger = 'manual', withTelemetry = telemetry, hooks = {}, history = null) {
            const channel = { show() {}, appendLine: line => output.push(line) };
            return checkAndReportMaliciousExtensions(context, withTelemetry, channel, trigger, history, audit, hooks);
        },
        dispose() {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    };
}

test('audit cycle uninstalls workspace-denied extension and skips an advisory the workspace overrides', async () => {
    const workspacePolicy = parseExtensionPolicy({
        extensionPolicy: {
            allow: [{ id: 'allowed.byorg', advisoryOverrides: ['adv-allowed-1'] }, 'both.inpolicy'],
            deny: ['denied.ext', 'both.inpolicy', 'yeeth.dev-guard'],
            remove: ['Denied.Ext', 'Both.InPolicy', 'yeeth.dev-guard']
        }
    });
    const h = loadAuditHarness({
        extensions: [
            { id: 'Denied.Ext', packageJSON: { version: '1.0.0' } },
            { id: 'Allowed.ByOrg', packageJSON: { version: '2.0.0' } },
            { id: 'Both.InPolicy', packageJSON: { version: '3.0.0' } },
            { id: 'yeeth.dev-guard', packageJSON: { version: '0.1.4' } }
        ],
        policy: workspacePolicy,
        advisories: [
            { id: 'adv-allowed-1', extensionId: 'allowed.byorg', version: '*', severity: 'critical', registry: null }
        ],
        removalMode: 'warn',
        // The local allowlist must not override the workspace deny list.
        allowlist: ['Denied.Ext']
    });
    const { uninstalled, warnings, events, auditEvents } = h;

    try {
        await h.scan();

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
        // Allowed.ByOrg matches the advisory feed, but the workspace overrides that advisory.
        assert.equal(events.some(e => e.name === 'malicious_found'), false);

        // Advisory sync throws after the deny list has already been enforced.
        h.state.syncThrows = true;
        uninstalled.length = 0;
        await h.scan();
        assert.deepEqual(uninstalled, ['Denied.Ext']);
        h.state.syncThrows = false;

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
        await h.scan('manual', cached);
        assert.deepEqual(uninstalled, ['Denied.Ext']);

        // A rejected key signs the editor out and does not uninstall from that response.
        let rejected = null;
        uninstalled.length = 0;
        const rejectedKey = `dg_session_${'ef'.repeat(32)}`;
        const rejectedTelemetry = {
            record: () => {},
            flush: async () => {},
            hasSessionKey: () => false,
            pullExtensionPolicy: async () => ({ status: 'unauthorized', policy: null, sessionKey: rejectedKey })
        };
        await h.scan('manual', rejectedTelemetry, { onSessionRejected: key => { rejected = key; } });
        assert.equal(rejected, rejectedKey);
        assert.deepEqual(uninstalled, []);

        // A clean signed-out change stays on the daily heartbeat. Signed in, it records now.
        h.setAdvisories([
            { extensionId: 'not.installed', version: '*', severity: 'high', registry: null }
        ]);
        const heartbeats = [];
        const signedOutChange = {
            record: (name, props) => events.push({ name, props }),
            recordOnce: (_key, name) => heartbeats.push(name),
            flush: async () => {},
            hasSessionKey: () => false,
            pullExtensionPolicy: async () => ({ status: 'signed_out', policy: null })
        };
        events.length = 0;
        await h.scan('change', signedOutChange);
        assert.equal(events.some(e => e.name === 'audit_completed'), false);
        assert.ok(heartbeats.includes('audit_completed'));

        heartbeats.length = 0;
        events.length = 0;
        const signedInChange = {
            ...signedOutChange,
            hasSessionKey: () => true,
            pullExtensionPolicy: async () => ({ status: 'ok', policy: workspacePolicy })
        };
        await h.scan('change', signedInChange);
        assert.ok(events.some(e => e.name === 'audit_completed'));
        assert.equal(heartbeats.length, 0);

        // A signed-in startup posts the list even when today's heartbeat already ran.
        // A signed-in poll posts audit_completed every time so the workspace
        // latest scan moves. poll_completed stays on the daily heartbeat.
        heartbeats.length = 0;
        events.length = 0;
        await h.scan('startup', signedInChange);
        assert.ok(events.some(e => e.name === 'audit_completed'));
        assert.equal(heartbeats.length, 0);
        heartbeats.length = 0;
        events.length = 0;
        await h.scan('poll', signedInChange);
        assert.ok(events.some(e => e.name === 'audit_completed'));
        assert.equal(heartbeats.includes('audit_completed'), false);
        assert.ok(heartbeats.includes('poll_completed'));

        // A deny-list extension that also matches an advisory is uninstalled once.
        h.state.removalMode = 'auto';
        h.vscode.extensions.all.push({ id: 'Feed.And.Deny', packageJSON: { version: '4.0.0' } });
        workspacePolicy.deny.push({ id: 'feed.and.deny', registry: 'all' });
        h.setAdvisories([
            { extensionId: 'feed.and.deny', version: '*', severity: 'critical', title: 'bad', registry: null }
        ]);
        uninstalled.length = 0;
        events.length = 0;
        auditEvents.length = 0;
        await h.scan('manual', signedInChange);
        assert.deepEqual(uninstalled, ['Denied.Ext', 'Feed.And.Deny']);
        assert.equal(events.filter(e => e.name === 'auto_uninstalled').length, 0);
        assert.equal(events.filter(e => e.name === 'malicious_found').length, 0);
        assert.equal(auditEvents.filter(e => e.type === 'removed' && e.id === 'Feed.And.Deny').length, 1);

        // A deny-list uninstall that keeps failing is retried every scan but reported once.
        h.vscode.extensions.all.push({ id: 'Stuck.Ext', packageJSON: { version: '5.0.0' } });
        workspacePolicy.deny.push({ id: 'stuck.ext', registry: 'all' });
        const executeCommand = h.vscode.commands.executeCommand;
        h.vscode.commands.executeCommand = async (cmd, arg) => {
            await executeCommand(cmd, arg);
            if (arg === 'Stuck.Ext') throw new Error('another extension depends on it');
        };
        uninstalled.length = 0;
        warnings.length = 0;
        auditEvents.length = 0;
        await h.scan('manual', signedInChange);
        await h.scan('poll', signedInChange);
        assert.equal(uninstalled.filter(id => id === 'Stuck.Ext').length, 2);
        assert.deepEqual(
            auditEvents.filter(e => e.type === 'policy_failed'),
            [{ type: 'policy_failed', id: 'Stuck.Ext', version: '5.0.0', detail: 'workspace deny list' }]
        );
        assert.equal(warnings.filter(w => /could not uninstall/.test(w)).length, 1);

        // Once it uninstalls, a later failure (for example after a reinstall) is reported again.
        let stuck = false;
        h.vscode.commands.executeCommand = async (cmd, arg) => {
            await executeCommand(cmd, arg);
            if (arg === 'Stuck.Ext' && stuck) throw new Error('another extension depends on it');
        };
        await h.scan('poll', signedInChange);
        stuck = true;
        await h.scan('poll', signedInChange);
        assert.equal(auditEvents.filter(e => e.type === 'policy_failed').length, 2);
        assert.equal(warnings.filter(w => /could not uninstall/.test(w)).length, 2);
    } finally {
        h.dispose();
    }
});

function workspaceAllow(allowEntry) {
    return parseExtensionPolicy({ extensionPolicy: { allow: [allowEntry], deny: [], remove: [] } });
}

test('a malware advisory is flagged for a workspace-allowed extension until the admin overrides that advisory', async () => {
    const h = loadAuditHarness({
        extensions: [{ id: 'Allowed.ByOrg', packageJSON: { version: '2.0.0' } }],
        policy: workspaceAllow('allowed.byorg'),
        advisories: [{ id: 'adv-1', extensionId: 'allowed.byorg', version: '*', severity: 'critical', title: 'bad', registry: null }],
        removalMode: 'warn'
    });
    try {
        // Warn mode: reported, not uninstalled.
        await h.scan();
        assert.deepEqual(h.uninstalled, []);
        assert.equal(h.events.filter(e => e.name === 'malicious_found').length, 1);
        assert.ok(h.output.some(line => line.startsWith('- Allowed.ByOrg@2.0.0 [critical]')));

        // Auto mode: uninstalled.
        h.state.removalMode = 'auto';
        await h.scan();
        assert.deepEqual(h.uninstalled, ['Allowed.ByOrg']);

        // The admin overrides adv-1.
        h.state.policy = workspaceAllow({ id: 'allowed.byorg', advisoryOverrides: ['adv-1'] });
        h.uninstalled.length = 0;
        await h.scan();
        assert.deepEqual(h.uninstalled, []);

        // A new advisory is not covered by the old override, even when the
        // overridden one is more severe.
        h.setAdvisories([
            { id: 'adv-1', extensionId: 'allowed.byorg', version: '*', severity: 'critical', title: 'bad', registry: null },
            { id: 'adv-2', extensionId: 'allowed.byorg', version: '*', severity: 'high', title: 'worse', registry: null }
        ]);
        await h.scan();
        assert.deepEqual(h.uninstalled, ['Allowed.ByOrg']);

        // An advisory without an id can never be overridden.
        h.setAdvisories([
            { id: null, extensionId: 'allowed.byorg', version: '*', severity: 'high', title: 'no id', registry: null }
        ]);
        h.uninstalled.length = 0;
        await h.scan();
        assert.deepEqual(h.uninstalled, ['Allowed.ByOrg']);
    } finally {
        h.dispose();
    }
});

test('an advisory override applies only to installs from the marketplace its allow entry names', async () => {
    const h = loadAuditHarness({
        extensions: [{ id: 'Shared.Ext', registry: 'vscode-marketplace', packageJSON: { version: '1.0.0' } }],
        policy: workspaceAllow({ id: 'shared.ext', registry: 'openvsx', advisoryOverrides: ['adv-1'] }),
        advisories: [{ id: 'adv-1', extensionId: 'shared.ext', version: '*', severity: 'critical', title: 'bad', registry: null }]
    });
    try {
        await h.scan();
        assert.deepEqual(h.uninstalled, ['Shared.Ext']);

        h.state.policy = workspaceAllow({ id: 'shared.ext', registry: 'vscode-marketplace', advisoryOverrides: ['adv-1'] });
        h.uninstalled.length = 0;
        await h.scan();
        assert.deepEqual(h.uninstalled, []);

        // Cursor's gallery is an Open VSX mirror, so the openvsx override covers it.
        h.vscode.extensions.all[0].registry = 'cursor-marketplace';
        h.state.policy = workspaceAllow({ id: 'shared.ext', registry: 'openvsx', advisoryOverrides: ['adv-1'] });
        h.uninstalled.length = 0;
        await h.scan();
        assert.deepEqual(h.uninstalled, []);
    } finally {
        h.dispose();
    }
});

test('a workspace deny is counted on the scan, and the next scan asks for a reload', async () => {
    // A previous test in this file can leave a reload toast open in notifier.js.
    delete require.cache[require.resolve('../notifier')];
    delete require.cache[require.resolve('../extension')];
    const h = loadAuditHarness({
        extensions: [{ id: 'Denied.Ext', packageJSON: { version: '1.0.0' } }],
        policy: parseExtensionPolicy({ extensionPolicy: { deny: ['denied.ext'], allow: [], remove: [] } }),
        // A feed that does not match this extension used to record the scan as clear.
        advisories: [{ id: 'adv-other', extensionId: 'other.ext', version: '*', severity: 'high', title: 'other', registry: null }],
        removalMode: 'warn'
    });
    const history = createHistoryStore(h.context);
    try {
        await h.scan('manual', undefined, {}, history);
        const run = history.listRuns()[0];
        assert.equal(run.removed, 1);
        assert.equal(run.findings, 0);
        assert.equal(h.toasts.length, 0);
        assert.match(h.warnings[0], /workspace deny list/);

        const parts = renderParts({ status: { pendingReload: 0 }, runs: history.listRuns(), audit: [], allowlist: [] });
        assert.match(parts.hero, /1 threat removed/);
        assert.match(parts.runs, /1 removed/);
        assert.equal(parts.runs.includes('>clear<'), false);

        // An empty feed still records the deny-list uninstall. The pane would otherwise stay on "Not scanned yet".
        h.setAdvisories([]);
        await h.scan('manual', undefined, {}, history);
        assert.equal(history.listRuns()[0].removed, 1);
        assert.equal(h.toasts.length, 0);

        // The extension is gone. The next scan shows the reload notice, including when the feed is empty.
        h.vscode.extensions.all = [];
        h.setAdvisories([]);
        await h.scan('manual', undefined, {}, history);
        assert.equal(h.toasts.length, 1);
        assert.match(h.toasts[0], /workspace deny list/);
        assert.match(h.toasts[0], /Denied\.Ext/);
        assert.match(h.toasts[0], /Reload the window/);
        assert.equal(/allowlist/.test(h.toasts[0]), false);
    } finally {
        h.dispose();
    }
});

const OLD_KEY = `dg_session_${'aa'.repeat(32)}`;
const NEW_KEY = `dg_session_${'bb'.repeat(32)}`;
const SIGN_IN_CODE = `dg_code_${'cc'.repeat(32)}`;

function requireWithStubs(stubs, load) {
    const Module = require('module');
    const originalLoad = Module._load;
    Module._load = function (request, ...rest) {
        if (Object.prototype.hasOwnProperty.call(stubs, request)) return stubs[request];
        return originalLoad.call(this, request, ...rest);
    };
    try {
        return load();
    } finally {
        Module._load = originalLoad;
    }
}

const settle = () => new Promise(resolve => setImmediate(resolve));

/** Secret storage shared by every window that is given the same object. */
function fakeSecrets(initial, get) {
    const values = new Map(initial ? [[SESSION_SECRET_KEY, initial]] : []);
    const listeners = new Set();
    const changed = key => { for (const listener of listeners) listener({ key }); };
    return {
        values,
        get: get || (async key => values.get(key)),
        store: async (key, value) => { values.set(key, value); changed(key); },
        delete: async key => { values.delete(key); changed(key); },
        onDidChange: listener => {
            listeners.add(listener);
            return { dispose: () => listeners.delete(listener) };
        }
    };
}

/**
 * Runs the real activate() with editor telemetry off. Proxy, pane, file
 * scanner, advisory feed, and monitor are stubbed; the monitor stub records
 * start() and executeCycle() and exposes the real audit cycle as runAudit.
 */
function activateExtension({ secrets, fetchImpl, extensionMode }) {
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devguard-signin-'));
    const disposable = { dispose() {} };
    const errors = [];
    const opened = [];
    const commands = new Map();
    const monitor = { starts: 0, cycles: [], runAudit: null };
    let uriHandler = null;
    const fakeVscode = {
        version: '1.100.0',
        ExtensionMode: { Development: 2 },
        UIKind: { Desktop: 1, Web: 2 },
        extensions: { all: [], onDidChange: () => disposable },
        workspace: {
            getConfiguration: () => ({ get: (_key, fallback) => fallback }),
            onDidChangeConfiguration: () => disposable
        },
        window: {
            createOutputChannel: () => ({ show() {}, appendLine() {}, dispose() {} }),
            showErrorMessage: message => { errors.push(message); return Promise.resolve(undefined); },
            showInformationMessage: () => Promise.resolve(undefined),
            showWarningMessage: () => Promise.resolve(undefined),
            setStatusBarMessage: () => disposable,
            registerUriHandler: handler => { uriHandler = handler; return disposable; }
        },
        env: {
            appRoot: tmpDir,
            appName: 'Test',
            uriScheme: 'test',
            isTelemetryEnabled: false,
            machineId: 'machine-a',
            openExternal: async uri => { opened.push(String(uri)); return true; },
            asExternalUri: async uri => ({ toString: () => `${uri}?windowId=2` })
        },
        commands: {
            registerCommand: (id, handler) => { commands.set(id, handler); return disposable; },
            executeCommand: async () => {}
        },
        Uri: { parse: value => value }
    };
    const stubs = {
        vscode: fakeVscode,
        './monitor': {
            createAdvisoryMonitor: options => {
                monitor.runAudit = options.runAudit;
                return {
                    start: () => { monitor.starts++; },
                    executeCycle: async trigger => { monitor.cycles.push(trigger); },
                    dispose() {}
                };
            }
        },
        './proxy': {
            createProxyController: () => ({
                sync: async () => {},
                getStatus: () => ({ proxyEnabled: true }),
                checkSelfUninstall: async () => {},
                dispose() {},
                deactivate() {}
            })
        },
        './ui/pane': { createPane: () => ({ refresh() {}, show() {}, dispose() {} }), inspectSetting: () => undefined },
        './hardening': { notifyUnmetHealthChecks: () => {} },
        './scanner': {
            runLocalFileScan: () => [],
            terminateMaliciousTasks: () => {},
            disableAutoTasksIfThreatFound: async () => {},
            createTaskInterceptor: () => disposable,
            createWorkspaceWatchers: () => disposable,
            readAllowedFiles: () => []
        },
        './advisories/sync': {
            mergeAdvisories: (a, b) => [...a, ...b],
            fetchPkgscanAdvisories: async () => ({ entries: [], rawItems: [], etag: null, minWaitMs: 0 })
        }
    };
    const globalStore = new Map();
    const context = {
        subscriptions: [],
        extension: { id: 'yeeth.dev-guard', packageJSON: { version: '0.1.4' } },
        extensionMode,
        extensionPath: tmpDir,
        globalState: {
            get: key => globalStore.get(key),
            update: (key, value) => { globalStore.set(key, value); return Promise.resolve(); }
        },
        secrets
    };
    const originalFetch = globalThis.fetch;
    globalThis.fetch = fetchImpl;
    let extension;
    try {
        for (const mod of ['../extension', '../telemetry']) delete require.cache[require.resolve(mod)];
        extension = requireWithStubs(stubs, () => require('../extension'));
        extension.activate(context);
    } finally {
        globalThis.fetch = originalFetch;
    }
    return {
        errors,
        monitor,
        opened,
        signIn: async () => {
            commands.get('devGuard.signIn')();
            await settle();
            return new URL(opened[opened.length - 1]).searchParams.get('state');
        },
        signOut: () => commands.get('devGuard.signOut')(),
        callback: query => uriHandler.handleUri({ path: '/auth', query }),
        dispose: () => {
            extension.deactivate();
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    };
}

test('sign-in code exchange posts code and state, and returns only a valid session key, with telemetry off', async () => {
    const vscodeStub = {
        version: '1.100.0',
        UIKind: { Desktop: 1, Web: 2 },
        env: { appName: 'Cursor', isTelemetryEnabled: false, machineId: 'machine-a' },
        workspace: { getConfiguration: () => ({ get: () => false }) }
    };
    delete require.cache[require.resolve('../telemetry')];
    const { createTelemetry } = requireWithStubs({ vscode: vscodeStub }, () => require('../telemetry'));
    const requests = [];
    let reply = { status: 200, body: { sessionKey: NEW_KEY } };
    const telemetry = createTelemetry({ globalState: { get: () => undefined, update: async () => {} } }, {
        vscodeApi: vscodeStub,
        autoFlushMs: 0,
        fetchImpl: async (url, init) => {
            requests.push({ url, init });
            if (reply === 'network') throw new Error('offline');
            return { ok: reply.status === 200, status: reply.status, json: async () => reply.body };
        }
    });
    assert.equal(telemetry.isEnabled(), false);

    assert.equal(await telemetry.exchangeSignInCode(SIGN_IN_CODE, 's1'), NEW_KEY);
    assert.equal(requests.length, 1);
    assert.match(requests[0].url, /\/api\/telemetry\/dev-guard\/session\/exchange$/);
    assert.equal(requests[0].init.method, 'POST');
    assert.deepEqual(requests[0].init.headers, { 'content-type': 'application/json' });
    assert.deepEqual(JSON.parse(requests[0].init.body), { code: SIGN_IN_CODE, state: 's1' });

    for (const refused of [
        { status: 400, body: { error: 'invalid_code' } },
        { status: 200, body: { sessionKey: 'dg_session_short' } },
        { status: 200, body: { sessionKey: [NEW_KEY] } },
        { status: 200, body: null },
        'network'
    ]) {
        reply = refused;
        assert.equal(await telemetry.exchangeSignInCode(SIGN_IN_CODE, 's1'), null);
    }
});

test('a debug window claims the session key instead of opening the callback', async () => {
    const requests = [];
    const secrets = fakeSecrets();
    const ext = activateExtension({
        secrets,
        extensionMode: 2,
        fetchImpl: async (url, init) => {
            requests.push({ url, init });
            if (/\/session\/claim$/.test(url)) {
                return { ok: true, status: 200, json: async () => ({ sessionKey: NEW_KEY }) };
            }
            return { ok: true, status: 200, json: async () => ({}) };
        }
    });
    try {
        await settle();
        const state = await ext.signIn();
        const page = new URL(ext.opened.at(-1));
        assert.equal(page.searchParams.get('handoff'), 'poll');
        for (let i = 0; i < 40 && secrets.values.get(SESSION_SECRET_KEY) !== NEW_KEY; i++) await settle();
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);
        const claim = requests.find(request => /\/session\/claim$/.test(request.url));
        assert.deepEqual(JSON.parse(claim.init.body), { state });
        assert.equal(ext.errors.length, 0);
    } finally {
        ext.dispose();
    }
});

test('a sign-in callback trades its one-time code for the session key and stores it', async () => {
    const requests = [];
    const secrets = fakeSecrets();
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            requests.push({ url, init });
            return { ok: true, status: 200, json: async () => ({ sessionKey: NEW_KEY }) };
        }
    });
    try {
        await settle();
        const state = await ext.signIn();
        const redirect = new URL(ext.opened.at(-1)).searchParams.get('redirect_uri');
        assert.match(redirect, /[?&]windowId=2(?:&|$)/);
        await ext.callback(`code=${SIGN_IN_CODE}&state=${state}`);
        assert.equal(requests.length, 2);
        assert.match(requests[0].url, /\/session\/exchange$/);
        assert.deepEqual(JSON.parse(requests[0].init.body), { code: SIGN_IN_CODE, state });
        // Editor telemetry is off. The signed-in workspace sync still posts the
        // session, the inventory, and the scan the sign-in starts.
        const sync = JSON.parse(requests[1].init.body);
        assert.equal(requests[1].init.method, 'POST');
        assert.equal(sync.sessionKey, NEW_KEY);
        assert.equal(sync.events.length, 1);
        assert.equal(sync.events[0].name, 'manual_scan_triggered');
        assert.equal(sync.events[0].props.from, 'signin');
        assert.ok(Array.isArray(sync.extensions));
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);
        assert.deepEqual(ext.errors, []);
        // One scan applies the new workspace's policy.
        assert.deepEqual(ext.monitor.cycles, ['change']);
    } finally {
        ext.dispose();
    }
});

test('a callback that carries a session key instead of a code is refused', async () => {
    const requests = [];
    const secrets = fakeSecrets();
    const ext = activateExtension({ secrets, fetchImpl: async url => { requests.push(url); throw new Error('unexpected'); } });
    try {
        await settle();
        const state = await ext.signIn();
        await ext.callback(`key=${NEW_KEY}&state=${state}`);
        assert.deepEqual(requests, []);
        assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
        assert.equal(ext.errors.length, 1);
        assert.match(ext.errors[0], /could not be verified/);
    } finally {
        ext.dispose();
    }
});

test('a refused code exchange keeps the previous session and asks the user to sign in again', async () => {
    const policyAuth = [];
    const secrets = fakeSecrets(OLD_KEY);
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            if (/\/session\/exchange$/.test(url)) {
                return { ok: false, status: 400, json: async () => ({ error: 'invalid_code' }) };
            }
            if (init.method === 'GET' && /\/policy$/.test(url)) policyAuth.push(init.headers.authorization);
            return { ok: true, status: 200, json: async () => ({ extensionPolicy: { allow: [], deny: [], remove: [] } }) };
        }
    });
    try {
        await settle();
        const state = await ext.signIn();
        await ext.callback(`code=${SIGN_IN_CODE}&state=${state}`);
        assert.equal(ext.errors.length, 1);
        assert.match(ext.errors[0], /sign in again/);
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), OLD_KEY);
        await ext.monitor.runAudit('poll');
        assert.deepEqual(policyAuth, [`Bearer ${OLD_KEY}`]);
    } finally {
        ext.dispose();
    }
});

test('a sign-out during code exchange does not store the new key and revokes it', async () => {
    let releaseExchange = () => {};
    const revoked = [];
    const secrets = fakeSecrets();
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            if (/\/session\/exchange$/.test(url)) {
                await new Promise(resolve => { releaseExchange = resolve; });
                return { ok: true, status: 200, json: async () => ({ sessionKey: NEW_KEY }) };
            }
            if (/\/sign-out$/.test(url)) revoked.push(init.headers.authorization);
            return { ok: true, status: 200, json: async () => ({}) };
        }
    });
    try {
        await settle();
        const state = await ext.signIn();
        const pending = ext.callback(`code=${SIGN_IN_CODE}&state=${state}`);
        await settle();
        await ext.signOut();
        releaseExchange();
        await pending;
        await settle();
        assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
        assert.deepEqual(revoked, [`Bearer ${NEW_KEY}`]);
        assert.deepEqual(ext.errors, []);
    } finally {
        ext.dispose();
    }
});

test('a newer sign-in replaces an in-flight code exchange and revokes its key', async () => {
    const issued = [OLD_KEY, NEW_KEY];
    const releases = [];
    const revoked = [];
    const secrets = fakeSecrets();
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            if (/\/session\/exchange$/.test(url)) {
                const sessionKey = issued.shift();
                await new Promise(resolve => releases.push(resolve));
                return { ok: true, status: 200, json: async () => ({ sessionKey }) };
            }
            if (/\/sign-out$/.test(url)) revoked.push(init.headers.authorization);
            return { ok: true, status: 200, json: async () => ({}) };
        }
    });
    try {
        await settle();
        const firstState = await ext.signIn();
        const firstCallback = ext.callback(`code=${SIGN_IN_CODE}&state=${firstState}`);
        await settle();
        const nextState = await ext.signIn();
        releases.shift()();
        await firstCallback;
        await settle();
        assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
        assert.deepEqual(revoked, [`Bearer ${OLD_KEY}`]);

        const secondCallback = ext.callback(`code=${SIGN_IN_CODE}&state=${nextState}`);
        await settle();
        releases.shift()();
        await secondCallback;
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);
        assert.deepEqual(revoked, [`Bearer ${OLD_KEY}`]);
        assert.deepEqual(ext.errors, []);
    } finally {
        ext.dispose();
    }
});

test('a failed inventory post is retried on the flush timer', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const vscodeStub = {
        version: '1.100.0',
        UIKind: { Desktop: 1, Web: 2 },
        env: { appName: 'Cursor', isTelemetryEnabled: false, machineId: 'machine-a' },
        workspace: { getConfiguration: () => ({ get: () => false }) }
    };
    delete require.cache[require.resolve('../telemetry')];
    const { createTelemetry } = requireWithStubs({ vscode: vscodeStub }, () => require('../telemetry'));
    const posts = [];
    let postOk = false;
    let holdPost = false;
    let releasePost = () => {};
    const telemetry = createTelemetry({
        globalState: { get: () => undefined, update: async () => {} }
    }, {
        vscodeApi: vscodeStub,
        autoFlushMs: 2000,
        getSessionKey: () => NEW_KEY,
        getInstalledExtensions: () => [{ id: 'good.ext', packageJSON: { version: '1.0.0' } }],
        fetchImpl: async (_url, init) => {
            posts.push(JSON.parse(init.body));
            if (holdPost) await new Promise(resolve => { releasePost = resolve; });
            return { ok: postOk, status: postOk ? 200 : 503 };
        }
    });
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].extensions, [{ id: 'good.ext', version: '1.0.0', enabled: true }]);
    postOk = true;
    t.mock.timers.tick(2000);
    await settle();
    assert.equal(posts.length, 2);
    assert.deepEqual(posts[1].extensions, posts[0].extensions);
    t.mock.timers.tick(2000);
    await settle();
    assert.equal(posts.length, 2, 'an accepted inventory is not posted again');

    // A refused post waits 2s, then 4s. A new event during the wait does not skip it.
    postOk = false;
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    const failedAt = posts.length;
    telemetry.record('audit_completed', { trigger: 'manual' });
    t.mock.timers.tick(1999);
    await settle();
    assert.equal(posts.length, failedAt);
    t.mock.timers.tick(1);
    await settle();
    assert.equal(posts.length, failedAt + 1);
    t.mock.timers.tick(3999);
    await settle();
    assert.equal(posts.length, failedAt + 1, 'the second retry waits 4s');
    t.mock.timers.tick(1);
    await settle();
    assert.equal(posts.length, failedAt + 2);

    // The failure above armed an 8s retry. Let it succeed so the next failure starts at 2s.
    postOk = true;
    t.mock.timers.tick(8000);
    await settle();
    postOk = false;
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    holdPost = true;
    t.mock.timers.tick(2000);
    await settle();
    telemetry.record('audit_completed', { trigger: 'manual' });
    const duringFlight = posts.length;
    releasePost();
    holdPost = false;
    await settle();
    t.mock.timers.tick(2000);
    await settle();
    assert.equal(posts.length, duringFlight, 'a timer armed during the post does not shorten the backoff');
    t.mock.timers.tick(2000);
    await settle();
    assert.equal(posts.length, duringFlight + 1);
    telemetry.dispose();
});

test('with telemetry off, a signed-in window posts its inventory only when an event would have been sent', async () => {
    const vscodeStub = {
        version: '1.100.0',
        UIKind: { Desktop: 1, Web: 2 },
        env: { appName: 'Cursor', isTelemetryEnabled: false, machineId: 'machine-a' },
        workspace: { getConfiguration: () => ({ get: () => false }) }
    };
    delete require.cache[require.resolve('../telemetry')];
    const { createTelemetry } = requireWithStubs({ vscode: vscodeStub }, () => require('../telemetry'));
    const store = new Map();
    const posts = [];
    let token = '';
    const telemetry = createTelemetry({
        globalState: { get: k => store.get(k), update: async (k, v) => { store.set(k, v); } }
    }, {
        vscodeApi: vscodeStub,
        autoFlushMs: 0,
        getSessionKey: () => token,
        getInstalledExtensions: () => [{ id: 'good.ext', packageJSON: { version: '1.0.0' } }],
        fetchImpl: async (_url, init) => { posts.push(JSON.parse(init.body)); return { ok: true, status: 200 }; }
    });

    // Signed out: nothing is sent.
    telemetry.record('audit_completed', { trigger: 'manual' });
    telemetry.recordOnce('clean_audit:poll', 'audit_completed', {});
    await telemetry.flush();
    assert.equal(posts.length, 0);

    // Signed in: a flush with nothing to report sends nothing.
    token = NEW_KEY;
    await telemetry.flush();
    assert.equal(posts.length, 0);

    // A usage event sends one post with no events, carrying the session and inventory.
    telemetry.record('report_viewed', {});
    await telemetry.flush();
    assert.equal(posts.length, 1);
    assert.deepEqual(posts[0].events, []);
    assert.equal(posts[0].sessionKey, NEW_KEY);
    assert.deepEqual(posts[0].extensions, [{ id: 'good.ext', version: '1.0.0', enabled: true }]);

    // A scan still reports audit_completed when usage telemetry is off.
    telemetry.record('audit_completed', { trigger: 'poll' });
    await telemetry.flush();
    assert.equal(posts.length, 2);
    assert.equal(posts[1].events.length, 1);
    assert.equal(posts[1].events[0].name, 'audit_completed');

    // The daily clean-poll heartbeat posts once a day, not on every poll.
    telemetry.recordOnce('clean_audit:poll', 'audit_completed', {});
    await telemetry.flush();
    telemetry.recordOnce('clean_audit:poll', 'audit_completed', {});
    await telemetry.flush();
    assert.equal(posts.length, 3);
    telemetry.dispose();
});

test('a callback with no sign-in pending in any window is refused without contacting pkgscan', async () => {
    const requests = [];
    const ext = activateExtension({ secrets: fakeSecrets(), fetchImpl: async url => { requests.push(url); throw new Error('unexpected'); } });
    try {
        await settle();
        await ext.callback(`code=${SIGN_IN_CODE}&state=${'a'.repeat(32)}`);
        assert.deepEqual(requests, []);
        assert.equal(ext.errors.length, 1);
        assert.match(ext.errors[0], /no pkgscan\.dev sign-in is in progress/);
    } finally {
        ext.dispose();
    }
});

test('a second callback that loses the race keeps the key the first callback stored', async () => {
    const secrets = fakeSecrets();
    const revoked = [];
    const releases = [];
    const exchangeCode = () => new Promise(resolve => { releases.push(resolve); });
    const sessions = [0, 1].map(() => createSession({
        secrets,
        exchangeCode,
        revoke: async key => { revoked.push(key); return true; },
        onDidChange: () => {}
    }));
    const state = await sessions[0].beginSignIn();
    const query = `code=${SIGN_IN_CODE}&state=${state}`;
    const first = sessions[0].completeSignIn(query);
    await settle();
    const second = sessions[1].completeSignIn(query);
    await settle();
    assert.equal(releases.length, 2);
    releases[0](NEW_KEY);
    await first;
    releases[1](NEW_KEY);
    const result = await second;
    assert.equal(result.status, 'signed_in');
    assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);
    assert.equal(sessions[0].current(), NEW_KEY);
    assert.equal(sessions[1].current(), NEW_KEY);
    assert.deepEqual(revoked, []);
});

test('a sign-in started in one window finishes in another, and every window picks up the key', async () => {
    const secrets = fakeSecrets();
    const okFetch = async url => ({
        ok: true,
        status: 200,
        json: async () => (/\/session\/exchange$/.test(url) ? { sessionKey: NEW_KEY } : { extensionPolicy: null })
    });
    const started = activateExtension({ secrets, fetchImpl: okFetch });
    const other = activateExtension({ secrets, fetchImpl: okFetch });
    try {
        await settle();
        const state = await started.signIn();
        await other.callback(`code=${SIGN_IN_CODE}&state=${state}`);
        await settle();
        assert.deepEqual(other.errors, []);
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);
        // The pending sign-in is single use.
        assert.equal(secrets.values.has(PENDING_SIGN_IN_KEY), false);
        assert.deepEqual(started.monitor.cycles, ['change']);
        assert.deepEqual(other.monitor.cycles, ['change']);

        await started.callback(`code=${SIGN_IN_CODE}&state=${state}`);
        assert.match(started.errors[0], /no pkgscan\.dev sign-in is in progress/);
    } finally {
        started.dispose();
        other.dispose();
    }
});

test('sign-out deletes the stored key before pkgscan answers the revoke', async () => {
    let releaseRevoke = () => {};
    const revoked = [];
    const secrets = fakeSecrets(OLD_KEY);
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            if (/\/sign-out$/.test(url)) {
                revoked.push(init.headers.authorization);
                await new Promise(resolve => { releaseRevoke = resolve; });
            }
            return { ok: true, status: 200, json: async () => ({}) };
        }
    });
    try {
        await settle();
        const signingOut = ext.signOut();
        await settle();
        assert.deepEqual(revoked, [`Bearer ${OLD_KEY}`]);
        assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
        releaseRevoke();
        await signingOut;
    } finally {
        ext.dispose();
    }
});

function sessionHarness({ now = () => 0, store } = {}) {
    const secrets = fakeSecrets();
    if (store) secrets.store = store(secrets.store);
    const changes = [];
    const revoked = [];
    const session = createSession({
        secrets,
        exchangeCode: async () => NEW_KEY,
        revoke: async key => { revoked.push(key); return true; },
        onDidChange: change => changes.push(change),
        now
    });
    session.watch();
    return { secrets, session, changes, revoked };
}

test('a pending sign-in expires', async () => {
    let clock = 0;
    const { session, secrets } = sessionHarness({ now: () => clock });
    const state = await session.beginSignIn();
    clock = PENDING_SIGN_IN_TTL_MS + 1;
    const result = await session.completeSignIn(`code=${SIGN_IN_CODE}&state=${state}`);
    assert.deepEqual(result, { status: 'invalid', reason: 'not_pending' });
    assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
});

test('a sign-out clicked while the new key is being stored leaves no window signed in to it', async () => {
    let releaseStore = () => {};
    const { session, secrets, changes, revoked } = sessionHarness({
        store: realStore => async (key, value) => {
            if (key === SESSION_SECRET_KEY) await new Promise(resolve => { releaseStore = resolve; });
            return realStore(key, value);
        }
    });
    const state = await session.beginSignIn();
    const completing = session.completeSignIn(`code=${SIGN_IN_CODE}&state=${state}`);
    await settle();
    const signingOut = session.signOut();
    releaseStore();
    assert.equal((await completing).status, 'abandoned');
    assert.equal(await signingOut, true);
    await settle();
    assert.equal(session.current(), '');
    assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
    // This window never switched to the abandoned key, so it never scanned with it.
    assert.deepEqual(changes, []);
    assert.deepEqual(revoked, [NEW_KEY]);
});

test('a sign-out in another window drops a key stored after that sign-out', async () => {
    let releaseStore = () => {};
    const { secrets, session, revoked } = sessionHarness({
        store: realStore => async (key, value) => {
            if (key === SESSION_SECRET_KEY) await new Promise(resolve => { releaseStore = resolve; });
            return realStore(key, value);
        }
    });
    const other = createSession({
        secrets,
        exchangeCode: async () => NEW_KEY,
        revoke: async key => { revoked.push(key); return true; },
        onDidChange: () => {}
    });
    const state = await session.beginSignIn();
    const completing = session.completeSignIn(`code=${SIGN_IN_CODE}&state=${state}`);
    await settle();
    const signingOut = other.signOut();
    await settle();
    releaseStore();
    assert.equal((await completing).status, 'abandoned');
    assert.equal(await signingOut, true);
    await settle();
    assert.equal(session.current(), '');
    assert.equal(other.current(), '');
    assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
    assert.deepEqual(revoked, [NEW_KEY]);
});

test('a stalled sign-in store leaves a newer key that landed after it', async () => {
    const NEWER_KEY = `dg_session_${'ee'.repeat(32)}`;
    let releaseStore = () => {};
    let plantNewer = false;
    const { secrets, session, revoked } = sessionHarness({
        store: realStore => async (key, value) => {
            if (key === SESSION_SECRET_KEY && value === NEW_KEY) {
                await new Promise(resolve => { releaseStore = resolve; });
            }
            await realStore(key, value);
            if (key === SESSION_SECRET_KEY && value === NEW_KEY) plantNewer = true;
        }
    });
    const realGet = secrets.get;
    secrets.get = async key => {
        if (plantNewer && key === SESSION_SECRET_KEY) {
            plantNewer = false;
            secrets.values.set(SESSION_SECRET_KEY, NEWER_KEY);
            return NEWER_KEY;
        }
        return realGet(key);
    };
    const other = createSession({
        secrets,
        exchangeCode: async () => NEWER_KEY,
        revoke: async key => { revoked.push(key); return true; },
        onDidChange: () => {}
    });
    const state = await session.beginSignIn();
    const completing = session.completeSignIn(`code=${SIGN_IN_CODE}&state=${state}`);
    await settle();
    const signingOut = other.signOut();
    await settle();
    releaseStore();
    assert.equal((await completing).status, 'abandoned');
    assert.equal(await signingOut, true);
    await settle();
    assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEWER_KEY);
    assert.equal(session.current(), NEWER_KEY);
    assert.deepEqual(revoked, [NEW_KEY]);
});

test('scanning starts once: when the stored key loads, or after a timeout if secret storage hangs', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });

    const loaded = activateExtension({ secrets: fakeSecrets(OLD_KEY), fetchImpl: async () => { throw new Error('offline'); } });
    try {
        await settle();
        assert.equal(loaded.monitor.starts, 1);
        t.mock.timers.tick(3000);
        assert.equal(loaded.monitor.starts, 1);
        assert.deepEqual(loaded.monitor.cycles, []);
    } finally {
        loaded.dispose();
    }

    let resolveGet = () => {};
    const hung = activateExtension({
        secrets: fakeSecrets(null, () => new Promise(resolve => { resolveGet = resolve; })),
        fetchImpl: async () => { throw new Error('offline'); }
    });
    try {
        await settle();
        assert.equal(hung.monitor.starts, 0);
        t.mock.timers.tick(3000);
        assert.equal(hung.monitor.starts, 1);
        // The key arrives late: one cycle applies its workspace policy, and the monitor is not started again.
        resolveGet(OLD_KEY);
        await settle();
        assert.equal(hung.monitor.starts, 1);
        assert.deepEqual(hung.monitor.cycles, ['change']);
    } finally {
        hung.dispose();
    }
});

test('a 401 for an old key does not delete a newer key another window stored', async () => {
    const policyAuth = [];
    let policyStatus = 401;
    const secrets = fakeSecrets(OLD_KEY);
    const ext = activateExtension({
        secrets,
        fetchImpl: async (url, init) => {
            if (init.method === 'GET' && /\/policy$/.test(url)) policyAuth.push(init.headers.authorization);
            return { ok: policyStatus === 200, status: policyStatus, json: async () => ({ extensionPolicy: { allow: [], deny: [], remove: [] } }) };
        }
    });
    try {
        await settle();
        // Another window signs in. This window has not reloaded the secret yet.
        secrets.values.set(SESSION_SECRET_KEY, NEW_KEY);
        await ext.monitor.runAudit('poll');
        await settle();
        assert.deepEqual(policyAuth, [`Bearer ${OLD_KEY}`]);
        assert.equal(secrets.values.get(SESSION_SECRET_KEY), NEW_KEY);

        // This window picks up the newer key and scans with it.
        assert.deepEqual(ext.monitor.cycles, ['change']);
        policyStatus = 200;
        await ext.monitor.runAudit('poll');
        assert.equal(policyAuth[policyAuth.length - 1], `Bearer ${NEW_KEY}`);

        // A 401 for the key that is still stored signs out and deletes it.
        policyStatus = 401;
        await ext.monitor.runAudit('poll');
        await settle();
        assert.equal(secrets.values.has(SESSION_SECRET_KEY), false);
        await ext.monitor.runAudit('poll');
        assert.equal(policyAuth.length, 3);
    } finally {
        ext.dispose();
    }
});


