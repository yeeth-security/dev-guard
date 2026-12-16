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
    assert.deepEqual(
        parseAuthCallbackQuery('key=sess_xyz_99&state=s1', 's1'),
        { ok: true, key: 'sess_xyz_99' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('sessionKey=sess_2&state=s1', 's1'),
        { ok: true, key: 'sess_2' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('key=sess_xyz_99&state=wrong', 's1'),
        { ok: false, reason: 'state_mismatch' }
    );
    assert.deepEqual(
        parseAuthCallbackQuery('state=s1', 's1'),
        { ok: false, reason: 'missing_key' }
    );
});

test('auth URI callback is refused when this window started no sign-in', () => {
    for (const query of ['key=attacker_key', 'key=attacker_key&state=', 'key=attacker_key&state=guess']) {
        assert.deepEqual(parseAuthCallbackQuery(query, ''), { ok: false, reason: 'state_mismatch' });
    }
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

test('telemetry flush omits seatToken and extensions when token is empty, and attaches them with GET policy when set', async () => {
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
    let currentToken = '';
    const sha = 'b'.repeat(64);
    const telemetry = createTelemetry(context, {
        vscodeApi: vscodeStub,
        autoFlushMs: 0,
        getSeatToken: () => currentToken,
        getInstalledExtensions: () => [
            {
                id: 'good.ext',
                packageJSON: { version: '1.2.3' },
                installedAt: '2026-01-02T00:00:00.000Z',
                sha256: sha,
                source: 'gallery'
            }
        ],
        fetchImpl: async (url, init) => {
            requests.push({ url, method: init.method, headers: init.headers, body: init.body ? JSON.parse(init.body) : null });
            if (init.method === 'GET') {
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

    // Empty seat token: seatToken, fingerprint, and extensions are omitted, and GET policy does not fire.
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(requests.length, 1);
    assert.equal('seatToken' in requests[0].body, false);
    assert.equal('fingerprint' in requests[0].body, false);
    assert.equal('extensions' in requests[0].body, false);
    assert.equal(await telemetry.pullExtensionPolicy(), null);
    assert.equal(requests.length, 1);

    // Non-empty seat token: POST includes seatToken + extensions (with sha256, source, enabled: true),
    // and GET /policy sends Authorization: Bearer <token>.
    currentToken = 'seat_test_token_123';
    telemetry.record('audit_completed', { trigger: 'manual' });
    await telemetry.flush();
    assert.equal(requests.length, 2);
    assert.equal(requests[1].body.seatToken, 'seat_test_token_123');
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
    assert.equal(requests[2].headers.authorization, 'Bearer seat_test_token_123');
    assert.equal(requests[2].headers['x-devguard-fingerprint'], installationFingerprint('machine-a', 'Cursor'));
    assert.deepEqual(policy, {
        allow: [{ id: 'allowed.ext', registry: 'all' }],
        deny: [{ id: 'denied.ext', registry: 'all' }]
    });
});

test('audit cycle uninstalls workspace-denied extension and skips workspace-allowed advisory match', async () => {
    const Module = require('module');
    const fs = require('fs');
    const os = require('os');
    const path = require('path');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'devguard-org-policy-'));
    const uninstalled = [];
    const warnings = [];
    const fakeVscode = {
        extensions: {
            all: [
                { id: 'Denied.Ext', packageJSON: { version: '1.0.0' } },
                { id: 'Allowed.ByOrg', packageJSON: { version: '2.0.0' } },
                { id: 'Both.InPolicy', packageJSON: { version: '3.0.0' } }
            ]
        },
        workspace: {
            getConfiguration: () => ({
                get: (key, fallback) => {
                    if (key === 'removalMode') return 'warn';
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
                fetchPkgscanAdvisories: async () => ({
                    entries: [
                        { extensionId: 'allowed.byorg', version: '*', severity: 'critical', registry: null }
                    ],
                    rawItems: [],
                    etag: null,
                    minWaitMs: 0
                })
            };
        }
        return originalLoad.call(this, request, ...rest);
    };
    delete require.cache[require.resolve('../extension')];
    const { checkAndReportMaliciousExtensions } = require('../extension');
    Module._load = originalLoad;

    const store = new Map();
    const context = {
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
        pullExtensionPolicy: async () => parseExtensionPolicy({
            extensionPolicy: {
                allow: ['allowed.byorg', 'both.inpolicy'],
                deny: ['denied.ext', 'both.inpolicy'],
                remove: ['Denied.Ext', 'Both.InPolicy']
            }
        })
    };
    const auditEvents = [];
    const audit = { record: event => auditEvents.push(event) };

    try {
        await checkAndReportMaliciousExtensions(context, telemetry, { show() {}, appendLine() {} }, 'manual', null, audit);

        // Denied.Ext is uninstalled even though it was in local devGuard.allowlist;
        // Both.InPolicy is skipped because it is also in workspace allow.
        assert.deepEqual(uninstalled, ['Denied.Ext']);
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
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});


