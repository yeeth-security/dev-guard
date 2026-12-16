/**
 * Workspace allow/deny list applied on the developer machine.
 *
 * The id and version patterns match the pkgscan telemetry contract.
 * Nothing in this file touches the editor API.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_ENDPOINT = 'https://www.pkgscan.dev/api/telemetry/dev-guard';
const EXTENSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const EXTENSION_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$/;
const SESSION_KEY_MAX = 96;
const SESSION_SECRET_KEY = 'devGuard.sessionKey';

function policyEndpoint(telemetryEndpoint) {
    return String(telemetryEndpoint || DEFAULT_ENDPOINT).replace(
        /\/telemetry\/dev-guard\/?$/,
        '/telemetry/dev-guard/policy'
    );
}

/**
 * Builds the external browser sign-in URL on the pkgscan origin, passing
 * the editor callback URI (`<scheme>://<publisher>.<name>/auth`) and a
 * random CSRF `state` token.
 */
function buildSignInUrl(telemetryEndpoint, redirectUri, state) {
    let origin = 'https://www.pkgscan.dev';
    try {
        origin = new URL(String(telemetryEndpoint || DEFAULT_ENDPOINT)).origin;
    } catch (_error) { /* keep default */ }
    const url = new URL('/auth/dev-guard', origin);
    if (redirectUri) url.searchParams.set('redirect_uri', String(redirectUri));
    if (state) url.searchParams.set('state', String(state));
    return url.toString();
}

/**
 * Extracts and validates the session key from a `<scheme>://yeeth.dev-guard/auth?...`
 * URI callback. Requires `state` to match when `expectedState` is non-empty.
 * Accepts `key`, `sessionKey`, `seatToken`, or `token` query parameters.
 */
function parseAuthCallbackQuery(query, expectedState = '') {
    const params = new URLSearchParams(String(query || ''));
    const state = params.get('state') || '';
    if (expectedState && state !== expectedState) {
        return { ok: false, reason: 'state_mismatch' };
    }
    const rawKey = (
        params.get('key') ||
        params.get('sessionKey') ||
        params.get('seatToken') ||
        params.get('token') ||
        ''
    ).trim().slice(0, SESSION_KEY_MAX);
    if (!rawKey) return { ok: false, reason: 'missing_key' };
    return { ok: true, key: rawKey };
}

/**
 * Stable id for one IDE on one computer. `machineId` is the editor's machine
 * id. The raw value is not sent; the result is a SHA-256 hex digest.
 * Returns null when either part is missing.
 */
function installationFingerprint(machineId, appName) {
    const machine = String(machineId || '').trim();
    const app = String(appName || '').trim().toLowerCase();
    if (!machine || !app) return null;
    return crypto.createHash('sha256').update(`devguard-install\n${machine}\n${app}`).digest('hex');
}

function extensionEnabled(ext) {
    if (!ext) return false;
    if (typeof ext.isEnabled === 'boolean') return ext.isEnabled;
    if (typeof ext.enabled === 'boolean') return ext.enabled;
    return true;
}

/** Install times from the editor's extensions.json, keyed by lowercase id. */
function loadInstallTimes(extensionPath) {
    const times = new Map();
    if (!extensionPath) return times;
    try {
        const file = path.join(path.dirname(extensionPath), 'extensions.json');
        const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
        if (!Array.isArray(raw)) return times;
        for (const entry of raw) {
            const id = entry && entry.identifier && entry.identifier.id;
            const ts = entry && entry.metadata && entry.metadata.installedTimestamp;
            if (!id || typeof ts !== 'number' || !Number.isFinite(ts)) continue;
            times.set(String(id).toLowerCase(), new Date(ts).toISOString());
        }
    } catch (_error) {
        return times;
    }
    return times;
}

function installedExtensionPayload(extensions) {
    const out = [];
    for (const ext of Array.isArray(extensions) ? extensions : []) {
        if (!ext || (ext.packageJSON && ext.packageJSON.isBuiltin)) continue;
        const id = String(ext.id || '').trim();
        if (!EXTENSION_ID.test(id)) continue;
        const version = String((ext.packageJSON && ext.packageJSON.version) || ext.version || 'latest').slice(0, 32);
        if (!EXTENSION_VERSION.test(version)) continue;
        const row = { id, version, enabled: extensionEnabled(ext) };
        const installedAt = typeof ext.installedAt === 'string' ? ext.installedAt : null;
        if (installedAt && Number.isFinite(Date.parse(installedAt))) row.installedAt = new Date(installedAt).toISOString();
        const sha = typeof ext.sha256 === 'string' ? ext.sha256.trim().toLowerCase() : '';
        if (/^[a-f0-9]{64}$/.test(sha)) row.sha256 = sha;
        const source = typeof ext.source === 'string' ? ext.source.trim().toLowerCase() : '';
        if (source === 'gallery' || source === 'vsix' || source === 'resource' || source === 'file' || source === 'git') {
            row.source = source;
        }
        const registry = typeof ext.registry === 'string' ? ext.registry.trim().toLowerCase() : '';
        if (
            row.source === 'gallery'
            && (registry === 'vscode-marketplace' || registry === 'openvsx' || registry === 'cursor-marketplace')
        ) {
            row.registry = registry;
        }
        out.push(row);
        if (out.length >= 200) break;
    }
    return out;
}

function policyRemovals(extensions, policy) {
    const allow = new Set((policy && policy.allow || []).map(id => String(id).toLowerCase()));
    // Deny is the workspace list. `remove` is the server's hint for this
    // machine. Uninstall either when it is actually installed here.
    const remove = new Set(
        [...(policy && policy.deny || []), ...(policy && policy.remove || [])]
            .map(id => String(id).toLowerCase())
    );
    return (Array.isArray(extensions) ? extensions : []).filter(ext => {
        if (!ext || (ext.packageJSON && ext.packageJSON.isBuiltin)) return false;
        const id = String(ext.id || '').toLowerCase();
        return id && remove.has(id) && !allow.has(id);
    });
}

module.exports = {
    SESSION_SECRET_KEY,
    policyEndpoint,
    installationFingerprint,
    buildSignInUrl,
    parseAuthCallbackQuery,
    installedExtensionPayload,
    policyRemovals,
    loadInstallTimes,
    extensionEnabled
};
