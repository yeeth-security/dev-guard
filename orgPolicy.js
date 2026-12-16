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
const SESSION_KEY = /^dg_session_[a-f0-9]{64}$/;
const SESSION_KEY_MAX = 96;
const SESSION_SECRET_KEY = 'devGuard.sessionKey';

function policyEndpoint(telemetryEndpoint) {
    return `${String(telemetryEndpoint || DEFAULT_ENDPOINT).replace(/\/+$/, '')}/policy`;
}

function signOutEndpoint(telemetryEndpoint) {
    return `${String(telemetryEndpoint || DEFAULT_ENDPOINT).replace(/\/+$/, '')}/sign-out`;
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
 * URI callback. `state` must equal the value this window generated for its
 * own sign-in. With no sign-in pending every callback is refused, so a link
 * on a web page cannot sign the user into someone else's workspace.
 * Reads only `key`. The value is trimmed and not truncated. It is accepted
 * only when it matches SESSION_KEY (`dg_session_` plus 64 lowercase hex
 * characters). A missing key is `missing_key`; a present key that fails the
 * pattern is `invalid_key`.
 */
function parseAuthCallbackQuery(query, expectedState) {
    const params = new URLSearchParams(String(query || ''));
    const state = params.get('state') || '';
    if (!expectedState || state !== expectedState) {
        return { ok: false, reason: 'state_mismatch' };
    }
    const rawKey = params.get('key');
    if (rawKey === null) return { ok: false, reason: 'missing_key' };
    const sessionKey = String(rawKey).trim();
    if (!SESSION_KEY.test(sessionKey)) return { ok: false, reason: 'invalid_key' };
    return { ok: true, sessionKey };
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
        // The editor only lists enabled extensions, so every row is enabled.
        const row = { id, version, enabled: true };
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
    }
    return out;
}

const POLICY_REGISTRIES = new Set(['vscode-marketplace', 'openvsx', 'cursor-marketplace']);

function policyEntry(item) {
    const rawId = typeof item === 'string' ? item : item && item.id;
    if (typeof rawId !== 'string' || !EXTENSION_ID.test(rawId)) return null;
    const rawRegistry = typeof item === 'string' ? 'all' : String(item.registry || 'all').trim().toLowerCase();
    return {
        id: rawId.toLowerCase(),
        registry: POLICY_REGISTRIES.has(rawRegistry) ? rawRegistry : 'all'
    };
}

function policyEntryList(list) {
    const out = [];
    const seen = new Set();
    for (const item of Array.isArray(list) ? list : []) {
        const entry = policyEntry(item);
        if (!entry) continue;
        const key = `${entry.registry}\n${entry.id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(entry);
    }
    return out;
}

/**
 * Gallery installs carry the editor's marketplace. Sideloads have none, so
 * only an "all marketplaces" rule applies to them.
 */
function installedRegistry(ext, provenance, editorRegistry) {
    if (ext && typeof ext.registry === 'string' && POLICY_REGISTRIES.has(ext.registry)) return ext.registry;
    const prov = provenance && provenance.get(String(ext && ext.id || '').toLowerCase());
    if (prov && prov.source === 'gallery' && editorRegistry && POLICY_REGISTRIES.has(editorRegistry)) {
        return editorRegistry;
    }
    return null;
}

function entryApplies(ruleRegistry, installedRegistry) {
    if (!ruleRegistry || ruleRegistry === 'all') return true;
    return ruleRegistry === installedRegistry;
}

/**
 * Turns the server's policy body into allow and deny entries, or null when
 * there is no policy. `remove` is the server's hint for this machine and is
 * merged into deny. A string id means every marketplace.
 */
function parseExtensionPolicy(body) {
    const policy = body && body.extensionPolicy;
    if (!policy || typeof policy !== 'object') return null;
    return {
        allow: policyEntryList(policy.allow),
        deny: policyEntryList([...(Array.isArray(policy.deny) ? policy.deny : []), ...(Array.isArray(policy.remove) ? policy.remove : [])])
    };
}

function extensionAllowedByWorkspace(policy, ext, provenance, editorRegistry) {
    if (!policy || !ext) return false;
    const id = String(ext.id || '').toLowerCase();
    const registry = installedRegistry(ext, provenance, editorRegistry);
    return policy.allow.some(entry => entry.id === id && entryApplies(entry.registry, registry));
}

/** Installed extensions the policy denies. A workspace allow entry wins over deny. */
function policyRemovals(extensions, policy, context) {
    const provenance = context && context.provenance;
    const editorRegistry = context && context.editorRegistry;
    return (Array.isArray(extensions) ? extensions : []).filter(ext => {
        if (!ext || (ext.packageJSON && ext.packageJSON.isBuiltin)) return false;
        const id = String(ext.id || '').toLowerCase();
        if (!id || !policy) return false;
        const registry = installedRegistry(ext, provenance, editorRegistry);
        const denied = policy.deny.some(entry => entry.id === id && entryApplies(entry.registry, registry));
        const allowed = policy.allow.some(entry => entry.id === id && entryApplies(entry.registry, registry));
        return denied && !allowed;
    });
}

module.exports = {
    DEFAULT_ENDPOINT,
    EXTENSION_ID,
    EXTENSION_VERSION,
    SESSION_KEY,
    SESSION_KEY_MAX,
    SESSION_SECRET_KEY,
    policyEndpoint,
    signOutEndpoint,
    installationFingerprint,
    buildSignInUrl,
    parseAuthCallbackQuery,
    installedExtensionPayload,
    parseExtensionPolicy,
    extensionAllowedByWorkspace,
    policyRemovals,
    loadInstallTimes
};
