/**
 * Workspace allow/deny list applied on the developer machine.
 *
 * The id and version patterns match the pkgscan telemetry contract.
 * Nothing in this file touches the editor API.
 */

const crypto = require('crypto');

const DEFAULT_ENDPOINT = 'https://www.pkgscan.dev/api/telemetry/dev-guard';
const EXTENSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const EXTENSION_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$/;
const SESSION_KEY = /^dg_session_[a-f0-9]{64}$/;
const SIGN_IN_CODE = /^dg_code_[a-f0-9]{64}$/;
const SESSION_SECRET_KEY = 'devGuard.sessionKey';
const POLICY_REGISTRIES = new Set(['vscode-marketplace', 'openvsx', 'cursor-marketplace']);

function telemetryRoute(telemetryEndpoint, route) {
    return `${String(telemetryEndpoint || DEFAULT_ENDPOINT).replace(/\/+$/, '')}/${route}`;
}

function policyEndpoint(telemetryEndpoint) {
    return telemetryRoute(telemetryEndpoint, 'policy');
}

function signOutEndpoint(telemetryEndpoint) {
    return telemetryRoute(telemetryEndpoint, 'sign-out');
}

function sessionExchangeEndpoint(telemetryEndpoint) {
    return telemetryRoute(telemetryEndpoint, 'session/exchange');
}

function sessionClaimEndpoint(telemetryEndpoint) {
    return telemetryRoute(telemetryEndpoint, 'session/claim');
}

/**
 * Builds the external browser sign-in URL on the pkgscan origin, passing
 * the editor callback URI (`<scheme>://<publisher>.<name>/auth`) and a
 * random CSRF `state` token.
 */
function buildSignInUrl(telemetryEndpoint, redirectUri, state, handoff) {
    let origin = 'https://www.pkgscan.dev';
    try {
        origin = new URL(String(telemetryEndpoint || DEFAULT_ENDPOINT)).origin;
    } catch (_error) { /* keep default */ }
    const url = new URL('/auth/dev-guard', origin);
    if (redirectUri) url.searchParams.set('redirect_uri', String(redirectUri));
    if (state) url.searchParams.set('state', String(state));
    if (handoff === 'poll') url.searchParams.set('handoff', 'poll');
    return url.toString();
}

/**
 * Extracts and validates the one-time sign-in code from a
 * `<scheme>://yeeth.dev-guard/auth?code=...&state=...` URI callback. The
 * caller trades the code for a session key, so the key never appears in a URL.
 * With no sign-in pending every callback is refused as `not_pending`, so a
 * link on a web page cannot sign the user into someone else's workspace.
 * Otherwise `state` must equal the pending sign-in's state, or the result is
 * `state_mismatch`.
 * Reads only `code`. The value is trimmed and accepted only when it matches
 * SIGN_IN_CODE (`dg_code_` plus 64 lowercase hex characters). A missing code
 * is `missing_code`; a present code that fails the pattern is `invalid_code`.
 */
function parseAuthCallbackQuery(query, expectedState) {
    if (!expectedState) return { ok: false, reason: 'not_pending' };
    const params = new URLSearchParams(String(query || ''));
    if ((params.get('state') || '') !== expectedState) return { ok: false, reason: 'state_mismatch' };
    const rawCode = params.get('code');
    if (rawCode === null) return { ok: false, reason: 'missing_code' };
    const code = rawCode.trim();
    if (!SIGN_IN_CODE.test(code)) return { ok: false, reason: 'invalid_code' };
    return { ok: true, code };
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

function installedExtensionPayload(extensions) {
    const out = [];
    for (const ext of Array.isArray(extensions) ? extensions : []) {
        if (!ext || (ext.packageJSON && ext.packageJSON.isBuiltin)) continue;
        const id = String(ext.id || '').trim();
        if (!EXTENSION_ID.test(id)) continue;
        const version = String((ext.packageJSON && ext.packageJSON.version) || ext.version || 'latest').slice(0, 32);
        if (!EXTENSION_VERSION.test(version)) continue;
        // `vscode.extensions.all` only contains extensions the editor has turned on.
        // A caller can pass `enabled: false` for one that is still installed and disabled.
        const row = { id, version, enabled: ext.enabled === false ? false : true };
        const installedAt = typeof ext.installedAt === 'string' ? ext.installedAt : null;
        if (installedAt && Number.isFinite(Date.parse(installedAt))) row.installedAt = new Date(installedAt).toISOString();
        const sha = typeof ext.sha256 === 'string' ? ext.sha256.trim().toLowerCase() : '';
        if (/^[a-f0-9]{64}$/.test(sha)) row.sha256 = sha;
        const source = typeof ext.source === 'string' ? ext.source.trim().toLowerCase() : '';
        if (source === 'gallery' || source === 'vsix' || source === 'resource' || source === 'file' || source === 'git') {
            row.source = source;
        }
        const registry = typeof ext.registry === 'string' ? ext.registry.trim().toLowerCase() : '';
        if (row.source === 'gallery' && POLICY_REGISTRIES.has(registry)) row.registry = registry;
        out.push(row);
    }
    return out;
}

/**
 * Installed extensions that are turned off.
 *
 * `extensions.json` lists everything still installed. The editor's live list
 * omits the ones that are disabled, so an id in the manifest and not in that
 * list is disabled. An obsolete or missing folder is an uninstall leftover
 * and is left out; the dashboard then records it as uninstalled.
 *
 * @param {unknown} manifest Parsed `extensions.json` array.
 * @param {Iterable<string>} enabledIds Ids from the editor's live list.
 * @param {{ editorRegistry?: string, obsolete?: Record<string, unknown>, exists?: (folder: string) => boolean }} [options]
 */
function disabledExtensionRows(manifest, enabledIds, options = {}) {
    const enabled = new Set();
    for (const id of enabledIds || []) {
        const key = String(id || '').trim().toLowerCase();
        if (key) enabled.add(key);
    }
    const obsolete = options.obsolete && typeof options.obsolete === 'object' ? options.obsolete : {};
    const exists = typeof options.exists === 'function' ? options.exists : () => true;
    const editorRegistry = typeof options.editorRegistry === 'string'
        ? options.editorRegistry.trim().toLowerCase()
        : '';
    /** @type {Map<string, { row: object, installedAt: number }>} */
    const chosen = new Map();
    if (!Array.isArray(manifest)) return [];
    for (const item of manifest) {
        if (!item || (item.metadata && item.metadata.isBuiltin)) continue;
        const id = item.identifier && typeof item.identifier.id === 'string'
            ? item.identifier.id.trim()
            : '';
        if (!EXTENSION_ID.test(id)) continue;
        const key = id.toLowerCase();
        if (enabled.has(key)) continue;
        const folder = typeof item.relativeLocation === 'string' ? item.relativeLocation : '';
        if (!folder || folder.includes('..') || folder.includes('/') || folder.includes('\\')) continue;
        if (obsolete[folder]) continue;
        if (!exists(folder)) continue;
        const version = String(item.version || 'latest').slice(0, 32);
        if (!EXTENSION_VERSION.test(version)) continue;
        const installedAt = item.metadata && typeof item.metadata.installedTimestamp === 'number'
            && Number.isFinite(item.metadata.installedTimestamp)
            ? item.metadata.installedTimestamp
            : 0;
        const previous = chosen.get(key);
        if (previous && previous.installedAt > installedAt) continue;
        const source = item.metadata && typeof item.metadata.source === 'string'
            ? item.metadata.source.trim().toLowerCase()
            : '';
        const row = {
            id,
            packageJSON: { version },
            enabled: false
        };
        if (installedAt > 0) row.installedAt = new Date(installedAt).toISOString();
        if (source === 'gallery' || source === 'vsix' || source === 'resource' || source === 'file' || source === 'git') {
            row.source = source;
        }
        if (row.source === 'gallery' && POLICY_REGISTRIES.has(editorRegistry)) row.registry = editorRegistry;
        chosen.set(key, { row, installedAt });
    }
    return [...chosen.values()].map((entry) => entry.row);
}

const ADVISORY_ID_MAX_LENGTH = 128;
const MAX_ADVISORY_OVERRIDES = 256;

/** A missing registry means every marketplace. An unknown slug is dropped, not widened. */
function policyRegistry(item) {
    if (typeof item === 'string' || item.registry == null || item.registry === '') return 'all';
    const raw = String(item.registry).trim().toLowerCase();
    if (!raw || raw === 'all' || raw === '*') return 'all';
    const registry = raw === 'open-vsx' ? 'openvsx' : raw;
    return POLICY_REGISTRIES.has(registry) ? registry : null;
}

function policyEntry(item) {
    const rawId = typeof item === 'string' ? item : item && item.id;
    if (typeof rawId !== 'string' || !EXTENSION_ID.test(rawId)) return null;
    const registry = policyRegistry(item);
    if (!registry) return null;
    return { id: rawId.toLowerCase(), registry };
}

/** Advisory ids as the feed's `id` field spells them: trimmed, compared exactly. */
function advisoryIdList(list) {
    const ids = new Set();
    for (const value of Array.isArray(list) ? list : []) {
        if (ids.size >= MAX_ADVISORY_OVERRIDES) break;
        if (typeof value !== 'string') continue;
        const id = value.trim();
        if (id && id.length <= ADVISORY_ID_MAX_LENGTH) ids.add(id);
    }
    return [...ids];
}

/** Duplicate allow entries union their advisory overrides. */
function policyEntryList(list, withOverrides = false) {
    const byKey = new Map();
    for (const item of Array.isArray(list) ? list : []) {
        const entry = policyEntry(item);
        if (!entry) continue;
        const key = `${entry.registry}\n${entry.id}`;
        const prior = byKey.get(key);
        if (withOverrides) {
            entry.advisoryOverrides = advisoryIdList([...(prior ? prior.advisoryOverrides : []), ...advisoryIdList(item.advisoryOverrides)]);
        } else if (prior) {
            continue;
        }
        byKey.set(key, entry);
    }
    return [...byKey.values()];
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

function entryApplies(entry, id, registry) {
    if (entry.id !== id) return false;
    if (entry.registry === 'all' || entry.registry === registry) return true;
    // Cursor's gallery is an Open VSX mirror. Same rule as advisory matching:
    // an openvsx allow, deny, or advisory override also covers that install.
    return registry === 'cursor-marketplace' && entry.registry === 'openvsx';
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
        allow: policyEntryList(policy.allow, true),
        deny: policyEntryList([...(Array.isArray(policy.deny) ? policy.deny : []), ...(Array.isArray(policy.remove) ? policy.remove : [])])
    };
}

/**
 * A malware advisory outranks a workspace allow. The allow entry must list
 * the advisory's id, so a new advisory for the same extension is flagged again.
 */
function workspaceOverridesAdvisory(policy, finding, provenance, editorRegistry) {
    const advisoryId = finding.advisory && finding.advisory.id;
    if (!policy || !advisoryId) return false;
    const id = String(finding.extension.id || '').toLowerCase();
    const registry = installedRegistry(finding.extension, provenance, editorRegistry);
    return policy.allow.some(entry => entryApplies(entry, id, registry) && entry.advisoryOverrides.includes(advisoryId));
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
        const denied = policy.deny.some(entry => entryApplies(entry, id, registry));
        const allowed = policy.allow.some(entry => entryApplies(entry, id, registry));
        return denied && !allowed;
    });
}

module.exports = {
    DEFAULT_ENDPOINT,
    EXTENSION_ID,
    EXTENSION_VERSION,
    SESSION_KEY,
    SESSION_SECRET_KEY,
    policyEndpoint,
    signOutEndpoint,
    sessionExchangeEndpoint,
    sessionClaimEndpoint,
    installationFingerprint,
    buildSignInUrl,
    parseAuthCallbackQuery,
    installedExtensionPayload,
    disabledExtensionRows,
    parseExtensionPolicy,
    workspaceOverridesAdvisory,
    policyRemovals
};
