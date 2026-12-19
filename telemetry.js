/**
 * Anonymous usage and security telemetry for dev-guard.
 *
 * Why this file exists:
 *   Gives us aggregate, per-install (`installId`) insight into what protects
 *   users in the field — such as editor health check posture, blocked malicious
 *   downloads, unscanned extension warnings/refusals, and pkgscan.dev report
 *   views — without ever collecting file paths, and without blasting
 *   duplicate state events to the server.
 *
 *   Signed out, nothing identifies the machine. Once the user signs in to a
 *   pkgscan.dev workspace, each flush also carries the session key and a hash
 *   of the editor's machine id, plus the installed extension list whenever it
 *   differs from the last full list pkgscan accepted, so the workspace can apply
 *   its allow/deny list. A list that does not fit is cut to the longest prefix
 *   and marked truncated; that full list is not sent again until it changes.
 *   A post pkgscan did not accept is put back and retried with exponential
 *   backoff. That payload is sent even when
 *   usage telemetry is off, until the user signs out: the allow/deny list
 *   cannot be applied without it. With telemetry off, a signed-in window posts
 *   it only when an event would have been sent, and that post still includes
 *   audit_completed and manual_scan_triggered so the workspace scan time stays
 *   current. Other events are left out. The post still names the random
 *   install id, DevGuard, editor, and OS versions, which pkgscan requires and
 *   shows on the workspace seat. The last
 *   policy for that session key is cached under a hash of the session key so a
 *   failed refresh can reuse it. Signing out drops the cache; the key itself is
 *   never stored.
 *
 * Deduplication model:
 *   - `recordState(stateKey, name, props)`: Persists a hash of `props` in
 *     `globalState` and only queues an event when a user's state actually
 *     changes (e.g., when they fix a health check item or toggle the proxy).
 *   - `recordOnce(dedupKey, name, props, ttlMs)`: Suppresses repeat events
 *     within `ttlMs` (e.g., viewing the same flagged README or daily heartbeats)
 *     so open windows never flood the server.
 *   - `record(name, props)`: Queues discrete user actions and schedules a
 *     debounced background flush so interactive security decisions are sent
 *     promptly without waiting for the next 5-minute poll.
 */

const vscode = require('vscode');

// Workspace facts, not usage telemetry. A signed-in window sends these even
// when usage telemetry is off, so the site's latest scan stays current.
const WORKSPACE_EVENT_NAMES = new Set(['audit_completed', 'manual_scan_triggered']);
const crypto = require('crypto');
const os = require('os');
const {
    DEFAULT_ENDPOINT,
    EXTENSION_ID,
    EXTENSION_VERSION,
    SESSION_KEY,
    policyEndpoint,
    signOutEndpoint,
    sessionExchangeEndpoint,
    sessionClaimEndpoint,
    installedExtensionPayload,
    installationFingerprint,
    parseExtensionPolicy
} = require('./orgPolicy');

const INSTALL_ID_KEY = 'devGuard.installId';
const NOTICE_KEY = 'devGuard.telemetryNoticeVersion';
const STATE_HASHES_KEY = 'devGuard.telemetryStateHashes';
const COOLDOWNS_KEY = 'devGuard.telemetryCooldowns';
const POLICY_CACHE_KEY = 'devGuard.extensionPolicyCache';
const NOTICE_VERSION = 1;
const MAX_QUEUE = 25;
const MAX_STRING = 64;
const MAX_PROPS = 12;
const FLUSH_TIMEOUT_MS = 5000;
const DEFAULT_AUTO_FLUSH_MS = 2000;
const DEFAULT_ONCE_TTL_MS = 24 * 60 * 60 * 1000;
// A refused post waits 2s, then 4s, and so on, up to five minutes.
const RETRY_MAX_MS = 5 * 60 * 1000;
// 80KB stays under the server's 96KB body limit.
const MAX_INVENTORY_JSON = 80 * 1024;

/** Strict validators for identifier props so free-form text cannot leak. */
const PROP_VALUE_VALIDATORS = {
    extension_id: EXTENSION_ID,
    installed_version: EXTENSION_VERSION
};

/** Buckets an extension count so raw inventory sizes are not transmitted. */
function bucketCount(value) {
    if (value <= 0) return '0';
    if (value <= 10) return '1-10';
    if (value <= 25) return '11-25';
    if (value <= 50) return '26-50';
    if (value <= 100) return '51-100';
    return '100+';
}

/** Buckets an audit duration into coarse latency bands. */
function bucketDuration(ms) {
    if (ms < 250) return '<250ms';
    if (ms < 1000) return '250ms-1s';
    if (ms < 5000) return '1-5s';
    return '>5s';
}

/** Strips unknown types and enforces strict key/value bounds on event props. */
function sanitizeProps(props) {
    const cleaned = {};
    if (!props) return cleaned;
    let count = 0;
    for (const [key, value] of Object.entries(props)) {
        if (count >= MAX_PROPS) break;
        if (!/^[a-z0-9_]{1,40}$/.test(key)) continue;
        if (typeof value === 'boolean') {
            cleaned[key] = value;
        } else if (typeof value === 'number' && Number.isFinite(value)) {
            cleaned[key] = value;
        } else if (typeof value === 'string') {
            const text = value.slice(0, MAX_STRING);
            const validator = PROP_VALUE_VALIDATORS[key];
            if (validator && !validator.test(text)) continue;
            cleaned[key] = text;
        } else {
            continue;
        }
        count++;
    }
    return cleaned;
}

/** Builds a deterministic string fingerprint from sanitized props for state deduplication. */
function stateFingerprint(props) {
    const cleaned = sanitizeProps(props);
    return Object.keys(cleaned).sort().map(k => `${k}=${String(cleaned[k])}`).join('&');
}

function hashSessionKey(token) {
    return crypto.createHash('sha256').update(token).digest('hex');
}

function getOrCreateInstallId(context) {
    try {
        const existing = context.globalState.get(INSTALL_ID_KEY);
        if (typeof existing === 'string' && existing.length > 0) return existing;
    } catch (error) {
        console.warn('Could not read telemetry install ID:', error);
    }
    const installId = crypto.randomUUID();
    try { void context.globalState.update(INSTALL_ID_KEY, installId); }
    catch (error) { console.warn('Could not persist telemetry install ID:', error); }
    return installId;
}

function readStateMap(context, key) {
    try {
        const raw = context && context.globalState ? context.globalState.get(key) : null;
        return raw && typeof raw === 'object' ? { ...raw } : {};
    } catch (_error) {
        return {};
    }
}

function writeStateMap(context, key, value) {
    try {
        if (context && context.globalState) void context.globalState.update(key, value);
    } catch (_error) { /* ignore storage errors */ }
}

function createTelemetry(context, options = {}) {
    const vscodeApi = options.vscodeApi || vscode;
    const fetchImpl = options.fetchImpl || fetch;
    const nowFn = options.now || Date.now;
    const autoFlushMs = options.autoFlushMs !== undefined ? options.autoFlushMs : DEFAULT_AUTO_FLUSH_MS;
    const endpoint = process.env.DEV_GUARD_TELEMETRY_URL || DEFAULT_ENDPOINT;
    const installId = getOrCreateInstallId(context);
    const sessionId = crypto.randomUUID();
    const appName = vscodeApi.env.appName || 'unknown';
    const fingerprint =
        installationFingerprint(vscodeApi.env && vscodeApi.env.machineId, appName) ||
        installationFingerprint(installId, appName);
    const queue = [];
    const extensionPackage = (context.extension && context.extension.packageJSON) || {};

    let flushPromise = null;
    let noticePromise = null;
    let autoFlushTimer = null;
    const activeControllers = new Set();
    let disposed = false;
    // Set when telemetry is off but a signed-in workspace still needs the next post.
    let workspaceSyncDue = false;
    // Digest of the session key and the full extension list pkgscan last accepted.
    // A truncated post still counts. Resending its prefix would not deliver the
    // rows that did not fit, so the same full list waits until it changes.
    let acceptedInventory = null;
    // Failures in a row. A success resets it, and the next retry waits longer.
    let failedFlushes = 0;
    // Loaded lazily. null after sign-out so a slow globalState delete cannot restore it.
    let policyCacheLoaded = false;
    let policyCache = null;

    function isEnabled() {
        if (disposed) return false;
        try {
            if (typeof vscodeApi.env.isTelemetryEnabled === 'boolean' && !vscodeApi.env.isTelemetryEnabled) return false;
            return vscodeApi.workspace.getConfiguration('devGuard').get('telemetry.enabled', true) !== false;
        } catch (error) {
            console.warn('Could not read telemetry setting:', error);
            return false;
        }
    }

    function armFlush(delayMs) {
        if (autoFlushTimer) {
            clearTimeout(autoFlushTimer);
            autoFlushTimer = null;
        }
        autoFlushTimer = setTimeout(() => {
            autoFlushTimer = null;
            void flush();
        }, delayMs);
        if (typeof autoFlushTimer.unref === 'function') autoFlushTimer.unref();
    }

    function scheduleFlush(delayMs) {
        if (delayMs <= 0 || autoFlushTimer) return;
        armFlush(delayMs);
    }

    function scheduleAutoFlush() {
        scheduleFlush(autoFlushMs);
    }

    // A record() during the failed post arms the short debounce. Replace it.
    function scheduleRetry() {
        const delay = Math.min(autoFlushMs * 2 ** Math.min(failedFlushes, 8), RETRY_MAX_MS);
        if (delay <= 0) return;
        failedFlushes++;
        armFlush(delay);
    }

    /**
     * Queues a usage event. With telemetry off the event is dropped, except a
     * signed-in scan event, which the workspace still needs. A signed-in
     * window still schedules its inventory post. Returns true when a post was
     * scheduled either way.
     */
    function record(name, props) {
        if (!isEnabled() && !(hasSessionKey() && WORKSPACE_EVENT_NAMES.has(name))) return requestWorkspaceSync();
        if (queue.length >= MAX_QUEUE) return false;
        queue.push({ name, props: sanitizeProps(props), ts: nowFn() });
        scheduleAutoFlush();
        return true;
    }

    function requestWorkspaceSync() {
        if (disposed || !hasSessionKey()) return false;
        workspaceSyncDue = true;
        scheduleAutoFlush();
        return true;
    }

    /** Records an event only when the user's state for `stateKey` has changed since last reported. */
    function recordState(stateKey, name, props) {
        if (!isEnabled() || !stateKey) return false;
        const fp = stateFingerprint(props);
        const hashes = readStateMap(context, STATE_HASHES_KEY);
        if (hashes[stateKey] === fp) return false;
        if (!record(name, props)) return false;
        hashes[stateKey] = fp;
        writeStateMap(context, STATE_HASHES_KEY, hashes);
        return true;
    }

    /** Records an event at most once per `ttlMs` window for `dedupKey`. */
    function recordOnce(dedupKey, name, props, ttlMs = DEFAULT_ONCE_TTL_MS) {
        if (!dedupKey || !(isEnabled() || hasSessionKey())) return false;
        const now = nowFn();
        const cooldowns = readStateMap(context, COOLDOWNS_KEY);
        const lastAt = Number(cooldowns[dedupKey]) || 0;
        if (lastAt > 0 && (now - lastAt) < ttlMs) return false;
        if (!record(name, props)) return false;
        // Prune expired entries when the cooldown map grows beyond 100 keys.
        const keys = Object.keys(cooldowns);
        if (keys.length >= 100) {
            for (const k of keys) {
                if ((now - (Number(cooldowns[k]) || 0)) >= DEFAULT_ONCE_TTL_MS) delete cooldowns[k];
            }
        }
        cooldowns[dedupKey] = now;
        writeStateMap(context, COOLDOWNS_KEY, cooldowns);
        return true;
    }

    /** Installed extensions sorted by id, or null when the list could not be read, which is not the same as none. */
    function readInventory() {
        if (typeof options.getInstalledExtensions !== 'function') return null;
        try {
            return installedExtensionPayload(options.getInstalledExtensions()).sort((a, b) => a.id.localeCompare(b.id));
        } catch (error) {
            console.warn('Could not read installed extensions:', error);
            return null;
        }
    }

    function inventoryDigest(sessionKey, rows) {
        return crypto.createHash('sha256').update(`${sessionKey}\n${JSON.stringify(rows)}`).digest('hex');
    }

    /** Resolves false when pkgscan did not accept the batch. The caller retries it. */
    async function postBatch(events) {
        const sessionKey = readSessionKey();
        const payload = {
            v: 1, installId, sessionId,
            extension: {
                version: extensionPackage.version || 'unknown',
                appName: vscodeApi.env.appName || 'unknown',
                appHost: vscodeApi.env.appHost || 'unknown',
                uiKind: vscodeApi.UIKind && vscodeApi.env.uiKind === vscodeApi.UIKind.Web ? 'web' : 'desktop',
                vscodeVersion: vscodeApi.version || 'unknown',
                os: os.platform()
            },
            events
        };
        if (sessionKey) {
            payload.sessionKey = sessionKey;
            if (fingerprint) payload.fingerprint = fingerprint;
        }
        let acceptDigest = null;
        try {
            const rows = sessionKey ? readInventory() : null;
            const digest = rows && inventoryDigest(sessionKey, rows);
            // pkgscan keeps the last list it accepted when `extensions` is omitted.
            // Remember the full list. A cut prefix is flagged with inventoryTruncated;
            // posting that prefix again would not send the rows that did not fit.
            if (digest && digest !== acceptedInventory) {
                payload.extensions = rows;
                if (JSON.stringify(payload).length > MAX_INVENTORY_JSON) {
                    payload.extensions = [];
                    payload.inventoryTruncated = true;
                    let length = JSON.stringify(payload).length;
                    let kept = 0;
                    for (; kept < rows.length; kept++) {
                        // A row after the first also adds its comma separator.
                        length += JSON.stringify(rows[kept]).length + (kept > 0 ? 1 : 0);
                        if (length > MAX_INVENTORY_JSON) break;
                    }
                    payload.extensions = rows.slice(0, kept);
                }
                acceptDigest = digest;
            }
            const response = await request(endpoint, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!response.ok) {
                console.warn(`Telemetry request failed: ${response.status}`);
                return false;
            }
            if (acceptDigest) acceptedInventory = acceptDigest;
            return true;
        } catch (error) {
            if (!disposed) {
                console.warn('Telemetry request failed:', error && error.name ? error.name : error);
            }
            return false;
        }
    }

    /**
     * One pkgscan request. `read` runs inside the timeout, so a stalled body
     * is aborted too. Dispose aborts every request still in flight.
     */
    async function request(url, init, read = response => response) {
        const controller = new AbortController();
        activeControllers.add(controller);
        const timer = setTimeout(() => controller.abort(), FLUSH_TIMEOUT_MS);
        if (typeof timer.unref === 'function') timer.unref();
        try {
            return await read(await fetchImpl(url, { ...init, signal: controller.signal }));
        } finally {
            clearTimeout(timer);
            activeControllers.delete(controller);
        }
    }

    function flush() {
        if (disposed) return Promise.resolve();
        if (!isEnabled()) {
            for (let i = queue.length - 1; i >= 0; i--) {
                if (!hasSessionKey() || !WORKSPACE_EVENT_NAMES.has(queue[i].name)) queue.splice(i, 1);
            }
        }
        // A flush already in flight drains events queued while it waits.
        // Clearing the timer here would strand that batch until the next poll.
        if (flushPromise) return flushPromise;
        if (autoFlushTimer) { clearTimeout(autoFlushTimer); autoFlushTimer = null; }
        if (queue.length === 0 && !workspaceSyncDue) return Promise.resolve();

        flushPromise = (async () => {
            do {
                workspaceSyncDue = false;
                const events = queue.splice(0, MAX_QUEUE).filter((event) =>
                    isEnabled() || (hasSessionKey() && WORKSPACE_EVENT_NAMES.has(event.name)));
                if (events.length === 0 && !hasSessionKey()) continue;
                const accepted = await postBatch(events);
                if (accepted) failedFlushes = 0;
                if (accepted || disposed) continue;
                // The batch left the queue before pkgscan answered. Put it back.
                // A signed-in post with no events still has to be retried: that
                // post is the inventory sync, and nothing else will send it.
                if (events.length > 0) queue.unshift(...events);
                workspaceSyncDue = true;
                break;
            } while (!disposed && queue.length > 0 && (isEnabled() || hasSessionKey()));
        })().finally(() => {
            flushPromise = null;
            if (disposed) return;
            if (workspaceSyncDue) scheduleRetry();
            else if (queue.length > 0 && (isEnabled() || hasSessionKey())) scheduleAutoFlush();
        });
        return flushPromise;
    }

    /** No-op: telemetry is documented in Settings (`devGuard.telemetry.enabled`) to avoid startup popup noise. */
    function showNoticeOnce() {}

    /**
     * Synchronously cancels pending timers and aborts any in-flight request so
     * telemetry never delays Extension Host shutdown or editor updates.
     */
    function dispose() {
        disposed = true;
        queue.length = 0;
        workspaceSyncDue = false;
        if (autoFlushTimer) { clearTimeout(autoFlushTimer); autoFlushTimer = null; }
        for (const controller of activeControllers) controller.abort();
        activeControllers.clear();
    }

    function readSessionKey() {
        if (typeof options.getSessionKey !== 'function') return '';
        try {
            const sessionKey = String(options.getSessionKey() || '').trim();
            return SESSION_KEY.test(sessionKey) ? sessionKey : '';
        } catch (_error) {
            return '';
        }
    }

    function hasSessionKey() {
        return readSessionKey() !== '';
    }

    function readStoredPolicyCache() {
        try {
            const raw = context && context.globalState ? context.globalState.get(POLICY_CACHE_KEY) : null;
            if (!raw || typeof raw !== 'object' || typeof raw.tokenHash !== 'string') return null;
            // A cache written by an older version can lack fields the current parser adds.
            return { tokenHash: raw.tokenHash, policy: parseExtensionPolicy({ extensionPolicy: raw.policy }) };
        } catch (_error) {
            return null;
        }
    }

    function currentPolicyCache() {
        if (!policyCacheLoaded) {
            policyCacheLoaded = true;
            policyCache = readStoredPolicyCache();
        }
        return policyCache;
    }

    /** Last good policy for this session key only. Another workspace's cache is not applied. */
    function cachedPolicyFor(token) {
        const entry = currentPolicyCache();
        if (!entry || entry.tokenHash !== hashSessionKey(token)) return null;
        return entry.policy;
    }

    function rememberPolicy(token, policy) {
        policyCacheLoaded = true;
        policyCache = {
            tokenHash: hashSessionKey(token),
            policy: policy ?? null
        };
        writeStateMap(context, POLICY_CACHE_KEY, policyCache);
    }

    function clearPolicyCache() {
        policyCacheLoaded = true;
        policyCache = null;
        writeStateMap(context, POLICY_CACHE_KEY, undefined);
    }

    /**
     * Loads the workspace allow/deny list for the current session key.
     * A missing token does not clear the cache: a startup scan can run
     * before the session key is loaded.
     */
    async function pullExtensionPolicy() {
        const token = readSessionKey();
        if (!token || disposed) return { status: 'signed_out', policy: null };
        try {
            const headers = { authorization: `Bearer ${token}` };
            if (fingerprint) headers['x-devguard-fingerprint'] = fingerprint;
            const reply = await request(policyEndpoint(endpoint), { method: 'GET', headers }, async response => ({
                status: response.status,
                ok: response.ok,
                body: response.ok ? await response.json() : null
            }));
            // The session key can change while this request is in flight. A 401 for the
            // old key must not sign out the key the user just stored.
            if (readSessionKey() !== token) return { status: 'signed_out', policy: null };
            if (reply.status === 401 || reply.status === 403) {
                clearPolicyCache();
                return { status: 'unauthorized', policy: null, sessionKey: token };
            }
            if (!reply.ok) return { status: 'unavailable', policy: cachedPolicyFor(token) };
            const policy = parseExtensionPolicy(reply.body);
            rememberPolicy(token, policy);
            return { status: 'ok', policy };
        } catch (_error) {
            // The key can change while the request is failing. The previous
            // workspace's cache must not be applied to the new session.
            if (readSessionKey() !== token) return { status: 'signed_out', policy: null };
            return { status: 'unavailable', policy: cachedPolicyFor(token) };
        }
    }

    /**
     * Asks pkgscan to forget this session key. Returns false when the server
     * cannot be reached; the caller still clears the key on this editor,
     * so the key's cached policy is dropped either way. A cache that belongs
     * to another key is kept: revoking an abandoned sign-in must not drop the
     * current session's policy.
     */
    async function signOut(token) {
        const key = String(token || readSessionKey() || '').trim();
        if (!SESSION_KEY.test(key)) return false;
        const cache = currentPolicyCache();
        if (cache && cache.tokenHash === hashSessionKey(key)) clearPolicyCache();
        try {
            const response = await request(signOutEndpoint(endpoint), {
                method: 'POST',
                headers: { authorization: `Bearer ${key}` }
            });
            return response.ok;
        } catch (_error) {
            return false;
        }
    }

    /**
     * Trades the one-time code from the sign-in callback for a session key.
     * Runs with telemetry off: signing in is the user's explicit consent.
     * Returns the key, or null when pkgscan refused the code or was unreachable.
     */
    async function exchangeSignInCode(code, state) {
        try {
            const body = await request(sessionExchangeEndpoint(endpoint), {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ code, state })
            }, response => (response.ok ? response.json() : null));
            const sessionKey = body && typeof body.sessionKey === 'string' ? body.sessionKey : '';
            return SESSION_KEY.test(sessionKey) ? sessionKey : null;
        } catch (_error) {
            return null;
        }
    }

    /**
     * Claims the session key for a sign-in the browser finished without a
     * callback. Null means it is not ready yet. False means pkgscan refused.
     */
    async function claimSignIn(state) {
        try {
            const response = await request(sessionClaimEndpoint(endpoint), {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ state })
            });
            if (response.status === 404) return null;
            if (!response.ok) return false;
            const body = await response.json();
            const sessionKey = body && typeof body.sessionKey === 'string' ? body.sessionKey : '';
            return SESSION_KEY.test(sessionKey) ? sessionKey : false;
        } catch (_error) {
            return null;
        }
    }

    return { isEnabled, record, recordState, recordOnce, flush, pullExtensionPolicy, hasSessionKey, signOut, exchangeSignInCode, claimSignIn, showNoticeOnce, dispose };
}

module.exports = { createTelemetry, bucketCount, bucketDuration, sanitizeProps, stateFingerprint };
