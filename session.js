/**
 * The pkgscan.dev session key for one editor window.
 *
 * Secret storage is shared by every window, so the stored key is the source
 * of truth and each window follows it. A browser sign-in started in one
 * window can finish in any window: the pending sign-in is stored there too.
 * Nothing in this file touches the editor API; the caller passes in the
 * secret storage and the pkgscan calls.
 */

const crypto = require('crypto');
const { SESSION_KEY, SESSION_SECRET_KEY, parseAuthCallbackQuery } = require('./orgPolicy');

const PENDING_SIGN_IN_KEY = 'devGuard.pendingSignIn';
// Bumped in secret storage on every Sign out, so a sign-in finishing in another
// window can see it. This window's counter does not cross process boundaries.
const SIGN_OUT_GENERATION_KEY = 'devGuard.signOutGeneration';
// Long enough to create an account in the browser. pkgscan's code itself expires sooner.
const PENDING_SIGN_IN_TTL_MS = 15 * 60 * 1000;

// Secret storage returns thenables, which have no catch().
const quietly = thenable => Promise.resolve(thenable).catch(() => {});

function validKey(value) {
    const key = typeof value === 'string' ? value.trim() : '';
    return SESSION_KEY.test(key) ? key : '';
}

/**
 * @param {object} deps
 * @param {{get: Function, store: Function, delete: Function, onDidChange: Function}} deps.secrets
 * @param {(code: string, state: string) => Promise<string|null>} deps.exchangeCode
 * @param {(key: string) => Promise<boolean>} deps.revoke
 * @param {(change: {previous: string, next: string}) => void} deps.onDidChange
 * @param {() => number} [deps.now]
 */
function createSession({ secrets, exchangeCode, revoke, onDidChange, now = Date.now }) {
    let key = '';
    // Every change bumps this, so a secrets.get that resolves after a newer change is dropped.
    let epoch = 0;
    // Bumped when Sign out is clicked, before its turn in the queue, so a
    // sign-in that is still finishing knows to drop its key.
    let signOutRequests = 0;
    // Reloads, sign-in commits, and sign-outs in this window run one at a time.
    let queue = Promise.resolve();
    const serial = fn => {
        const run = queue.then(fn);
        queue = run.catch(() => {});
        return run;
    };

    function set(next) {
        epoch++;
        const previous = key;
        key = next;
        if (previous !== next) onDidChange({ previous, next });
    }

    async function reloadNow() {
        const mine = ++epoch;
        let stored;
        try {
            stored = await secrets.get(SESSION_SECRET_KEY);
        } catch (_error) {
            return;
        }
        if (mine === epoch) set(validKey(stored));
    }

    const reload = () => serial(reloadNow);

    async function revokeQuietly(target) {
        try {
            return await revoke(target);
        } catch (_error) {
            return false;
        }
    }

    async function readPendingState() {
        try {
            const pending = JSON.parse(await secrets.get(PENDING_SIGN_IN_KEY) || 'null');
            return pending && typeof pending.state === 'string' && pending.expiresAt > now() ? pending.state : '';
        } catch (_error) {
            return '';
        }
    }

    async function readSignOutGeneration() {
        try {
            const parsed = Number.parseInt(await secrets.get(SIGN_OUT_GENERATION_KEY), 10);
            return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
        } catch (_error) {
            return 0;
        }
    }

    /** Starts a sign-in any window can finish. A newer one replaces it. Returns the CSRF state. */
    function beginSignIn() {
        return serial(async () => {
            const state = crypto.randomBytes(16).toString('hex');
            await secrets.store(PENDING_SIGN_IN_KEY, JSON.stringify({ state, expiresAt: now() + PENDING_SIGN_IN_TTL_MS }));
            return state;
        });
    }

    /**
     * Finishes the pending sign-in from the browser callback query.
     * Resolves with `status`: `invalid` (with `reason`), `abandoned`,
     * `refused`, `not_saved`, or `signed_in` (with `previousRevoked`).
     */
    async function completeSignIn(query) {
        const signOutsBefore = signOutRequests;
        const generationBefore = await readSignOutGeneration();
        const state = await readPendingState();
        const parsed = parseAuthCallbackQuery(query, state);
        if (!parsed.ok) return { status: 'invalid', reason: parsed.reason };
        const issued = await exchangeCode(parsed.code, state);
        return commitIssuedKey(issued, state, signOutsBefore, generationBefore);
    }

    /**
     * Finishes a sign-in whose key was claimed directly. A debug window uses
     * this because the editor protocol will not deliver the callback there.
     */
    async function completeWithSessionKey(sessionKey) {
        const signOutsBefore = signOutRequests;
        const generationBefore = await readSignOutGeneration();
        const state = await readPendingState();
        if (!state) return { status: 'invalid', reason: 'not_pending' };
        return commitIssuedKey(validKey(sessionKey), state, signOutsBefore, generationBefore);
    }

    async function commitIssuedKey(issued, state, signOutsBefore, generationBefore) {
        const signedOut = async () => signOutRequests !== signOutsBefore
            || await readSignOutGeneration() !== generationBefore;
        // Another completion may have stored this same key and cleared the pending
        // sign-in. That key was kept: adopt it. Revoking it would sign the user out
        // of the session the other callback just saved. A sign-out is not that:
        // adopting the key would undo it.
        const adoptKept = async () => {
            if (await signedOut()) return null;
            let stored = '';
            try { stored = validKey(await secrets.get(SESSION_SECRET_KEY)); }
            catch { return null; }
            if (!issued || stored !== issued) return null;
            if (await readPendingState() === state) await quietly(secrets.delete(PENDING_SIGN_IN_KEY));
            const previous = key;
            set(issued);
            return { status: 'signed_in', previous };
        };
        const result = await serial(async () => {
            // A sign-out in any window, or a newer Sign in click, replaced this attempt.
            if (await signedOut() || await readPendingState() !== state) {
                return await adoptKept() || { status: 'abandoned' };
            }
            if (!issued) return { status: 'refused' };
            const previous = key;
            try {
                await secrets.store(SESSION_SECRET_KEY, issued);
            } catch (_error) {
                return await adoptKept() || { status: 'not_saved', previous };
            }
            if (await signedOut()) {
                // Sign out won while the key was being stored. The write can land
                // after a newer sign-in, so only this attempt's key is removed.
                try {
                    if (validKey(await secrets.get(SESSION_SECRET_KEY)) === issued) {
                        await secrets.delete(SESSION_SECRET_KEY);
                    }
                } catch (_error) { /* a newer key stays */ }
                return { status: 'abandoned' };
            }
            if (await readPendingState() !== state) return await adoptKept() || { status: 'abandoned' };
            await quietly(secrets.delete(PENDING_SIGN_IN_KEY));
            set(issued);
            return { status: 'signed_in', previous };
        });
        // pkgscan already issued the key. One that is not kept must not stay valid there.
        if (issued && (result.status === 'abandoned' || result.status === 'not_saved')) void revokeQuietly(issued);
        if (result.status !== 'signed_in') return result;
        const previousRevoked = result.previous && result.previous !== issued ? await revokeQuietly(result.previous) : true;
        return { status: 'signed_in', previousRevoked };
    }

    /**
     * Signs out every window: the stored key is deleted first, so a window
     * closed before pkgscan answers stays signed out. Resolves false when
     * pkgscan could not revoke a key.
     */
    async function signOut() {
        signOutRequests++;
        // Publish the sign-out before this window's queue runs, so another
        // window already inside secrets.store can see it and drop the key.
        const bump = readSignOutGeneration()
            .then(current => secrets.store(SIGN_OUT_GENERATION_KEY, String(current + 1)))
            .catch(() => {});
        const keys = await serial(async () => {
            await bump;
            let stored = '';
            try {
                stored = validKey(await secrets.get(SESSION_SECRET_KEY));
            } catch (_error) { /* revoke the key this window holds */ }
            const held = [...new Set([key, stored].filter(Boolean))];
            set('');
            await Promise.allSettled([secrets.delete(SESSION_SECRET_KEY), secrets.delete(PENDING_SIGN_IN_KEY)]);
            return held;
        });
        const revoked = await Promise.all(keys.map(revokeQuietly));
        return revoked.every(Boolean);
    }

    /**
     * pkgscan refused `rejectedKey`. Signs out without revoking it. Another
     * window may have stored a newer key since this one loaded it; that key
     * is kept. Returns true when this window was using the rejected key.
     */
    function rejected(rejectedKey) {
        if (!rejectedKey || rejectedKey !== key) return false;
        set('');
        void serial(async () => {
            // Secret storage has no compare-and-delete. A key another window
            // stores between this read and the delete is lost.
            if (await secrets.get(SESSION_SECRET_KEY) === rejectedKey) await secrets.delete(SESSION_SECRET_KEY);
            else await reloadNow();
        }).catch(() => {});
        return true;
    }

    return {
        current: () => key,
        load: reload,
        watch: () => secrets.onDidChange(event => {
            if (event && event.key === SESSION_SECRET_KEY) void reload();
        }),
        beginSignIn,
        completeSignIn,
        completeWithSessionKey,
        signOut,
        rejected
    };
}

module.exports = { createSession, PENDING_SIGN_IN_KEY, PENDING_SIGN_IN_TTL_MS };
