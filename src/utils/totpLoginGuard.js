/**
 * Per-account limit on 2FA codes at login, shared by the panel and /api/login.
 *
 * The IP limiters and the session lockout both reset for an attacker who owns
 * many addresses and opens new sessions; the account name does not change.
 *
 * Only someone who already knows the password gets here, so a stranger cannot
 * lock an admin out. State is in memory: the panel runs as one process, and a
 * restart is the operator's way to lift the block.
 */

const WINDOW_MS = 60 * 60 * 1000;
const MAX_ATTEMPTS = 10;

// Keyed by verified admin usernames only, so it cannot grow unbounded.
const attempts = new Map();

/**
 * Count an attempt before the code is verified, so that parallel requests
 * cannot all pass the check first.
 * @returns {boolean} false when the account is out of attempts
 */
function takeTotpAttempt(username, now = Date.now()) {
    let entry = attempts.get(username);
    if (!entry || entry.resetAt <= now) {
        entry = { count: 0, resetAt: now + WINDOW_MS };
        attempts.set(username, entry);
    }
    if (entry.count >= MAX_ATTEMPTS) return false;
    entry.count++;
    return true;
}

function resetTotpAttempts(username) {
    attempts.delete(username);
}

module.exports = { takeTotpAttempt, resetTotpAttempts, MAX_ATTEMPTS, WINDOW_MS };
