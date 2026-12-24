/**
 * Which reverse proxies may tell the panel the client address.
 *
 * X-Forwarded-For is written by whoever sends the request, so it is honoured
 * only when the request comes from a proxy the operator vouches for.
 *
 * TRUST_PROXY values:
 *   - unset / empty   one proxy when USE_CADDY=true, none otherwise
 *   - false, 0        none
 *   - N               N proxies in front of the panel
 *   - IPs / subnets   exactly these proxies, comma separated
 *
 * `true` is refused: Express would then return the leftmost, client-written
 * address, which is the spoofing this setting exists to prevent.
 */

const net = require('net');
const { normalizeIp } = require('./clientIp');

// Scanners send the header too; the cap keeps them from flooding the log while
// still leaving room for the operator's own proxy to show up.
const MAX_WARNED_PEERS = 5;

function isProxyEntry(entry) {
    const [address, prefix, ...rest] = entry.split('/');
    const family = net.isIP(address);
    if (!family || rest.length) return false;
    if (prefix === undefined) return true;
    return /^\d{1,3}$/.test(prefix) && Number(prefix) >= 1 && Number(prefix) <= (family === 6 ? 128 : 32);
}

/**
 * @param {NodeJS.ProcessEnv} env
 * @returns {false | number | string[]} value for Express `trust proxy`
 */
function parseTrustProxy(env = process.env) {
    const raw = String(env.TRUST_PROXY ?? '').trim();

    if (!raw) return env.USE_CADDY === 'true' ? 1 : false;
    if (raw.toLowerCase() === 'false' || raw === '0') return false;
    if (/^[1-9]\d?$/.test(raw)) return Number(raw);

    const entries = raw.split(',').map(entry => entry.trim());
    const invalid = entries.find(entry => !isProxyEntry(entry));
    if (invalid !== undefined) {
        throw new Error(
            `TRUST_PROXY has an invalid value "${invalid}". `
            + 'Use false, the number of proxies, or a comma-separated list of proxy IPs/subnets'
        );
    }
    return entries;
}

/**
 * Configure Express and report proxies missing from TRUST_PROXY. Must run
 * before any route or limiter reads `req.ip`.
 */
function applyTrustProxy(app, trustProxy, logger) {
    app.set('trust proxy', trustProxy);
    const isTrusted = app.get('trust proxy fn');
    const warnedPeers = new Set();

    app.use((req, res, next) => {
        if (req.headers['x-forwarded-for'] === undefined) return next();

        const peer = req.socket.remoteAddress;
        if (!isTrusted(peer, 0)) {
            if (warnedPeers.size < MAX_WARNED_PEERS && !warnedPeers.has(peer)) {
                warnedPeers.add(peer);
                logger.warn(
                    `[Security] Ignored X-Forwarded-For from ${normalizeIp(peer)}. `
                    + 'Add this address to TRUST_PROXY only if it is your own reverse proxy'
                );
            }
            // express-rate-limit logs a stack trace per limiter otherwise.
            if (trustProxy === false) delete req.headers['x-forwarded-for'];
        }
        next();
    });
}

module.exports = { parseTrustProxy, applyTrustProxy };
