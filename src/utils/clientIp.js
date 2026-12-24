const net = require('net');

/**
 * Extract the bare client IP from a Hysteria `addr` field (`IP:port`).
 *
 * Shared by the auth route (device-limit grouping) and the auth rate limiter
 * (per-client bucketing). Returns the full IP so IPv6 keys stay collision-free;
 * returns '' when the input is missing/unparseable so callers can fall back.
 *
 * Hysteria always sends `IP:port` (IPv6 bracketed), so these are the real cases:
 *   - IPv4 with port:        203.0.113.10:443        -> 203.0.113.10
 *   - IPv6 with brackets:    [2001:db8::1]:55239     -> 2001:db8::1
 *   - IPv4 without port:     203.0.113.10            -> 203.0.113.10
 *
 * A bare (port-less, bracket-less) IPv6 is not a real input and is NOT parsed
 * correctly (its last group is mistaken for a port); acceptable since it never
 * occurs and the result is still a stable per-client key.
 */
function extractClientIp(addr) {
    if (!addr) return '';

    // IPv6 with brackets: [2001:db8::1]:55239
    if (addr.startsWith('[')) {
        const endBracket = addr.indexOf(']');
        if (endBracket > 0) {
            return addr.substring(1, endBracket);
        }
    }

    // Strip a trailing :port only when the suffix is purely numeric. This keeps
    // bare IPv4 untouched; bare bracket-less IPv6 is not a real Hysteria input.
    const lastColon = addr.lastIndexOf(':');
    if (lastColon > 0) {
        const afterColon = addr.substring(lastColon + 1);
        if (/^\d+$/.test(afterColon)) {
            return addr.substring(0, lastColon);
        }
    }

    return addr;
}

/**
 * One spelling per address: compressed lowercase IPv6, IPv4-mapped IPv6 as
 * plain IPv4, no zone id. Returns '' for anything that is not an IP address.
 */
function normalizeIp(value) {
    const raw = String(value || '').trim().replace(/%.*$/, '');
    const family = net.isIP(raw);
    if (!family) return '';
    const { address } = new net.SocketAddress({ address: raw, family: family === 6 ? 'ipv6' : 'ipv4' });
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    return mapped ? mapped[1] : address;
}

/**
 * The client address of a request. The only place to read it from: `req.ip`
 * honours TRUST_PROXY, while the raw X-Forwarded-For header is client input.
 */
function getRequestIp(req) {
    return normalizeIp(req.ip || req.socket?.remoteAddress);
}

/**
 * Bucket for login limiters. One client usually owns a whole IPv6 /64, so
 * counting single IPv6 addresses would give it unlimited attempts.
 */
function loginRateLimitKey(req) {
    const ip = getRequestIp(req);
    if (net.isIP(ip) !== 6) return ip || 'unknown';

    const [head, tail] = ip.split('::');
    const groups = head ? head.split(':') : [];
    if (tail !== undefined) {
        const rest = tail ? tail.split(':') : [];
        // A dotted IPv4 ending stands for two groups.
        const restLength = rest.length + (tail.includes('.') ? 1 : 0);
        groups.push(...Array(8 - groups.length - restLength).fill('0'), ...rest);
    }
    return `${groups.slice(0, 4).join(':')}::/64`;
}

module.exports = { extractClientIp, normalizeIp, getRequestIp, loginRateLimitKey };
