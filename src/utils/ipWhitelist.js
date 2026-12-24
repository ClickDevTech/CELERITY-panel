/**
 * PANEL_IP_WHITELIST: who may reach the admin surface (panel pages, API login,
 * admin sessions on /api, WebSockets). API keys carry their own IP lists.
 */

const net = require('net');
const config = require('../../config');
const logger = require('./logger');
const { getRequestIp, normalizeIp } = require('./clientIp');

/**
 * @param {string} raw - comma-separated IPs and CIDR subnets
 * @returns {null | ((ip: string) => boolean)} null when no whitelist is set
 */
function compileIpWhitelist(raw) {
    const entries = String(raw || '').split(',').map(entry => entry.trim()).filter(Boolean);
    if (!entries.length) return null;

    const list = new net.BlockList();
    for (const entry of entries) {
        const [range, prefix, ...rest] = entry.split('/');
        const address = normalizeIp(range);
        const type = net.isIP(address) === 6 ? 'ipv6' : 'ipv4';
        try {
            if (!address || rest.length) throw new Error('not an IP address or subnet');
            if (prefix === undefined) {
                list.addAddress(address, type);
            } else {
                if (!/^\d{1,3}$/.test(prefix)) throw new Error('bad prefix length');
                list.addSubnet(address, Number(prefix), type);
            }
        } catch (err) {
            // Skipped, never widened: with no valid entry left nobody gets in.
            logger.error(`[Security] PANEL_IP_WHITELIST entry "${entry}" is ignored: ${err.message}`);
        }
    }

    return (ip) => {
        const family = net.isIP(ip);
        return family !== 0 && list.check(ip, family === 6 ? 'ipv6' : 'ipv4');
    };
}

const isWhitelisted = compileIpWhitelist(config.PANEL_IP_WHITELIST);

/** True when the request may reach the admin surface. Logs refusals. */
function isPanelIpAllowed(req) {
    if (!isWhitelisted) return true;
    const ip = getRequestIp(req);
    if (isWhitelisted(ip)) return true;
    logger.warn(`[Panel] Access denied for IP: ${ip || 'unknown'}`);
    return false;
}

/** JSON flavour for /api. The body does not reveal that a whitelist exists. */
function requirePanelIp(req, res, next) {
    if (isPanelIpAllowed(req)) return next();
    return res.status(403).json({ error: 'Forbidden' });
}

module.exports = { compileIpWhitelist, isPanelIpAllowed, requirePanelIp };
