/**
 * Cascade service — manages Xray reverse-proxy tunnels between nodes.
 *
 * Handles deployment, health checking, and topology retrieval for
 * CascadeLink connections (Portal <-> Bridge pairs).
 */

const net = require('net');
const crypto = require('crypto');
const CascadeLink = require('../models/cascadeLinkModel');
const HyNode = require('../models/hyNodeModel');
const configGenerator = require('./configGenerator');
const NodeSSH = require('./nodeSSH');
const { nodeOsFamily, buildServiceCommand } = require('../utils/nodeOs');
const cache = require('./cacheService');
const logger = require('../utils/logger');
const webhook = require('./webhookService');
const {
    MIN_KCP_XRAY_VERSION,
    CASCADE_CONFIG_FORMAT,
    isKcpTransport,
    linkXrayRequirement,
    tunnelSocketProtocol,
    findHysteriaUdpConflict,
    isIpv6Link,
    validateLinkIpVersion,
    ipv6ListenerLinkFilter,
    cascadeDialAddress,
    runsSeparateBridge,
    isManualBridge,
    parseTunnelSockets,
} = require('../utils/cascadeTransport');
const {
    isValidHostname,
    isGlobalIpv6,
    canonicalIpv6,
    parseGlobalIpv6Addrs,
    IPV6_ADDR_LIST_COMMAND,
} = require('../utils/netAddress');
const { nodeReachability } = require('../utils/nodeReachability');
const {
    normalizePortalSettings,
    portalListeners,
    publishesExits,
    isValidRouteId,
    pickFreeRouteId,
    PUBLISHED_EXIT_STATUSES,
} = require('../utils/cascadePublish');

const DEPLOYED_STATUSES = ['deployed', 'online', 'offline'];

/** Portal settings that change the generated Xray config. */
function portalConfigKey(settings) {
    const s = normalizePortalSettings(settings);
    return JSON.stringify([publishesExits(s), s.balancerStrategy, s.fallback, s.probeUrl, s.probeInterval, s.inboundRoutes]);
}

const TOPOLOGY_CACHE_KEY = 'c3:cascade:topology';
const TOPOLOGY_CACHE_TTL = 15;
const TOPOLOGY_ERROR_MAX = 300;

/** Error text shown on the network map; bounded so the cached payload stays small. */
function truncateTopologyError(value) {
    const text = typeof value === 'string' ? value.trim() : '';
    return text.length > TOPOLOGY_ERROR_MAX ? `${text.slice(0, TOPOLOGY_ERROR_MAX - 1)}…` : text;
}

/**
 * Safe Redis helpers — cache module exposes .redis but may not be connected.
 */
async function cacheGet(key) {
    try { return cache.redis?.get ? await cache.redis.get(key) : null; } catch { return null; }
}
async function cacheSet(key, value, ttl) {
    try { if (cache.redis?.set) await cache.redis.set(key, value, 'EX', ttl); } catch {}
}
async function cacheDel(key) {
    try { if (cache.redis?.del) await cache.redis.del(key); } catch {}
}

const BRIDGE_CONFIG_DIR = '/usr/local/etc/xray-bridge';
const BRIDGE_UNIT_PATH = '/etc/systemd/system/xray-bridge.service';
const BRIDGE_STOP_COMMAND = 'systemctl disable --now xray-bridge';

const configHash = content => crypto.createHash('sha256').update(content).digest('hex');
const hasSsh = node => !!(node?.ssh?.password || node?.ssh?.privateKey);

// Health checks run every minute; an older result says nothing about now.
const LIVE_LINK_MAX_AGE_MS = 5 * 60 * 1000;
const liveLinkFilter = () => ({
    active: true,
    status: 'online',
    lastHealthCheck: { $gte: new Date(Date.now() - LIVE_LINK_MAX_AGE_MS) },
});

// Link ids being redeployed by redeployOutdatedLinks; both ends may sync at once.
const formatRedeploys = new Set();

/**
 * Pin config permissions for User=nobody, then (re)start xray-bridge.
 * TLS bridge links also read certificates from /usr/local/etc/xray, which the
 * upstream installer creates as 750 root:xray, so both directories are fixed.
 * Throws with the remote output when any step fails.
 */
async function restartBridgeService(ssh, nodeName) {
    const nodeSetup = require('./nodeSetup');
    const result = await ssh.exec(
        `${nodeSetup.buildXrayPermsScript(BRIDGE_CONFIG_DIR)}\n${nodeSetup.XRAY_PERMS_SNIPPET}\n`
        + 'systemctl daemon-reload && systemctl enable xray-bridge && systemctl restart xray-bridge'
    );
    if (result.code !== 0) {
        const tail = String(result.stdout || result.stderr || '').trim().split('\n').slice(-4).join(' | ');
        throw new Error(`xray-bridge start failed on ${nodeName} (exit ${result.code}): ${tail.slice(0, 500)}`);
    }
}

class CascadeService {
    /**
     * Portal publication settings of `node`, read from the database when the
     * caller loaded the node with a projection that dropped them.
     */
    async getPortalSettings(node) {
        if (node?.cascadePortal !== undefined) return normalizePortalSettings(node.cascadePortal);
        if (!node?._id) return normalizePortalSettings();
        const stored = await HyNode.findById(node._id).select('cascadePortal').lean();
        return normalizePortalSettings(stored?.cascadePortal);
    }

    /**
     * Give every reverse link of a portal a route id. Allocation races are
     * settled by the unique {portalNode, routeId} index and retried.
     */
    async ensureRouteIds(portalNodeId) {
        for (let attempt = 0; attempt < 3; attempt++) {
            const links = await CascadeLink.find({ portalNode: portalNodeId, mode: { $ne: 'forward' } })
                .select('routeId name')
                .lean();
            const missing = links.filter(l => !isValidRouteId(l.routeId));
            if (missing.length === 0) return;

            const used = new Set(links.map(l => l.routeId).filter(isValidRouteId));
            let raced = false;
            for (const link of missing) {
                const routeId = pickFreeRouteId(used);
                if (routeId === null) {
                    logger.warn(`[Cascade] No free route id left on portal ${portalNodeId} for link ${link.name}`);
                    return;
                }
                try {
                    await CascadeLink.updateOne({ _id: link._id, routeId: null }, { $set: { routeId } });
                    used.add(routeId);
                } catch (err) {
                    if (err.code !== 11000) throw err;
                    raced = true;
                    break;
                }
            }
            if (!raced) return;
        }
    }

    /**
     * Active links of a portal with bridges populated and route ids allocated.
     */
    async loadPortalLinks(portalNodeId) {
        const query = () => CascadeLink.find({ portalNode: portalNodeId, active: true }).populate('bridgeNode');
        const links = await query();
        if (!links.some(l => l.mode !== 'forward' && !isValidRouteId(l.routeId))) return links;
        await this.ensureRouteIds(portalNodeId);
        return query();
    }

    /**
     * Update the publication settings of a portal and push the portal config
     * when the change affects it (or always with `forceRedeploy`).
     * @returns {Promise<{settings: Object, redeployed: boolean, error?: string}>}
     */
    async updatePortalSettings(nodeId, fields, { forceRedeploy = false } = {}) {
        const node = await HyNode.findById(nodeId);
        if (!node) {
            const err = new Error('Node not found');
            err.status = 404;
            throw err;
        }
        if (node.type !== 'xray') {
            const err = new Error('Only Xray nodes can be cascade portals');
            err.status = 400;
            throw err;
        }

        const savedRoutes = normalizePortalSettings(node.cascadePortal).inboundRoutes;
        const previous = new Map(savedRoutes.map(r => [r.inboundId, r.linkId]));
        const newRoutes = (fields.inboundRoutes || []).filter(r => previous.get(r.inboundId) !== r.linkId);
        const pinsChanged = fields.inboundRoutes !== undefined
            && (fields.inboundRoutes.length !== savedRoutes.length || newRoutes.length > 0);
        if (newRoutes.length) {
            const inboundIds = new Set(portalListeners(node).map(i => i.id));
            const ids = [...new Set(newRoutes.map(r => r.linkId))];
            const count = await CascadeLink.countDocuments({
                _id: { $in: ids }, portalNode: nodeId, mode: { $ne: 'forward' },
            });
            if (count !== ids.length || newRoutes.some(r => !inboundIds.has(r.inboundId))) {
                const err = new Error('Inbound routes must reference listeners and reverse links of this portal');
                err.status = 400;
                throw err;
            }
        }

        const before = portalConfigKey(node.cascadePortal);
        const pending = node.cascadePortal?.redeployPending === true;
        const $set = {};
        if (pinsChanged) $set['cascadePortal.redeployPending'] = true;
        for (const [key, value] of Object.entries(fields)) {
            if (key !== 'inboundRoutes' || pinsChanged) $set[`cascadePortal.${key}`] = value;
        }
        const updated = Object.keys($set).length > 0
            ? await HyNode.findByIdAndUpdate(nodeId, { $set }, { new: true, runValidators: true })
            : node;

        await this.ensureRouteIds(nodeId);
        await this.invalidatePublication();

        const result = {
            settings: normalizePortalSettings(updated.cascadePortal),
            redeployed: false,
            redeployPending: false,
        };
        if (!forceRedeploy && !pending && portalConfigKey(updated.cascadePortal) === before) return result;

        const deployedLinks = await CascadeLink.countDocuments({
            portalNode: nodeId,
            mode: { $ne: 'forward' },
            active: true,
            status: { $in: DEPLOYED_STATUSES },
        });
        // Even with no deployed link, the standalone config must install a
        // block for a new pin, or remove it when the last pin is cleared.
        if (deployedLinks === 0 && !pinsChanged && !pending) {
            return result;
        }

        try {
            await this._deployPortalConfig(updated);
            result.redeployed = true;
        } catch (err) {
            logger.error(`[Cascade] Portal ${updated.name} redeploy after settings change failed: ${err.message}`);
            result.error = err.message;
            result.redeployPending = true;
        }
        return result;
    }

    /**
     * Remember that the portal config lags behind the stored exit flags, so a
     * failed or deferred push is retried by the next settings save.
     */
    async markPortalRedeployPending(portalNodeId) {
        await this._setRedeployPending(portalNodeId, true);
    }

    async _setRedeployPending(portalNodeId, value) {
        try {
            await HyNode.updateOne(
                { _id: portalNodeId, type: 'xray', 'cascadePortal.redeployPending': { $ne: value } },
                { $set: { 'cascadePortal.redeployPending': value } }
            );
        } catch (err) {
            logger.warn(`[Cascade] Portal ${portalNodeId} redeploy flag update failed: ${err.message}`);
        }
    }

    /**
     * Push the portal config of a link's portal in the background, e.g. after
     * its balancer or publication flags changed. A failure keeps the portal
     * marked as pending.
     */
    redeployPortalInBackground(portalNodeId) {
        this.markPortalRedeployPending(portalNodeId).then(() => HyNode.findById(portalNodeId)).then(node => {
            if (!node || node.type !== 'xray') return null;
            return this._deployPortalConfig(node);
        }).catch(err => {
            logger.warn(`[Cascade] Background portal redeploy failed: ${err.message}`);
        });
    }

    /** Drop cached exits and every cached subscription. */
    async invalidatePublication() {
        await cache.invalidateNodes();
        await cache.invalidateAllSubscriptions();
        await this._invalidateTopologyCache();
    }

    /**
     * Deploy a single cascade link: upload configs to both Portal and Bridge,
     * restart services, and verify tunnel establishment.
     * @param {Object} link - CascadeLink document (populated with portalNode, bridgeNode)
     * @param {Object} [opts]
     * @param {boolean} [opts.retireOldXray] - stop the main Xray of a pure bridge
     *        once its tunnel is up. Only operator-initiated deploys set it.
     * @returns {Promise<{success: boolean, error?: string, oldXray?: Object}>}
     */
    async deployLink(link, { retireOldXray = false } = {}) {
        const linkId = link._id;
        logger.info(`[Cascade] Deploying ${link.mode || 'reverse'} link ${link.name} (${linkId})`);

        await CascadeLink.updateOne({ _id: linkId }, { $set: { status: 'pending', lastError: '' } });

        const portalNode = link.portalNode._id ? link.portalNode : await HyNode.findById(link.portalNode);
        const bridgeNode = link.bridgeNode._id ? link.bridgeNode : await HyNode.findById(link.bridgeNode);

        if (!portalNode || !bridgeNode) {
            const err = 'Portal or Bridge node not found';
            await CascadeLink.updateOne({ _id: linkId }, { $set: { status: 'error', lastError: err } });
            return { success: false, error: err };
        }

        try {
            const versionCache = new Map();
            const manual = isManualBridge(link, bridgeNode);
            await this._assertTransportSupport(link, manual ? [portalNode] : [portalNode, bridgeNode], versionCache);
            if (isIpv6Link(link)) {
                // Without credentials the check skips the end it cannot reach.
                const bridge = manual ? { name: bridgeNode.name, ipv6: bridgeNode.ipv6, ssh: null } : bridgeNode;
                await this._assertIpv6Path(link, portalNode, bridge);
            }

            if (link.mode === 'forward') {
                // The portal config carries outbounds for every downstream hop.
                const chainLinks = await this._getForwardChainLinks(portalNode._id);
                for (const hop of chainLinks) {
                    await this._assertTransportSupport(hop, [portalNode], versionCache);
                }
                await this._deployForwardLink(link, portalNode, bridgeNode);
            } else {
                await this._deployReverseLink(link, portalNode, bridgeNode);
            }

            await new Promise(r => setTimeout(r, 3000));

            const { healthy, latencyMs, note } = await this._probeLink(link, portalNode, bridgeNode);

            const newStatus = healthy ? 'online' : 'deployed';
            await CascadeLink.updateOne({ _id: linkId }, {
                $set: {
                    status:          newStatus,
                    lastError:       note || '',
                    lastHealthCheck: new Date(),
                    latencyMs:       latencyMs,
                    configFormat:    CASCADE_CONFIG_FORMAT,
                },
            });

            await this._updateNodeRoles();
            await this.invalidatePublication();

            logger.info(`[Cascade] Link ${link.name} deployed, status=${newStatus}`);
            const oldXray = retireOldXray && link.mode !== 'forward' && !manual
                ? await this._standbyMainXray(bridgeNode._id, healthy && !note)
                : null;
            return { success: true, ...(oldXray ? { oldXray } : {}) };
        } catch (error) {
            logger.error(`[Cascade] Deploy failed for ${link.name}: ${error.message}`);
            await CascadeLink.updateOne({ _id: linkId }, {
                $set: { status: 'error', lastError: error.message },
            });
            return { success: false, error: error.message };
        }
    }

    /**
     * Deploy a reverse-proxy link (original flow).
     */
    async _deployReverseLink(link, portalNode, bridgeNode) {
        await this._deployPortalConfig(portalNode);
        if (!isManualBridge(link, bridgeNode)) {
            await this._deployBridgeConfig(link, bridgeNode, portalNode);
        }
        await this._openFirewallPort(portalNode, link);
    }

    /**
     * Deploy a forward-chain link.
     * Order: bridge first (cascade inbound), then portal (outbound to bridge).
     */
    async _deployForwardLink(link, portalNode, bridgeNode) {
        if (!isManualBridge(link, bridgeNode)) {
            await this._deployForwardHopConfig(bridgeNode, [link]);
            await this._openFirewallPort(bridgeNode, link);
        }
        await this._deployPortalConfig(portalNode);
    }

    async pinnedListenersForLink(link) {
        if (link.mode === 'forward') return [];
        const node = await HyNode.findOne({
            _id: link.portalNode?._id || link.portalNode, 'cascadePortal.inboundRoutes.linkId': link._id,
        }).select('port cascadePortal.inboundRoutes xray.inboundTag xray.extraInbounds.id xray.extraInbounds.port xray.extraInbounds.label xray.extraInbounds.inboundTag').lean();
        if (!node) return [];
        const listeners = new Map(portalListeners(node).map(listener => [listener.id, listener]));
        return node.cascadePortal.inboundRoutes.filter(pin => String(pin.linkId) === String(link._id))
            .map(pin => listeners.get(pin.inboundId) || { id: pin.inboundId });
    }

    async deleteLink(link, acknowledged = []) {
        const pins = await this.pinnedListenersForLink(link);
        if (pins.length && (!Array.isArray(acknowledged) || pins.length !== acknowledged.length
            || !pins.every(pin => acknowledged.includes(pin.id)))) {
            const names = pins.map(pin => pin.label || pin.inboundTag || pin.id).join(', ');
            return { code: 409, error: `Deleting this link blocks the following listeners: ${names}. Reassign them or confirm their IDs in acknowledgedPinnedListeners.`, pinnedListeners: pins };
        }
        let cleanup = null;
        if (DEPLOYED_STATUSES.includes(link.status)) {
            cleanup = await this.undeployLink(link, { requirePortalPush: pins.length > 0 });
        } else if (pins.length) {
            // A pin can exist before its first deploy. Apply the block on the
            // portal without touching a bridge service this link never started.
            const node = await HyNode.findById(link.portalNode);
            if (node) await this._deployPortalConfig(node, { excludeLinkIds: [link._id] });
        }
        await CascadeLink.findByIdAndDelete(link._id);
        // The undeploy above ran while the link still counted for the roles.
        await this._updateNodeRoles();
        const restored = await this._restoreMainXray(link.bridgeNode, link._id);
        await this.invalidatePublication();
        const manualCleanup = cleanup?.manualCleanup || (link.manualBridge ? BRIDGE_STOP_COMMAND : null);
        const warning = cleanup?.warning || restored.warning;
        return {
            success: true,
            message: 'Cascade link deleted',
            ...(manualCleanup ? { manualCleanup } : {}),
            ...(warning ? { warning } : {}),
        };
    }

    /**
     * Undeploy a cascade link: regenerate configs without this link's settings.
     * For reverse mode: regenerate Portal, stop xray-bridge on Bridge.
     * For forward mode: regenerate Portal (remove outbound), regenerate Bridge
     * (remove cascade inbound) if it's an existing Xray node, or stop xray-bridge.
     * @returns {Promise<{manualCleanup?: string, warning?: string}>} the command the
     *          operator has to run on a manually installed bridge, and a problem
     *          that did not stop the undeploy
     */
    async undeployLink(link, { requirePortalPush = false } = {}) {
        const portalNode = await HyNode.findById(link.portalNode);
        const bridgeNode = await HyNode.findById(link.bridgeNode);

        // Exclude this link explicitly. A failed required push leaves it in
        // its deployed state so retrying also performs the bridge cleanup.
        if (portalNode) {
            try {
                await this._deployPortalConfig(portalNode, { excludeLinkIds: [link._id] });
            } catch (err) {
                if (requirePortalPush) throw err;
                logger.warn(`[Cascade] Portal redeploy on undeploy: ${err.message}`);
            }
        }

        await CascadeLink.updateOne({ _id: link._id }, {
            $set: { status: 'pending', lastError: '' },
        });

        const manual = !!bridgeNode && isManualBridge(link, bridgeNode);
        if (hasSsh(bridgeNode) && !manual) {
            if (link.mode === 'forward' && bridgeNode.type === 'xray' && bridgeNode.active) {
                try {
                    await this._deployPortalConfig(bridgeNode, { excludeLinkIds: [link._id] });
                } catch (err) {
                    logger.warn(`[Cascade] Bridge node redeploy on forward undeploy: ${err.message}`);
                }
            } else {
                const ssh = new NodeSSH(bridgeNode);
                try {
                    await ssh.connect();
                    await ssh.exec('systemctl stop xray-bridge 2>/dev/null; systemctl disable xray-bridge 2>/dev/null');
                    logger.info(`[Cascade] Bridge service stopped on ${bridgeNode.name}`);
                } catch (err) {
                    logger.warn(`[Cascade] Bridge stop on undeploy: ${err.message}`);
                } finally {
                    ssh.disconnect();
                }
            }
        }

        await this._updateNodeRoles();
        const { warning } = await this._restoreMainXray(bridgeNode?._id, link._id);
        await this.invalidatePublication();
        return {
            ...(manual ? { manualCleanup: BRIDGE_STOP_COMMAND } : {}),
            ...(warning ? { warning } : {}),
        };
    }

    // ==================== OLD XRAY ON A BRIDGE ====================

    /**
     * Why the main Xray service of `node` has to run, or null when the node is
     * a pure reverse bridge and xray-bridge alone is enough.
     * @returns {Promise<string|null>}
     */
    async mainXrayRequiredReason(node) {
        const id = String(node._id);
        const [links, cdnFront] = await Promise.all([
            CascadeLink.find({ active: true, $or: [{ portalNode: node._id }, { bridgeNode: node._id }] })
                .select('mode portalNode').lean(),
            HyNode.findOne({ type: 'cdn', active: true, 'cdn.originNode': node._id }).select('name').lean(),
        ]);
        if (links.length === 0) return 'the node has no active cascade links';
        if (links.some(l => String(l.portalNode) === id)) return 'the node is also a portal or a relay';
        if (links.some(l => l.mode === 'forward')) return 'the node takes part in a Forward link';
        if (cdnFront) return `the node is the origin of CDN node "${cdnFront.name}"`;
        const front = node.xray?.front;
        if (front?.enabled || front?.appliedFingerprint) return 'the node uses the Caddy front';
        return null;
    }

    /**
     * Stop the main Xray of a node that became a pure bridge. config.json stays
     * in place. Never throws: the tunnel is already up at this point.
     * @param {boolean} tunnelUp - the reverse tunnel was verified
     * @returns {Promise<{node: string, disabled: boolean, reason?: string}|null>}
     *          null when there is nothing to stop
     */
    async _standbyMainXray(bridgeNodeId, tunnelUp) {
        const node = await HyNode.findById(bridgeNodeId);
        if (!node || node.type !== 'xray' || node.xrayStandby) return null;
        const keep = reason => ({ node: node.name, disabled: false, reason });
        try {
            if (!tunnelUp) return keep('the tunnel is not confirmed yet');
            const required = await this.mainXrayRequiredReason(node);
            if (required) return keep(required);
            if (!hasSsh(node)) return keep('the node has no SSH credentials');

            const ssh = new NodeSSH(node);
            try {
                await ssh.connect();
                const result = await ssh.exec(
                    'if systemctl is-active --quiet xray || systemctl is-enabled --quiet xray 2>/dev/null; then '
                    + 'systemctl stop xray && systemctl disable xray 2>/dev/null && echo STOPPED; else echo ABSENT; fi'
                );
                const output = String(result.stdout || '');
                if (output.includes('ABSENT')) return null;
                if (!output.includes('STOPPED')) {
                    return keep(String(result.stderr || result.stdout || 'systemctl failed').trim().slice(0, 200));
                }
            } finally {
                ssh.disconnect();
            }
            await HyNode.updateOne({ _id: node._id }, { $set: { xrayStandby: true } });
            logger.info(`[Cascade] Main Xray stopped on bridge ${node.name}`);
            return { node: node.name, disabled: true };
        } catch (err) {
            logger.warn(`[Cascade] Could not stop the main Xray on ${node.name}: ${err.message}`);
            return keep(err.message);
        }
    }

    /**
     * Bring the main Xray back on a node stopped by _standbyMainXray, unless
     * another deployed reverse link still uses the node as its bridge.
     * @param {ObjectId} nodeId
     * @param {ObjectId} [excludeLinkId] - link being removed
     * @returns {Promise<{warning?: string}>}
     */
    async _restoreMainXray(nodeId, excludeLinkId = null) {
        if (!nodeId) return {};
        const standby = await HyNode.findOne({ _id: nodeId, xrayStandby: true }).select('_id').lean();
        if (!standby) return {};
        if (excludeLinkId) {
            const others = await CascadeLink.countDocuments({
                _id: { $ne: excludeLinkId },
                bridgeNode: nodeId,
                mode: { $ne: 'forward' },
                active: true,
                status: { $in: DEPLOYED_STATUSES },
            });
            if (others > 0) return {};
        }
        // Cleared first: if the push fails, the next node sync starts Xray.
        const node = await HyNode.findOneAndUpdate(
            { _id: nodeId, xrayStandby: true }, { $set: { xrayStandby: false } }, { new: true }
        );
        // A disabled node gets its Xray back when it is enabled again.
        if (!node || !node.active) return {};
        const report = {};
        try {
            if (await require('./syncService').updateXrayNodeConfig(node, { report })) {
                logger.info(`[Cascade] Main Xray restored on ${node.name}`);
                return {};
            }
        } catch (err) {
            report.error = err.message;
        }
        const warning = `Xray on "${node.name}" was not started again: ${report.error || 'unknown reason'}. Sync the node to retry.`;
        logger.warn(`[Cascade] ${warning}`);
        return { warning };
    }

    // ==================== MANUAL BRIDGE ====================

    /**
     * Everything needed to install the bridge end of a link by hand. The result
     * holds tunnel secrets: never log it or return it through MCP.
     * @returns {Promise<Object>} `{ code, error }` when no config can be issued
     */
    async issueManualBridgeConfig(linkId) {
        const link = await CascadeLink.findById(linkId);
        if (!link) return { code: 404, error: 'Cascade link not found' };
        const node = await HyNode.findById(link.bridgeNode);
        if (!node) return { code: 404, error: 'Bridge node not found' };
        if (nodeOsFamily(node) === 'freebsd') {
            return { code: 409, error: 'xray-bridge is a systemd service and is not supported on FreeBSD' };
        }
        if (!runsSeparateBridge(link, node)) {
            return { code: 409, error: 'This node carries the Forward link in its main Xray config and has no separate xray-bridge service' };
        }
        const config = await this.buildBridgeServiceConfig(node, { linkId: link._id });
        if (!config) return { code: 409, error: 'No bridge config for this link: check that the link is active and its portal exists' };

        const unit = configGenerator.generateBridgeSystemdService();
        const hash = configHash(config);
        await CascadeLink.updateOne({ _id: link._id }, { $set: { manualConfigHash: hash } });
        await this._invalidateTopologyCache();
        return {
            linkId: String(link._id),
            nodeName: node.name,
            configPath: `${BRIDGE_CONFIG_DIR}/config.json`,
            unitPath: BRIDGE_UNIT_PATH,
            config,
            unit,
            installScript: this._buildManualInstallScript(config, unit),
            stopCommand: BRIDGE_STOP_COMMAND,
            configHash: hash,
        };
    }

    /** Self-contained root shell script that installs or updates xray-bridge. */
    _buildManualInstallScript(config, unit) {
        const nodeSetup = require('./nodeSetup');
        return `#!/bin/bash
[ "$(id -u)" = 0 ] || { echo "Run this script as root"; exit 1; }
if ! command -v xray >/dev/null 2>&1; then
    curl -fL https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh \\
        && bash /tmp/xray-install.sh install || { echo "Xray installation failed"; exit 1; }
    rm -f /tmp/xray-install.sh
fi
umask 077
mkdir -p ${BRIDGE_CONFIG_DIR}
cat > ${BRIDGE_CONFIG_DIR}/config.json.new <<'CELERITY_CONFIG_EOF'
${config.trim()}
CELERITY_CONFIG_EOF
xray run -test -format json -config ${BRIDGE_CONFIG_DIR}/config.json.new \\
    || { rm -f ${BRIDGE_CONFIG_DIR}/config.json.new; echo "Xray rejected the config; update Xray and retry"; exit 1; }
mv -f ${BRIDGE_CONFIG_DIR}/config.json.new ${BRIDGE_CONFIG_DIR}/config.json
cat > ${BRIDGE_UNIT_PATH} <<'CELERITY_UNIT_EOF'
${unit.trim()}
CELERITY_UNIT_EOF
chmod 644 ${BRIDGE_UNIT_PATH}
${nodeSetup.buildXrayPermsScript(BRIDGE_CONFIG_DIR)}
${nodeSetup.XRAY_PERMS_SNIPPET}
systemctl daemon-reload && systemctl enable xray-bridge && systemctl restart xray-bridge || exit 1
sleep 1
systemctl is-active xray-bridge
`;
    }

    /**
     * Whether the config installed by hand still matches the link settings.
     * @returns {Promise<'not_issued'|'current'|'outdated'|null>} null when the
     *          link is not manual or the config cannot be built
     */
    async manualConfigState(link) {
        if (!link?.manualBridge) return null;
        if (!link.manualConfigHash) return 'not_issued';
        try {
            const node = await HyNode.findById(link.bridgeNode?._id || link.bridgeNode);
            if (!node || !isManualBridge(link, node)) return null;
            const config = await this.buildBridgeServiceConfig(node, { linkId: link._id });
            if (!config) return null;
            return configHash(config) === link.manualConfigHash ? 'current' : 'outdated';
        } catch (err) {
            logger.warn(`[Cascade] Manual config state of ${link.name}: ${err.message}`);
            return null;
        }
    }

    /**
     * Ids of nodes that currently carry traffic as a cascade bridge: their link
     * is online and was checked recently.
     * @returns {Promise<Set<string>>}
     */
    async liveBridgeIds() {
        const ids = await CascadeLink.distinct('bridgeNode', liveLinkFilter());
        return new Set(ids.map(String));
    }

    /** Same check for one node. */
    async isLiveBridge(nodeId) {
        return !!(await CascadeLink.exists({ ...liveLinkFilter(), bridgeNode: nodeId }));
    }

    /**
     * Why the IPv6 of `nodeId` may not be set to `nextIpv6`, or null.
     * Clearing it would leave active IPv6 links dialing an empty address.
     * @returns {Promise<string|null>}
     */
    async ipv6ChangeError(nodeId, nextIpv6) {
        if (nextIpv6) return null;
        const links = await CascadeLink.find(ipv6ListenerLinkFilter(nodeId)).select('name').limit(5).lean();
        if (links.length === 0) return null;
        const names = links.map(l => `"${l.name}"`).join(', ');
        return `This IPv6 address is used by cascade links over IPv6 (${names}). Switch those links to IPv4 or delete them before clearing the address.`;
    }

    /**
     * Redeploy, in the background, the deployed IPv6 links that dial `nodeId`
     * after its IPv6 address changed. Failures end up in the link status.
     */
    redeployIpv6LinksInBackground(nodeId) {
        CascadeLink.find({ ...ipv6ListenerLinkFilter(nodeId), status: { $in: DEPLOYED_STATUSES } })
            .populate('portalNode bridgeNode')
            .then(async (links) => {
                for (const link of links) {
                    const result = await this.deployLink(link).catch(err => ({ success: false, error: err.message }));
                    if (!result.success) logger.warn(`[Cascade] IPv6 redeploy of ${link.name} failed: ${result.error}`);
                }
            })
            .catch(err => logger.warn(`[Cascade] IPv6 redeploy lookup failed: ${err.message}`));
    }

    /**
     * Redeploy all cascade links associated with a given node.
     * Called when a node's configuration changes.
     */
    async redeployAllLinksForNode(nodeId, { asBridgeOnly = false } = {}) {
        const links = await CascadeLink.find({
            $or: asBridgeOnly ? [{ bridgeNode: nodeId }] : [{ portalNode: nodeId }, { bridgeNode: nodeId }],
            active: true,
            status: { $in: ['deployed', 'online', 'offline'] },
        }).populate('portalNode bridgeNode');

        const errors = [];
        for (const link of links) {
            const result = await this.deployLink(link).catch(err => ({ success: false, error: err.message }));
            if (!result.success) {
                logger.error(`[Cascade] Redeploy link ${link.name}: ${result.error}`);
                errors.push(`${link.name}: ${result.error}`);
            }
        }
        return errors;
    }

    /**
     * Redeploy, both ends at once, the links of `node` and of its forward
     * chain that were deployed in an older CASCADE_CONFIG_FORMAT. A node sync
     * regenerates only that node, and an old-format far end cannot talk to it.
     * @returns {Promise<string[]>} one entry per link whose redeploy failed
     */
    async redeployOutdatedLinks(node) {
        const deployedStatuses = ['deployed', 'online', 'offline'];
        const [endpointLinks, chainLinks] = await Promise.all([
            CascadeLink.find({
                active: true,
                status: { $in: deployedStatuses },
                configFormat: { $ne: CASCADE_CONFIG_FORMAT },
                $or: [{ portalNode: node._id }, { bridgeNode: node._id }],
            }).populate('portalNode bridgeNode'),
            this._getForwardChainLinks(node._id),
        ]);
        const links = new Map(endpointLinks.map(l => [String(l._id), l]));
        for (const l of chainLinks) {
            if (l.configFormat === CASCADE_CONFIG_FORMAT || !deployedStatuses.includes(l.status)) continue;
            if (!links.has(String(l._id))) links.set(String(l._id), l);
        }

        const errors = [];
        for (const [id, link] of links) {
            if (formatRedeploys.has(id)) continue;
            formatRedeploys.add(id);
            try {
                logger.info(`[Cascade] Link ${link.name} was deployed in an older config format, redeploying both ends`);
                const result = await this.deployLink(link).catch(err => ({ success: false, error: err.message }));
                if (!result.success) errors.push(`${link.name}: ${result.error}`);
            } finally {
                formatRedeploys.delete(id);
            }
        }
        return errors;
    }

    /**
     * Config a deploy would write to /usr/local/etc/xray-bridge for `node`,
     * or null when the node runs no separate bridge service.
     * Mirrors _deployBridgeConfig and _deployForwardHopConfig.
     * @param {Object} [opts]
     * @param {ObjectId} [opts.linkId] - reverse link to build for when the node
     *        is the bridge of several
     */
    async buildBridgeServiceConfig(node, { linkId = null } = {}) {
        const reverseAsBridge = await CascadeLink.find({
            bridgeNode: node._id, mode: { $ne: 'forward' }, active: true,
        });
        if (reverseAsBridge.length > 0) {
            const upstream = reverseAsBridge.find(l => String(l._id) === String(linkId)) || reverseAsBridge[0];
            const upstreamPortal = await HyNode.findById(upstream.portalNode);
            if (!upstreamPortal) return null;
            const downstream = await CascadeLink.find({ portalNode: node._id, active: true });
            return downstream.length > 0
                ? configGenerator.generateRelayConfig(upstream, upstreamPortal, downstream)
                : configGenerator.generateBridgeConfig(upstream, upstreamPortal);
        }
        if (!runsSeparateBridge({ mode: 'forward' }, node)) return null;
        const hopLinks = await CascadeLink.find({ bridgeNode: node._id, mode: 'forward', active: true });
        return hopLinks.length > 0 ? configGenerator.generateForwardHopConfig(hopLinks) : null;
    }

    /**
     * Why Xray `version` on `node` cannot run one of the cascade links the
     * node takes part in (forward-chain heads run every downstream hop), or null.
     */
    async nodeLinkVersionError(node, version) {
        const [endpointLinks, forwardLinks] = await Promise.all([
            CascadeLink.find({ active: true, $or: [{ portalNode: node._id }, { bridgeNode: node._id }] }).lean(),
            CascadeLink.find({ mode: 'forward', active: true }).lean(),
        ]);
        const links = [...endpointLinks, ...this._walkForwardChain(forwardLinks, node._id)];
        return links.map(link => this.linkVersionError(link, node, version)).find(Boolean) || null;
    }

    /**
     * Deploy an entire cascade chain in the correct order.
     * Finds all connected links starting from any node in the chain,
     * builds topological order (Portal → Relay → Bridge), and deploys
     * configs + restarts services with proper delays.
     *
     * @param {string} startNodeId - Any node ID in the chain
     * @param {Object} [opts]
     * @param {boolean} [opts.retireOldXray] - see deployLink
     * @returns {Promise<{success: boolean, deployed: number, errors: string[], oldXray?: Array}>}
     */
    async deployChain(startNodeId, { retireOldXray = false } = {}) {
        logger.info(`[Cascade] Starting chain deployment from node ${startNodeId}`);

        // 1. Find all links connected to this chain
        const { orderedNodes, orderedLinks } = await this._buildChainOrder(startNodeId);

        if (orderedLinks.length === 0) {
            return { success: true, deployed: 0, errors: [], message: 'No active links found' };
        }

        logger.info(`[Cascade] Chain has ${orderedNodes.length} nodes, ${orderedLinks.length} links`);

        const errors = [];
        let deployed = 0;

        // All links in a chain must use the same mode
        const modes = new Set(orderedLinks.map(l => l.mode || 'reverse'));
        if (modes.size > 1) {
            return { success: false, deployed: 0, errors: ['Mixed reverse/forward links in one chain are not supported'] };
        }
        const chainMode = modes.values().next().value;

        // Forward-chain heads carry outbounds for every downstream hop, so with
        // mKCP anywhere in a forward chain every node must support it.
        const versionCache = new Map();
        const manualNodeIds = new Set(orderedLinks
            .filter(l => isManualBridge(l, l.bridgeNode))
            .map(l => String(l.bridgeNode._id)));
        for (const link of orderedLinks) {
            const nodes = (chainMode === 'forward' ? orderedNodes : [link.portalNode, link.bridgeNode])
                .filter(n => !manualNodeIds.has(String(n._id)));
            try {
                await this._assertTransportSupport(link, nodes, versionCache);
            } catch (err) {
                await CascadeLink.updateOne({ _id: link._id }, {
                    $set: { status: 'error', lastError: err.message },
                });
                await this._invalidateTopologyCache();
                return { success: false, deployed: 0, errors: [`${link.name}: ${err.message}`] };
            }
        }

        const deployOrder = chainMode === 'forward' ? [...orderedNodes].reverse() : orderedNodes;
        logger.info(`[Cascade] Chain mode: ${chainMode}, deploy order: ${deployOrder.map(n => n.name).join(' → ')}`);

        // 2. Deploy configs in order
        for (let i = 0; i < deployOrder.length; i++) {
            const node = deployOrder[i];
            const nodeLinks = orderedLinks.filter(
                l => String(l.portalNode._id || l.portalNode) === String(node._id) ||
                     String(l.bridgeNode._id || l.bridgeNode) === String(node._id)
            );

            try {
                await this._deployNodeInChain(node, nodeLinks, orderedLinks);
                deployed++;
                logger.info(`[Cascade] Deployed node ${i + 1}/${deployOrder.length}: ${node.name}`);

                if (i < deployOrder.length - 1) {
                    await new Promise(r => setTimeout(r, 2000));
                }
            } catch (err) {
                errors.push(`${node.name}: ${err.message}`);
                logger.error(`[Cascade] Failed to deploy ${node.name}: ${err.message}`);
            }
        }

        // 3. Update link statuses after deployment
        await new Promise(r => setTimeout(r, 3000));
        for (const link of orderedLinks) {
            await this.healthCheckLink(link).catch(() => {});
        }

        await this._updateNodeRoles();
        await this._invalidateTopologyCache();

        const success = errors.length === 0;
        if (success) {
            await CascadeLink.updateMany(
                { _id: { $in: orderedLinks.map(l => l._id) } },
                { $set: { configFormat: CASCADE_CONFIG_FORMAT } }
            );
        }
        logger.info(`[Cascade] Chain deployment complete: ${deployed} nodes, ${errors.length} errors`);

        const oldXray = [];
        if (success && retireOldXray && chainMode !== 'forward') {
            for (const link of orderedLinks) {
                if (isManualBridge(link, link.bridgeNode)) continue;
                const checked = await CascadeLink.findById(link._id).select('status lastError').lean();
                const outcome = await this._standbyMainXray(
                    link.bridgeNode._id, checked?.status === 'online' && !checked.lastError
                );
                if (outcome) oldXray.push(outcome);
            }
        }

        return { success, deployed, errors, ...(oldXray.length ? { oldXray } : {}) };
    }

    /**
     * Build topological order of nodes in the chain.
     * Returns nodes ordered from head (pure Portal) to tail (pure Bridge).
     */
    async _buildChainOrder(startNodeId) {
        // Get all active links
        const allLinks = await CascadeLink.find({ active: true })
            .populate('portalNode bridgeNode')
            .lean();

        if (allLinks.length === 0) {
            return { orderedNodes: [], orderedLinks: [] };
        }

        // Build adjacency: nodeId -> { asPortal: [links], asBridge: [links] }
        const nodeMap = new Map();
        const linkSet = new Set();

        const addNode = (node) => {
            const id = String(node._id || node);
            if (!nodeMap.has(id)) {
                nodeMap.set(id, { node, asPortal: [], asBridge: [] });
            }
            return nodeMap.get(id);
        };

        for (const link of allLinks) {
            const portalId = String(link.portalNode._id || link.portalNode);
            const bridgeId = String(link.bridgeNode._id || link.bridgeNode);

            addNode(link.portalNode).asPortal.push(link);
            addNode(link.bridgeNode).asBridge.push(link);
        }

        // BFS to find all connected nodes starting from startNodeId
        const visited = new Set();
        const queue = [String(startNodeId)];
        const connectedLinks = [];

        while (queue.length > 0) {
            const nodeId = queue.shift();
            if (visited.has(nodeId)) continue;
            visited.add(nodeId);

            const entry = nodeMap.get(nodeId);
            if (!entry) continue;

            for (const link of [...entry.asPortal, ...entry.asBridge]) {
                const linkId = String(link._id);
                if (!linkSet.has(linkId)) {
                    linkSet.add(linkId);
                    connectedLinks.push(link);
                }

                const portalId = String(link.portalNode._id || link.portalNode);
                const bridgeId = String(link.bridgeNode._id || link.bridgeNode);

                if (!visited.has(portalId)) queue.push(portalId);
                if (!visited.has(bridgeId)) queue.push(bridgeId);
            }
        }

        // Find head nodes (portals that are not bridges in this chain)
        const bridgeIds = new Set(connectedLinks.map(l => String(l.bridgeNode._id || l.bridgeNode)));
        const portalIds = new Set(connectedLinks.map(l => String(l.portalNode._id || l.portalNode)));

        const headIds = [...portalIds].filter(id => !bridgeIds.has(id));

        // Topological sort from heads
        const orderedNodes = [];
        const orderedNodeIds = new Set();
        const toVisit = headIds.map(id => nodeMap.get(id)?.node).filter(Boolean);

        while (toVisit.length > 0) {
            const node = toVisit.shift();
            const nodeId = String(node._id);

            if (orderedNodeIds.has(nodeId)) continue;
            orderedNodeIds.add(nodeId);
            orderedNodes.push(node);

            // Add downstream nodes (where this node is portal)
            const entry = nodeMap.get(nodeId);
            if (entry) {
                for (const link of entry.asPortal) {
                    const bridgeNode = link.bridgeNode;
                    const bridgeId = String(bridgeNode._id || bridgeNode);
                    if (!orderedNodeIds.has(bridgeId)) {
                        toVisit.push(bridgeNode);
                    }
                }
            }
        }

        return { orderedNodes, orderedLinks: connectedLinks };
    }

    /**
     * Deploy a single node within a chain context.
     * Determines if node is Portal, Relay, or Bridge and applies appropriate config.
     * Handles both reverse and forward mode chains.
     */
    async _deployNodeInChain(node, nodeLinks, allChainLinks) {
        const nodeId = String(node._id);

        const asPortalLinks = allChainLinks.filter(l => String(l.portalNode._id || l.portalNode) === nodeId);
        const asBridgeLinks = allChainLinks.filter(l => String(l.bridgeNode._id || l.bridgeNode) === nodeId);

        const isPortal = asPortalLinks.length > 0;
        const isBridge = asBridgeLinks.length > 0;

        // Determine chain mode from any of the links
        const chainMode = (asPortalLinks[0]?.mode || asBridgeLinks[0]?.mode) || 'reverse';

        if (chainMode === 'forward') {
            if (isPortal) {
                await this._deployPortalConfig(node);
            }
            const panelLinks = asBridgeLinks.filter(l => !isManualBridge(l, node));
            if (panelLinks.length > 0) {
                // Deploy all forward-hop inbounds at once to avoid overwriting
                await this._deployForwardHopConfig(node, panelLinks);
                for (const link of panelLinks) {
                    await this._openFirewallPort(node, link);
                }
            }
        } else {
            // Reverse chain: original logic
            if (isPortal && !isBridge) {
                await this._deployPortalConfig(node);
                for (const link of asPortalLinks) {
                    await this._openFirewallPort(node, link);
                }
            } else if (isBridge && isManualBridge(asBridgeLinks[0], node)) {
                logger.info(`[Cascade] ${node.name}: xray-bridge is installed manually, skipped`);
            } else if (isBridge && isPortal) {
                await this._restoreMainXray(node._id);
                const upstreamLink = asBridgeLinks[0];
                const upstreamPortal = await HyNode.findById(upstreamLink.portalNode);
                await this._deployRelayNode(node, upstreamLink, upstreamPortal, asPortalLinks);
                for (const link of asPortalLinks) {
                    await this._openFirewallPort(node, link);
                }
            } else if (isBridge && !isPortal) {
                const upstreamLink = asBridgeLinks[0];
                const upstreamPortal = await HyNode.findById(upstreamLink.portalNode);
                await this._deployPureBridge(node, upstreamLink, upstreamPortal);
            }
        }
    }

    /**
     * Deploy Relay node config (middle of chain).
     */
    async _deployRelayNode(node, upstreamLink, upstreamPortal, downstreamLinks) {
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            throw new Error(`Relay node ${node.name} has no SSH credentials`);
        }

        const relayConfig = configGenerator.generateRelayConfig(upstreamLink, upstreamPortal, downstreamLinks);
        const serviceUnit = configGenerator.generateBridgeSystemdService();

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();

            // Ensure Xray is installed
            const xrayCheck = await ssh.exec('command -v xray');
            if (!xrayCheck.stdout || !xrayCheck.stdout.trim()) {
                logger.info(`[Cascade] Installing Xray on relay ${node.name}`);
                await ssh.exec(
                    'curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh ' +
                    '&& chmod +x /tmp/xray-install.sh && bash /tmp/xray-install.sh install 2>&1 && rm -f /tmp/xray-install.sh'
                );
            }

            await ssh.exec('mkdir -p /usr/local/etc/xray-bridge');
            await ssh.uploadContent(relayConfig, '/usr/local/etc/xray-bridge/config.json');
            await ssh.uploadContent(serviceUnit, '/etc/systemd/system/xray-bridge.service');
            await restartBridgeService(ssh, node.name);

            logger.info(`[Cascade] Relay config deployed to ${node.name}`);
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Deploy pure Bridge node config (tail of chain).
     */
    async _deployPureBridge(node, upstreamLink, upstreamPortal) {
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            throw new Error(`Bridge node ${node.name} has no SSH credentials`);
        }

        const bridgeConfig = configGenerator.generateBridgeConfig(upstreamLink, upstreamPortal);
        const serviceUnit = configGenerator.generateBridgeSystemdService();

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();

            // Ensure Xray is installed
            const xrayCheck = await ssh.exec('command -v xray');
            if (!xrayCheck.stdout || !xrayCheck.stdout.trim()) {
                logger.info(`[Cascade] Installing Xray on bridge ${node.name}`);
                await ssh.exec(
                    'curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh ' +
                    '&& chmod +x /tmp/xray-install.sh && bash /tmp/xray-install.sh install 2>&1 && rm -f /tmp/xray-install.sh'
                );
            }

            await ssh.exec('mkdir -p /usr/local/etc/xray-bridge');
            await ssh.uploadContent(bridgeConfig, '/usr/local/etc/xray-bridge/config.json');
            await ssh.uploadContent(serviceUnit, '/etc/systemd/system/xray-bridge.service');
            await restartBridgeService(ssh, node.name);

            logger.info(`[Cascade] Bridge config deployed to ${node.name}`);
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Deploy forward-chain hop config to a node (bridge/relay in forward mode).
     * If the node is an existing standalone Xray server, applies forward-hop inbound
     * to its config. Otherwise deploys a standalone forward-hop config.
     * @param {Object} node - HyNode document
     * @param {Array} hopLinks - Array of CascadeLink documents for this node
     */
    async _deployForwardHopConfig(node, hopLinks) {
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            throw new Error(`Forward hop node ${node.name} has no SSH credentials`);
        }

        // Existing Xray server: cascade inbounds are added via _deployPortalConfig
        if (node.type === 'xray' && node.active && node.status !== 'error') {
            await this._deployPortalConfig(node);
            return;
        }

        // Standalone: generate combined config with all hop inbounds
        const hopConfig = configGenerator.generateForwardHopConfig(hopLinks);
        const serviceUnit = configGenerator.generateBridgeSystemdService();

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();

            const xrayCheck = await ssh.exec('command -v xray');
            if (!xrayCheck.stdout || !xrayCheck.stdout.trim()) {
                logger.info(`[Cascade] Installing Xray on forward-hop ${node.name}`);
                await ssh.exec(
                    'curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh ' +
                    '&& chmod +x /tmp/xray-install.sh && bash /tmp/xray-install.sh install 2>&1 && rm -f /tmp/xray-install.sh'
                );
            }

            await ssh.exec('mkdir -p /usr/local/etc/xray-bridge');
            await ssh.uploadContent(hopConfig, '/usr/local/etc/xray-bridge/config.json');
            await ssh.uploadContent(serviceUnit, '/etc/systemd/system/xray-bridge.service');
            await restartBridgeService(ssh, node.name);

            const statusResult = await ssh.exec('sleep 1 && systemctl is-active xray-bridge');
            const isActive = (statusResult.stdout || '').trim() === 'active';
            if (!isActive) {
                const logs = await ssh.exec('journalctl -u xray-bridge --no-pager -n 20');
                throw new Error(`Forward-hop service not active. Logs: ${(logs.stdout || logs.stderr || '').slice(0, 500)}`);
            }

            logger.info(`[Cascade] Forward-hop config deployed to ${node.name}`);
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Health-check a single cascade link.
     * Reverse: verify ESTABLISHED connections on Portal's tunnel port.
     * Forward: verify TCP connectivity to Bridge's tunnel port.
     * mKCP: see _probeLink. A check that cannot run leaves the link offline, not
     * in error: links in error are no longer checked and would never recover.
     * @param {Object} [batch] - when given, a published-exit change is recorded
     *        in `batch.exitsChanged` instead of invalidating caches right away
     */
    async healthCheckLink(link, batch = null) {
        const isForward = link.mode === 'forward';
        const [portalNode, bridgeNode] = await Promise.all([
            HyNode.findById(link.portalNode),
            HyNode.findById(link.bridgeNode),
        ]);
        const checkNode = isForward ? bridgeNode : portalNode;
        if (!checkNode || (isForward && isIpv6Link(link) && !portalNode)) return false;

        try {
            const { healthy, latencyMs, note, failure } = await this._probeLink(link, portalNode, bridgeNode);

            const prevStatus = link.status;
            const newStatus  = healthy ? 'online' : 'offline';
            const failureText = failure
                || (isForward ? 'Bridge unreachable on tunnel port' : 'No ESTABLISHED tunnel connections');

            await CascadeLink.updateOne({ _id: link._id }, {
                $set: {
                    status:          newStatus,
                    lastHealthCheck: new Date(),
                    lastError:       healthy ? (note || '') : failureText,
                    latencyMs:       latencyMs,
                },
            });

            if (prevStatus !== newStatus) {
                const event = healthy ? 'cascade.online' : 'cascade.offline';
                webhook.emit(event, { linkId: link._id, name: link.name });
                logger.info(`[Cascade] Link ${link.name}: ${prevStatus} -> ${newStatus}, latency=${latencyMs}ms`);
            }
            await this._onExitStatusChange(link, checkNode, prevStatus, newStatus, batch);

            return healthy;
        } catch (error) {
            await CascadeLink.updateOne({ _id: link._id }, {
                $set: { status: 'offline', lastError: error.message, lastHealthCheck: new Date(), latencyMs: null },
            });
            await this._onExitStatusChange(link, checkNode, link.status, 'offline', batch);
            return false;
        }
    }

    /**
     * Published exits appear in subscriptions only while they are up, so a
     * flip between visible and hidden must drop cached subscriptions.
     * Portals that do not publish exits keep their subscriptions cached.
     */
    async _onExitStatusChange(link, portalNode, prevStatus, newStatus, batch) {
        if (link.mode === 'forward') return;
        const settings = portalNode?.cascadePortal;
        const explicitlyPublished = link.publishInSubscription !== false && publishesExits(settings);
        const pinned = settings?.inboundRoutes?.some(pin => String(pin.linkId) === String(link._id));
        if (!explicitlyPublished && !pinned) return;
        const wasVisible = PUBLISHED_EXIT_STATUSES.includes(prevStatus);
        if (wasVisible === PUBLISHED_EXIT_STATUSES.includes(newStatus)) return;
        if (batch) {
            batch.exitsChanged = true;
            return;
        }
        await this.invalidatePublication();
    }

    /**
     * Health-check all active, deployed cascade links.
     * Called periodically by cron.
     */
    async healthCheckAll() {
        const links = await CascadeLink.find({
            active: true,
            status: { $in: ['deployed', 'online', 'offline'] },
        });

        if (links.length === 0) return;

        const CONCURRENCY = 5;
        const state = { exitsChanged: false };
        for (let i = 0; i < links.length; i += CONCURRENCY) {
            const batch = links.slice(i, i + CONCURRENCY);
            await Promise.allSettled(batch.map(l => this.healthCheckLink(l, state)));
        }

        if (state.exitsChanged) {
            await this.invalidatePublication();
        } else {
            await this._invalidateTopologyCache();
        }
    }

    /**
     * Build the full network topology graph for the visual map.
     * Returns nodes and edges formatted for cytoscape.js consumption.
     * Cached in Redis for performance.
     *
     * @returns {Promise<{nodes: Array, edges: Array}>}
     */
    async getTopology() {
        const cached = await cacheGet(TOPOLOGY_CACHE_KEY);
        if (cached) {
            try { return JSON.parse(cached); } catch (_) {}
        }

        const [allNodes, allLinks] = await Promise.all([
            // Virtual balancers have no topology endpoint. CDN fronts do and are
            // linked to their origin below.
            HyNode.find({ active: true, type: { $ne: 'virtual' } })
                .select('name ip ipv6 domain flag type status agentStatus xrayStandby onlineUsers cascadeRole cascadePortal mapPosition country port ssh cdn lastError lastSync')
                .lean(),
            CascadeLink.find({ active: true })
                .populate('portalNode', 'name ip')
                .populate('bridgeNode', 'name ip')
                .lean(),
        ]);

        const nodeById = new Map(allNodes.map(node => [String(node._id), node]));
        const liveBridges = await this.liveBridgeIds();
        const manualStates = new Map();
        for (const link of allLinks.filter(l => l.manualBridge)) {
            manualStates.set(String(link._id), await this.manualConfigState(link));
        }
        const nodes = allNodes.map(n => ({
            data: {
                id: String(n._id),
                label: n.name,
                ip: n.type === 'cdn' ? (n.cdn?.domain || '') : n.ip,
                ipv6: n.type === 'cdn' ? '' : (n.ipv6 || ''),
                domain: n.type === 'cdn' ? (n.cdn?.domain || '') : (n.domain || ''),
                flag: n.flag || '',
                type: n.type,
                status: n.type === 'cdn'
                    ? (nodeById.get(String(n.cdn?.originNode))?.status || 'offline')
                    : n.status,
                reachability: nodeReachability(n, liveBridges),
                xrayStandby: n.xrayStandby === true,
                onlineUsers: n.onlineUsers || 0,
                cascadeRole: n.cascadeRole || 'standalone',
                country: n.country || '',
                port: n.port,
                sshConfigured: !!(n.ssh?.password || n.ssh?.privateKey),
                publishMode: normalizePortalSettings(n.cascadePortal).publishMode,
                lastError: truncateTopologyError(n.lastError),
                lastSync: n.lastSync || null,
            },
            position: (n.mapPosition?.x != null && n.mapPosition?.y != null)
                ? { x: n.mapPosition.x, y: n.mapPosition.y }
                : undefined,
        }));

        const edges = allLinks.map(l => ({
            data: {
                id: `link-${l._id}`,
                linkId: String(l._id),
                source: String(l.portalNode?._id || l.portalNode),
                target: String(l.bridgeNode?._id || l.bridgeNode),
                label: l.name,
                status: l.status,
                tunnelPort: l.tunnelPort,
                latencyMs: l.latencyMs,
                tunnelProtocol: l.tunnelProtocol,
                tunnelTransport: l.tunnelTransport,
                mode: l.mode || 'reverse',
                ipVersion: l.ipVersion === 6 ? 6 : 4,
                muxEnabled: l.muxEnabled || false,
                tunnelSecurity: l.tunnelSecurity || 'none',
                routeId: l.routeId ?? null,
                publishedExit: l.mode !== 'forward'
                    && l.publishInSubscription !== false
                    && isValidRouteId(l.routeId)
                    && publishesExits(nodeById.get(String(l.portalNode?._id || l.portalNode))?.cascadePortal),
                lastError: truncateTopologyError(l.lastError),
                lastHealthCheck: l.lastHealthCheck || null,
                manualBridge: l.manualBridge === true,
                manualConfigState: manualStates.get(String(l._id)) || null,
            },
        }));

        for (const cdnNode of allNodes.filter(node => node.type === 'cdn')) {
            const originId = String(cdnNode.cdn?.originNode || '');
            if (!nodeById.has(originId)) continue;
            edges.push({
                data: {
                    id: `cdn-${cdnNode._id}-${originId}`,
                    linkId: null,
                    source: String(cdnNode._id),
                    target: originId,
                    label: 'CDN',
                    status: nodeById.get(originId)?.status || 'offline',
                    tunnelPort: cdnNode.cdn?.port || 443,
                    latencyMs: null,
                    tunnelProtocol: 'vless',
                    tunnelTransport: 'cdn',
                    mode: 'forward',
                    isCdnEdge: true,
                },
            });
        }

        // Add virtual "Internet" node and edges from exit/standalone nodes
        const exitNodes = allNodes.filter(n =>
            n.type !== 'cdn'
            && (n.cascadeRole === 'bridge' || n.cascadeRole === 'standalone' || !n.cascadeRole)
        );

        if (exitNodes.length > 0) {
            nodes.push({
                data: {
                    id: 'internet',
                    label: 'Internet',
                    ip: '',
                    domain: '',
                    flag: '🌐',
                    type: 'internet',
                    status: 'online',
                    onlineUsers: 0,
                    cascadeRole: 'internet',
                    country: '',
                    port: null,
                },
                position: undefined,
            });

            for (const exitNode of exitNodes) {
                edges.push({
                    data: {
                        id: `internet-${exitNode._id}`,
                        linkId: null,
                        source: String(exitNode._id),
                        target: 'internet',
                        label: '',
                        status: exitNode.status === 'online' ? 'online' : 'offline',
                        tunnelPort: null,
                        latencyMs: null,
                        tunnelProtocol: null,
                        tunnelTransport: null,
                        isInternetEdge: true,
                    },
                });
            }
        }

        const topology = { nodes, edges };
        await cacheSet(TOPOLOGY_CACHE_KEY, JSON.stringify(topology), TOPOLOGY_CACHE_TTL);
        return topology;
    }

    /**
     * Save node positions from the visual map editor.
     * @param {Array<{id: string, x: number, y: number}>} positions
     */
    async savePositions(positions) {
        if (!Array.isArray(positions) || positions.length === 0) return;

        const bulkOps = positions
            .filter(p => p.id && typeof p.x === 'number' && typeof p.y === 'number')
            .map(p => ({
                updateOne: {
                    filter: { _id: p.id },
                    update: { $set: { 'mapPosition.x': p.x, 'mapPosition.y': p.y } },
                },
            }));

        if (bulkOps.length > 0) {
            await HyNode.bulkWrite(bulkOps, { ordered: false });
            await this._invalidateTopologyCache();
        }
    }

    /**
     * Resolve the full downstream forward-chain path starting from a node.
     *
     * Supports both styles currently present in the UI/data model:
     * 1. Pairwise graph links: A->B, B->C, C->D
     * 2. Head-defined ordered hops: A->B, A->C, A->D with priority ordering
     *
     * Returned links are ordered from the nearest downstream hop to the final
     * exit node and are ready to be passed to applyForwardChain().
     *
     * @param {string|ObjectId} startNodeId
     * @param {Set<string>} [excludeSet]
     * @returns {Promise<Array>}
     */
    async _getForwardChainLinks(startNodeId, excludeSet = new Set()) {
        const allForwardLinks = (await CascadeLink.find({
            mode: 'forward',
            active: true,
        }).populate('bridgeNode')).filter(l => !excludeSet.has(String(l._id)));

        return this._walkForwardChain(allForwardLinks, startNodeId);
    }

    /**
     * Pure part of _getForwardChainLinks: walk preloaded active forward links.
     * @param {Array} allForwardLinks - links with portalNode/bridgeNode as ids or docs
     * @param {string|ObjectId} startNodeId
     * @returns {Array}
     */
    _walkForwardChain(allForwardLinks, startNodeId) {
        if (allForwardLinks.length === 0) return [];

        const outgoingMap = new Map();
        for (const link of allForwardLinks) {
            const portalId = String(link.portalNode._id || link.portalNode);
            if (!outgoingMap.has(portalId)) outgoingMap.set(portalId, []);
            outgoingMap.get(portalId).push(link);
        }

        const ordered = [];
        const visitedLinks = new Set();
        const visitedNodes = new Set();
        let currentNodeId = String(startNodeId);

        while (true) {
            const outgoing = (outgoingMap.get(currentNodeId) || [])
                .filter(l => !visitedLinks.has(String(l._id)))
                .sort((a, b) => (a.priority || 100) - (b.priority || 100));

            if (outgoing.length === 0) break;

            for (const link of outgoing) {
                ordered.push(link);
                visitedLinks.add(String(link._id));
            }

            visitedNodes.add(currentNodeId);
            const tailLink = outgoing[outgoing.length - 1];
            const nextNodeId = String(tailLink.bridgeNode?._id || tailLink.bridgeNode);

            if (!nextNodeId || visitedNodes.has(nextNodeId)) {
                if (visitedNodes.has(nextNodeId)) {
                    logger.warn(`[Cascade] Forward chain cycle detected from node ${currentNodeId}, stopping path resolution`);
                }
                break;
            }

            currentNodeId = nextNodeId;
        }

        return ordered;
    }

    // ==================== INTERNAL HELPERS ====================

    /**
     * Regenerate and upload a node's full Xray config, including
     * reverse-portal and/or forward-chain settings from its active cascade links.
     * @param {Object} portalNode - HyNode document
     * @param {Object} [opts]
     * @param {Array<string>} [opts.excludeLinkIds] - Link IDs to exclude (used during undeploy)
     */
    async _deployPortalConfig(portalNode, opts = {}) {
        // Cleared before the links are read, so a flag change racing with this
        // push marks the portal again; a failed push leaves it marked.
        await this._setRedeployPending(portalNode._id, false);
        try {
            await this._pushPortalConfig(portalNode, opts);
        } catch (err) {
            await this._setRedeployPending(portalNode._id, true);
            throw err;
        }
    }

    async _pushPortalConfig(portalNode, opts) {
        const syncService = require('./syncService');
        const users = await syncService._getUsersForNode(portalNode);

        const configStr = configGenerator.generateXrayConfig(portalNode, users);
        const config = JSON.parse(configStr);

        const excludeSet = new Set((opts.excludeLinkIds || []).map(String));

        const allPortalLinks = (await this.loadPortalLinks(portalNode._id))
            .filter(l => !excludeSet.has(String(l._id)));

        const forwardHopCandidates = (await CascadeLink.find({
            bridgeNode: portalNode._id,
            mode: 'forward',
            active: true,
        })).filter(l => !excludeSet.has(String(l._id)));

        const { reverseLinks, forwardLinks, forwardHopLinks } = await this.filterLinksForNodeXray(portalNode, {
            reverseLinks: allPortalLinks.filter(l => l.mode !== 'forward'),
            forwardLinks: await this._getForwardChainLinks(portalNode._id, excludeSet),
            forwardHopLinks: forwardHopCandidates,
        });

        // Cascade routing applies to ALL client-facing inbounds (main + extras).
        const inboundTags = [
            portalNode.xray?.inboundTag || 'vless-in',
            ...(portalNode.xray?.extraInbounds || [])
                .map(i => i.inboundTag)
                .filter(Boolean),
        ];

        if (reverseLinks.length > 0) {
            configGenerator.applyReversePortal(
                config, reverseLinks, inboundTags, await this.getPortalSettings(portalNode)
            );
        }
        if (forwardLinks.length > 0) {
            configGenerator.applyForwardChain(config, forwardLinks, inboundTags);
        }

        if (forwardHopLinks.length > 0) {
            configGenerator.applyForwardHopInbound(config, forwardHopLinks);
        }

        // geoip:private block must be the very last routing rule
        configGenerator.ensurePrivateIpBlock(config);
        await require('./xrayVersionService').fitOutboundFormat(config, portalNode);

        const finalConfig = JSON.stringify(config, null, 2);

        const isXray = portalNode.type === 'xray';
        if (hasSsh(portalNode)) {
            const ssh = new NodeSSH(portalNode);
            try {
                await ssh.connect();
                // Xray nodes use different config path than Hysteria
                if (isXray) {
                    const rejected = await syncService.uploadXrayConfig(ssh, portalNode, finalConfig);
                    if (rejected) throw new Error(`Config rejected by Xray on ${portalNode.name}, previous one restored: ${rejected}`);
                } else {
                    await ssh.uploadContent(finalConfig, portalNode.paths?.config || '/etc/hysteria/config.yaml');
                }
                logger.info(`[Cascade] Portal config uploaded to ${portalNode.name}`);
            } finally {
                ssh.disconnect();
            }
        }

        let restarted = false;
        if (portalNode.xray?.agentToken) {
            try {
                await syncService._agentRequest(portalNode, 'POST', '/restart');
                restarted = true;
                logger.info(`[Cascade] Portal ${portalNode.name} restarted via agent`);
            } catch (err) {
                logger.warn(`[Cascade] Portal agent restart: ${err.message}`);
            }
        }
        if (!restarted && hasSsh(portalNode)) {
            const ssh = new NodeSSH(portalNode);
            let failure = null;
            try {
                await ssh.connect();
                const result = await ssh.exec(buildServiceCommand(nodeOsFamily(portalNode), 'restart', 'xray'));
                if (result.code !== 0) failure = String(result.stderr || result.stdout || `exit ${result.code}`).trim();
            } catch (err) {
                failure = err.message;
            } finally {
                ssh.disconnect();
            }
            if (failure && isXray) {
                const restored = await syncService.restorePreviousXrayConfig(portalNode).catch(() => false);
                throw new Error(`Xray restart failed on ${portalNode.name}: ${failure.slice(0, 300)}; rollback ${restored ? 'succeeded' : 'failed'}`);
            }
            restarted = !failure;
        }
        if (restarted && isXray) await syncService.removePreviousXrayConfig(portalNode).catch(() => {});
        // A portal, relay or Forward hop runs its main Xray again.
        if (restarted && portalNode.xrayStandby) {
            await HyNode.updateOne({ _id: portalNode._id }, { $set: { xrayStandby: false } });
        }
    }

    /**
     * Generate and upload the Bridge/Relay config, create systemd service, and start it.
     * Detects if bridgeNode is also a portal (relay) and generates appropriate config.
     */
    async _deployBridgeConfig(link, bridgeNode, portalNode) {
        if (!bridgeNode.ssh?.password && !bridgeNode.ssh?.privateKey) {
            throw new Error(`Bridge node ${bridgeNode.name} has no SSH credentials`);
        }

        // Check if this bridgeNode is also a portal for other links (i.e., it's a relay)
        const downstreamLinks = await CascadeLink.find({
            portalNode: bridgeNode._id,
            active: true,
        });
        const isRelay = downstreamLinks.length > 0;

        let bridgeConfig;
        if (isRelay) {
            logger.info(`[Cascade] Node ${bridgeNode.name} is a RELAY (${downstreamLinks.length} downstream link(s))`);
            bridgeConfig = configGenerator.generateRelayConfig(link, portalNode, downstreamLinks);
        } else {
            bridgeConfig = configGenerator.generateBridgeConfig(link, portalNode);
        }

        const serviceUnit = configGenerator.generateBridgeSystemdService();

        const ssh = new NodeSSH(bridgeNode);
        try {
            await ssh.connect();

            // Ensure Xray is installed
            const xrayCheck = await ssh.exec('command -v xray');
            if (!xrayCheck.stdout || !xrayCheck.stdout.trim()) {
                logger.info(`[Cascade] Installing Xray on bridge ${bridgeNode.name}`);
                await ssh.exec(
                    'curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh ' +
                    '&& chmod +x /tmp/xray-install.sh && bash /tmp/xray-install.sh install 2>&1 && rm -f /tmp/xray-install.sh'
                );
            }

            await ssh.exec('mkdir -p /usr/local/etc/xray-bridge');
            await ssh.uploadContent(bridgeConfig, '/usr/local/etc/xray-bridge/config.json');
            await ssh.uploadContent(serviceUnit, '/etc/systemd/system/xray-bridge.service');

            await restartBridgeService(ssh, bridgeNode.name);

            // Verify the service started
            const statusResult = await ssh.exec('sleep 1 && systemctl is-active xray-bridge');
            const isActive = (statusResult.stdout || '').trim() === 'active';

            if (!isActive) {
                const logs = await ssh.exec('journalctl -u xray-bridge --no-pager -n 20');
                throw new Error(`Bridge service not active. Logs: ${(logs.stdout || logs.stderr || '').slice(0, 500)}`);
            }

            logger.info(`[Cascade] ${isRelay ? 'Relay' : 'Bridge'} config deployed to ${bridgeNode.name}`);
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Open the link's tunnel port (tcp or udp, depending on transport) in the
     * firewall of the listening node.
     */
    async _openFirewallPort(node, link) {
        if (!node.ssh?.password && !node.ssh?.privateKey) return;

        // Both values reach a shell: keep them strictly numeric / whitelisted.
        const port = parseInt(link.tunnelPort, 10) || 10086;
        if (port < 1 || port > 65535) return;
        const proto = tunnelSocketProtocol(link) === 'udp' ? 'udp' : 'tcp';

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();
            await ssh.exec(`
                if command -v ufw &>/dev/null; then
                    ufw allow ${port}/${proto} 2>/dev/null
                elif command -v firewall-cmd &>/dev/null; then
                    firewall-cmd --permanent --add-port=${port}/${proto} 2>/dev/null
                    firewall-cmd --reload 2>/dev/null
                fi
            `);
        } catch (err) {
            logger.warn(`[Cascade] Firewall open port ${port}/${proto}: ${err.message}`);
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Probe tunnel health and the delay between the two nodes.
     * Reverse: sockets established by the bridge on the portal; their smoothed
     * RTT is the latency.
     * Forward: the portal dials the bridge over SSH and times it. Over IPv4 the
     * panel dials too, so a failed SSH to the portal does not mark a working
     * link down; the panel's own delay is not reported. Over IPv6 only the
     * portal's answer counts, since the panel may have no IPv6 at all.
     * mKCP has no socket state visible to `ss` and cannot be dialed with a TCP
     * handshake. Reverse mode requires the UDP listener plus a replied conntrack
     * flow to it, since the bridge keeps the tunnel up permanently. Forward mode
     * only checks the listener: the portal dials it on demand, so an idle link
     * legitimately has no flow. Latency is not measured for mKCP.
     * @param {Object} link
     * @param {Object|null} portalNode
     * @param {Object|null} bridgeNode - the listening end of a forward link
     * @returns {Promise<{healthy: boolean, latencyMs: number|null, note?: string, failure?: string}>}
     */
    async _probeLink(link, portalNode, bridgeNode) {
        const tunnelPort = link.tunnelPort || 10086;
        const isForward = link.mode === 'forward';

        if (isKcpTransport(link.tunnelTransport)) {
            const listener = isForward ? bridgeNode : portalNode;
            const { listening, flows } = await this._checkUdpTunnel(listener, tunnelPort);
            if (!listening) {
                return { healthy: false, latencyMs: null, failure: 'Tunnel UDP port is not listening' };
            }
            if (isForward) return { healthy: true, latencyMs: null };
            if (flows === null) {
                return {
                    healthy: true,
                    latencyMs: null,
                    note: `conntrack is unavailable on ${listener.name}; only the UDP listener was checked`,
                };
            }
            if (flows === 0) {
                return { healthy: false, latencyMs: null, failure: 'No mKCP traffic from the bridge on the tunnel port' };
            }
            return { healthy: true, latencyMs: null };
        }

        if (!isForward) {
            const { established, latencyMs, failure } = await this._checkTunnel(
                portalNode, tunnelPort, [bridgeNode?.ip, bridgeNode?.ipv6]
            );
            return { healthy: established, latencyMs, ...(failure ? { failure } : {}) };
        }

        const overIpv6 = isIpv6Link(link);
        const [dial, panelMs] = await Promise.all([
            this._dialFromNode(portalNode, cascadeDialAddress(link, bridgeNode), tunnelPort),
            overIpv6 ? null : this._measureTcpLatency(bridgeNode.ip, tunnelPort),
        ]);
        if (dial.reachable) return { healthy: true, latencyMs: dial.latencyMs };
        if (panelMs !== null) return { healthy: true, latencyMs: null };
        return {
            healthy: false,
            latencyMs: null,
            ...(overIpv6 ? { failure: 'Bridge unreachable over IPv6 from the portal' } : {}),
        };
    }

    /**
     * Open a TCP connection to host:port from `fromNode` over SSH and time it.
     * @param {Object} fromNode - node with SSH credentials
     * @param {string} host - IPv4, global IPv6 or hostname; anything else is refused
     * @param {number} port
     * @returns {Promise<{reachable: boolean, latencyMs: number|null}>} latency
     *          is null where the node cannot time it (no nanosecond `date`)
     */
    async _dialFromNode(fromNode, host, port) {
        const unreachable = { reachable: false, latencyMs: null };
        const safePort = parseInt(port, 10);
        // Both values reach a shell: only validated addresses and a number pass.
        const safeHost = net.isIP(host) === 4 || isGlobalIpv6(host) || isValidHostname(host);
        if (!safeHost || !(safePort >= 1 && safePort <= 65535)) return unreachable;
        if (!hasSsh(fromNode)) return unreachable;

        // bash /dev/tcp where bash exists, nc otherwise (FreeBSD base system).
        const command = [
            `if command -v bash >/dev/null 2>&1; then C="timeout 3 bash -c '</dev/tcp/${host}/${safePort}'"; ` +
                `else C="nc -z -w 3 ${host} ${safePort}"; fi`,
            's=$(date +%s%N 2>/dev/null)',
            'if eval "$C" >/dev/null 2>&1; then e=$(date +%s%N 2>/dev/null); ' +
                'case "$s$e" in *[!0-9]*|"") echo OK ;; *) echo "OK $(( (e - s) / 1000000 ))" ;; esac; ' +
                'else echo FAIL; fi',
        ].join('; ');

        const ssh = new NodeSSH(fromNode);
        try {
            await ssh.connect();
            const result = await ssh.exec(command);
            const match = /^OK(?:\s+(\d+))?$/m.exec(String(result.stdout || '').trim());
            if (!match) return unreachable;
            return { reachable: true, latencyMs: match[1] !== undefined ? parseInt(match[1], 10) : null };
        } catch {
            return unreachable;
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * List the stable public IPv6 addresses configured on `node` (read-only).
     * @returns {Promise<{addresses: string[], toolMissing: boolean}>}
     * @throws when SSH is not configured or the connection fails
     */
    async detectNodeIpv6(node) {
        if (!node?.ssh?.password && !node?.ssh?.privateKey) {
            throw new Error('SSH credentials are not configured for this node');
        }
        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();
            const result = await ssh.exec(IPV6_ADDR_LIST_COMMAND);
            const output = String(result.stdout || '');
            return { addresses: parseGlobalIpv6Addrs(output), toolMissing: output.includes('NO_IP_TOOL') };
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Run a read-only probe on `node`; null when the node has no SSH access
     * (the deploy itself reports that) or the connection fails.
     * @returns {Promise<string|null>} stdout
     */
    async _probeExec(node, command) {
        if (!node?.ssh?.password && !node?.ssh?.privateKey) return null;
        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();
            const result = await ssh.exec(command);
            return String(result.stdout || '');
        } catch (err) {
            logger.warn(`[Cascade] IPv6 probe on ${node.name} failed: ${err.message}`);
            return null;
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Before any config is written, make sure an IPv6 link can come up: the
     * listening node owns the IPv6 stored in the panel, and the dialing node
     * has an IPv6 route to it. Throws an actionable error otherwise. A check
     * that cannot run (no `ip` tool, SSH failure) is skipped, not fatal.
     */
    async _assertIpv6Path(link, portalNode, bridgeNode) {
        const configError = validateLinkIpVersion({
            ipVersion: 6,
            mode: link.mode,
            transport: link.tunnelTransport,
            portalNode,
            bridgeNode,
        });
        if (configError) throw new Error(configError);

        const isForward = link.mode === 'forward';
        const listener = isForward ? bridgeNode : portalNode;
        const dialer = isForward ? portalNode : bridgeNode;
        const listenerRole = isForward ? 'Bridge' : 'Portal';
        const dialerRole = isForward ? 'Portal' : 'Bridge';
        const address = canonicalIpv6(listener.ipv6);
        if (!address || !isGlobalIpv6(address)) {
            throw new Error(`${listenerRole} "${listener.name}" has an invalid IPv6 address in the panel. Click Detect on the node page to pick the current one.`);
        }

        const [addrOutput, routeOutput] = await Promise.all([
            this._probeExec(listener, IPV6_ADDR_LIST_COMMAND),
            this._probeExec(dialer,
                `if command -v ip >/dev/null 2>&1; then R="ip -6 route get ${address}"; ` +
                `elif [ "$(uname)" = FreeBSD ]; then R="route -n get -inet6 ${address}"; ` +
                'else echo NO_IP_TOOL; exit 0; fi; ' +
                '$R >/dev/null 2>&1 && echo ROUTE_OK || echo NO_ROUTE'),
        ]);

        if (addrOutput !== null && !addrOutput.includes('NO_IP_TOOL')) {
            const owned = parseGlobalIpv6Addrs(addrOutput, { stableOnly: false });
            if (!owned.includes(address)) {
                const hint = owned.length > 0 ? ` The server has: ${owned.slice(0, 3).join(', ')}.` : ' The server has no public IPv6 at all.';
                throw new Error(`${listenerRole} "${listener.name}" does not have the IPv6 address ${address} that is set in the panel.${hint} Click Detect on the node page to pick the current address, or switch the link to IPv4.`);
            }
        }
        if (routeOutput !== null && routeOutput.includes('NO_ROUTE')) {
            throw new Error(`${dialerRole} "${dialer.name}" has no IPv6 route to ${address}, so IPv6 is not working on that server. Ask the hosting provider to enable IPv6 or switch the link to IPv4.`);
        }
    }

    /**
     * Inspect a UDP tunnel port in one SSH round-trip.
     * `flows` counts replied conntrack entries whose original destination is
     * this host on `port` (inbound flows only, so the node's own outgoing
     * tunnels to a remote port with the same number are not counted), or is
     * null when conntrack data is not available on the node.
     * @returns {Promise<{listening: boolean, flows: number|null}>}
     */
    async _checkUdpTunnel(node, port) {
        const none = { listening: false, flows: null };
        if (!node.ssh?.password && !node.ssh?.privateKey) return none;
        const safePort = parseInt(port, 10);
        if (!(safePort >= 1 && safePort <= 65535)) return none;

        const countFlows = `awk -v p=${safePort} -v locals="$LOCAL" '
            BEGIN { n = split(locals, a, "\\n"); for (i = 1; i <= n; i++) own[a[i]] = 1 }
            ($1 == "udp" || $3 == "udp") && !/UNREPLIED/ {
                dst = ""; dport = ""
                for (i = 1; i <= NF; i++) {
                    if (dst == "" && $i ~ /^dst=/) dst = substr($i, 5)
                    if (dport == "" && $i ~ /^dport=/) dport = substr($i, 7)
                }
                if (dport == p && (dst in own)) c++
            }
            END { print c + 0 }'`;

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();
            const result = await ssh.exec(`
                L=$(ss -ulnH '( sport = :${safePort} )' 2>/dev/null | wc -l)
                LOCAL=$(ip -o addr show 2>/dev/null | awk '{ split($4, a, "/"); print a[1] }')
                if [ -r /proc/net/nf_conntrack ]; then
                    F=$(${countFlows} /proc/net/nf_conntrack)
                elif CT=$(conntrack -L -p udp 2>/dev/null); then
                    F=$(printf '%s\\n' "$CT" | ${countFlows})
                else
                    F=-1
                fi
                echo "$L $F"
            `);
            const [listenCount, flowCount] = String(result.stdout || '').trim().split(/\s+/).map(v => parseInt(v, 10));
            return {
                listening: listenCount > 0,
                flows: Number.isInteger(flowCount) && flowCount >= 0 ? flowCount : null,
            };
        } catch {
            return none;
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Refuse to deploy a transport the node's Xray core cannot parse, instead of
     * shipping a config that makes Xray fail to start.
     * @param {Object} link
     * @param {Array<Object>} nodes - nodes on both ends of the link
     * @param {Map} [versionCache] - nodeId -> detected version, reused across links
     */
    async _assertTransportSupport(link, nodes, versionCache = new Map()) {
        if (!linkXrayRequirement(link)) return;

        const xrayVersionService = require('./xrayVersionService');
        for (const ref of nodes) {
            const node = ref?._id && ref.ssh !== undefined ? ref : await HyNode.findById(ref?._id || ref);
            if (!node) continue;
            const key = String(node._id);
            if (!versionCache.has(key)) {
                versionCache.set(key, await xrayVersionService.detectInstalledVersion(node));
            }
            const reason = this.linkVersionError(link, node, versionCache.get(key));
            if (reason) throw new Error(reason);
        }
    }

    /**
     * Why `version` of Xray on `node` cannot run `link`, or null if it can.
     * An unknown version only fails mKCP: other requirements are still
     * guarded by the sync-time `xray -test`.
     * @returns {string|null}
     */
    linkVersionError(link, node, version) {
        const need = linkXrayRequirement(link);
        if (!need) return null;
        const xrayVersionService = require('./xrayVersionService');
        const normalized = xrayVersionService.normalizeVersion(version || '');
        if (!normalized) {
            return isKcpTransport(link.tunnelTransport)
                ? `Cannot detect Xray version on ${node.name}; mKCP requires Xray >= ${MIN_KCP_XRAY_VERSION}`
                : null;
        }
        if (xrayVersionService.compareVersions(normalized, need.version) < 0) {
            return `${need.feature} requires Xray >= ${need.version}, ${node.name} runs ${normalized}`;
        }
        return null;
    }

    /**
     * Reject an mKCP tunnel port that a Hysteria node on the listener's IP
     * already serves or redirects (port hopping) at the NAT level.
     * @param {Object} listenNode - node with `ip`: bridge for forward, portal for reverse
     * @returns {Promise<string|null>}
     */
    async findKcpPortConflict(listenNode, port) {
        const safePort = parseInt(port, 10);
        if (!listenNode?.ip || !(safePort >= 1 && safePort <= 65535)) return null;
        const hysteriaNodes = await HyNode.find({
            ip: listenNode.ip,
            type: { $in: ['hysteria', null] },
        }).select('name port portRange portConfigs').lean();
        return findHysteriaUdpConflict(safePort, hysteriaNodes);
    }

    /**
     * Drop links the node's Xray core cannot run (linkVersionError) before
     * they reach its main config: one rejected config blocks every later sync
     * of the node. Uses the stored version (no SSH) so it stays cheap on every
     * sync. A forward chain is dropped whole, since its head carries outbounds
     * for every hop and a partial chain would route traffic into a dead end.
     * Dropped links are marked as errors so the operator sees the reason.
     * @param {Object} node - HyNode document
     * @param {{reverseLinks?: Array, forwardLinks?: Array, forwardHopLinks?: Array}} groups
     * @param {Object} [opts]
     * @param {string} [opts.version] - check against this version instead of the stored one
     * @param {boolean} [opts.dryRun] - do not mark dropped links as errors
     * @returns {Promise<{reverseLinks: Array, forwardLinks: Array, forwardHopLinks: Array}>}
     */
    async filterLinksForNodeXray(node, { reverseLinks = [], forwardLinks = [], forwardHopLinks = [] }, opts = {}) {
        const groups = { reverseLinks, forwardLinks, forwardHopLinks };
        const needsCheck = [...reverseLinks, ...forwardLinks, ...forwardHopLinks].some(l => linkXrayRequirement(l))
            || forwardLinks.some(isIpv6Link);
        if (!needsCheck) return groups;

        const stored = opts.version ? null : await HyNode.findById(node._id).select('xrayVersion').lean();
        const version = opts.version || stored?.xrayVersion || node.xrayVersion;
        const reasons = new Map();
        const check = (l) => {
            const reason = this.linkVersionError(l, node, version);
            if (reason) reasons.set(l, reason);
            return !reason;
        };
        // Forward outbounds dial the bridge address, so an IPv6 hop whose bridge
        // lost its address would make the whole portal config unusable.
        const checkHop = (l) => {
            const reason = isIpv6Link(l) && !l.bridgeNode?.ipv6
                ? `Bridge "${l.bridgeNode?.name || ''}" has no IPv6 address, but the link runs over IPv6`
                : null;
            if (reason) {
                reasons.set(l, reason);
                return false;
            }
            return check(l);
        };

        const kept = {
            reverseLinks: reverseLinks.filter(check),
            forwardHopLinks: forwardHopLinks.filter(check),
        };
        const chainReason = forwardLinks.map(l => (checkHop(l) ? null : reasons.get(l))).find(Boolean);
        kept.forwardLinks = chainReason ? [] : forwardLinks;
        if (chainReason) for (const l of forwardLinks) if (!reasons.has(l)) reasons.set(l, chainReason);
        if (reasons.size === 0) return groups;
        if (opts.dryRun) return kept;

        const byReason = new Map();
        for (const [l, reason] of reasons) {
            if (!byReason.has(reason)) byReason.set(reason, []);
            byReason.get(reason).push(l._id);
        }
        let modified = 0;
        for (const [reason, ids] of byReason) {
            logger.warn(`[Cascade] ${node.name}: skipped ${ids.length} link(s): ${reason}`);
            const result = await CascadeLink.updateMany(
                { _id: { $in: ids }, status: { $ne: 'error' } },
                { $set: { status: 'error', lastError: reason } }
            );
            modified += result.modifiedCount || 0;
        }
        if (modified > 0) await this._invalidateTopologyCache();

        return kept;
    }

    /**
     * Check for ESTABLISHED connections on the portal's tunnel port and read
     * their RTT in the same SSH round-trip.
     * @param {string[]} [peers] - known addresses of the bridge
     * @returns {Promise<{established: boolean, latencyMs: number|null, failure?: string}>}
     */
    async _checkTunnel(node, port, peers = []) {
        const down = { established: false, latencyMs: null };
        const safePort = parseInt(port, 10);
        if (!hasSsh(node) || !(safePort >= 1 && safePort <= 65535)) return down;

        const ssh = new NodeSSH(node);
        try {
            await ssh.connect();
            const result = await ssh.exec(`ss -tinH state established '( sport = :${safePort} )'`);
            return parseTunnelSockets(result.stdout, peers);
        } catch (err) {
            return { ...down, failure: `Tunnel check over SSH failed: ${err.message}` };
        } finally {
            ssh.disconnect();
        }
    }

    /**
     * Recalculate cascadeRole for all nodes based on their active links.
     */
    async _updateNodeRoles() {
        const links = await CascadeLink.find({ active: true }).lean();

        const portalSet = new Set(links.map(l => String(l.portalNode)));
        const bridgeSet = new Set(links.map(l => String(l.bridgeNode)));

        const allNodes = await HyNode.find({
            active: true,
            type: { $nin: ['virtual', 'cdn'] },
        }).select('_id cascadeRole').lean();

        const bulkOps = [];
        for (const node of allNodes) {
            const id = String(node._id);
            const isPortal = portalSet.has(id);
            const isBridge = bridgeSet.has(id);

            let role = 'standalone';
            if (isPortal && isBridge) role = 'relay';
            else if (isPortal) role = 'portal';
            else if (isBridge) role = 'bridge';

            if (node.cascadeRole !== role) {
                bulkOps.push({
                    updateOne: {
                        filter: { _id: node._id },
                        update: { $set: { cascadeRole: role } },
                    },
                });
            }
        }

        if (bulkOps.length > 0) {
            await HyNode.bulkWrite(bulkOps, { ordered: false });
        }
    }

    async _invalidateTopologyCache() {
        await cacheDel(TOPOLOGY_CACHE_KEY);
    }

    /**
     * Measure TCP handshake latency to host:port.
     * Returns latency in ms, or null on timeout/error.
     * @param {string} host
     * @param {number} port
     * @param {number} [timeoutMs=3000]
     * @returns {Promise<number|null>}
     */
    async _measureTcpLatency(host, port, timeoutMs = 3000) {
        return new Promise((resolve) => {
            const start  = Date.now();
            const socket = new net.Socket();
            socket.setTimeout(timeoutMs);

            socket.connect(port, host, function () {
                const latency = Date.now() - start;
                socket.destroy();
                resolve(latency);
            });

            socket.on('error', function () {
                socket.destroy();
                resolve(null);
            });

            socket.on('timeout', function () {
                socket.destroy();
                resolve(null);
            });
        });
    }
}

module.exports = new CascadeService();
