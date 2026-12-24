/**
 * API for managing Hysteria + Xray nodes
 */

const express = require('express');
const net = require('net');
const router = express.Router();
const HyNode = require('../models/hyNodeModel');
const HyUser = require('../models/hyUserModel');
const ServerGroup = require('../models/serverGroupModel');
const cryptoService = require('../services/cryptoService');
const logger = require('../utils/logger');
const { requireScope } = require('../middleware/auth');
const { invalidateNodesCache, normalizeSubscriptionVariants } = require('../utils/helpers');
const nodeSetup = require('../services/nodeSetup');
const syncService = require('../services/syncService');
const { isServerlessNode, checkCascadeMembership } = require('../utils/nodeTypes');
const { normalizeVirtualObservatory } = require('../utils/virtualObservatory');
const nodeSetupLock = require('../utils/nodeSetupLock');
const { normalizeIpv6Input } = require('../utils/netAddress');
const { nodeReachability } = require('../utils/nodeReachability');
const { tunnelRuleError } = require('../services/nodeConfigFields');
const sshRoute = require('../services/sshRoute');
const rateLimit = require('express-rate-limit');

// Loaded on first use: it starts the SSH pool.
function getCascadeService() {
    return require('../services/cascadeService');
}
const {
    mergeCdnConfig,
    normalizeCdnConfig,
    validateCdnOrigin,
    checkCdnDependents,
} = require('../utils/cdnConfig');
const { validateXrayXhttp } = require('../utils/xhttpOptions');
const {
    FRONT_HIDDEN_SELECT,
    frontUpdatePaths,
    applyFrontPatch,
    validateAcme,
    captureFrontRollbackState,
} = require('../services/edgeFront/frontConfig');
const vlessEncryption = require('../utils/vlessEncryption');

const { redactNode } = vlessEncryption;

function hasSshCredentials(node) {
    return !!(node?.ssh?.password || node?.ssh?.privateKey);
}

function runtimeErrorMessage(result, fallback) {
    return result?.error || result?.reason || fallback;
}

function normalizeXrayListens(xray) {
    if (!xray || typeof xray !== 'object') return null;

    if (xray.listen !== undefined) {
        xray.listen = String(xray.listen || '').trim() || '0.0.0.0';
        if (!net.isIP(xray.listen)) return 'xray.listen must be a valid IPv4 or IPv6 address';
    }
    if (Array.isArray(xray.extraInbounds)) {
        for (let i = 0; i < xray.extraInbounds.length; i++) {
            const inbound = xray.extraInbounds[i];
            if (!inbound || typeof inbound !== 'object') continue;
            inbound.listen = String(inbound.listen || '').trim() || '0.0.0.0';
            if (!net.isIP(inbound.listen)) {
                return `xray.extraInbounds[${i}].listen must be a valid IPv4 or IPv6 address`;
            }
        }
    }
    return null;
}

async function disableNodeRuntime(node) {
    if (isServerlessNode(node)) {
        return { success: true, attempted: false, reason: 'serverless node' };
    }

    if (!hasSshCredentials(node)) {
        return { success: false, attempted: false, reason: 'SSH credentials not configured' };
    }

    try {
        return await nodeSetup.stopNodeRuntime(node);
    } catch (error) {
        return { success: false, attempted: true, error: error.message };
    }
}

async function startNodeRuntime(node) {
    if (isServerlessNode(node)) {
        return { success: true, attempted: false, reason: 'serverless node' };
    }

    if (node.type === 'xray' && node.xray?.agentToken) {
        const synced = await syncService.updateNodeConfig(node);
        return synced
            ? { success: true, attempted: true, service: 'xray', via: 'agent-sync' }
            : { success: false, attempted: true, service: 'xray', via: 'agent-sync', error: 'Node startup could not be confirmed' };
    }

    // Stopped on purpose while the node is a cascade bridge.
    if (node.xrayStandby) return { success: true, attempted: false, reason: 'main Xray is stopped on a cascade bridge' };

    if (!hasSshCredentials(node)) {
        return { success: false, attempted: false, reason: 'SSH credentials not configured' };
    }

    return nodeSetup.startNodeRuntime(node);
}

async function setNodeActive(req, res, active) {
    try {
        const node = await HyNode.findById(req.params.id);
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }

        if (!active) {
            // Disabling an origin removes it from every subscription. CDN fronts
            // built on it leave subscriptions with it and keep their edges;
            // they come back when the origin is enabled again. A pure
            // deactivation passes the dependent check — only a shape change
            // (type, transport, security) is still refused.
            if (node.type === 'xray') {
                const dependentError = await checkCdnDependents(
                    req.params.id,
                    { type: node.type, name: node.name, active: false, xray: node.xray },
                    HyNode
                );
                if (dependentError) return res.status(409).json({ error: dependentError });
            }

            const runtime = await disableNodeRuntime(node);
            const disabledNode = await HyNode.findByIdAndUpdate(
                req.params.id,
                { $set: { active: false, status: 'offline', onlineUsers: 0 } },
                { new: true }
            );
            syncService.maybePushCdnOrigins(node, disabledNode);

            await invalidateNodesCache();

            const warning = runtime.success === false
                ? runtimeErrorMessage(runtime, 'Runtime stop failed')
                : undefined;

            if (warning) {
                logger.warn(`[Nodes API] Disabled node ${node.name}, runtime stop warning: ${warning}`);
            } else {
                logger.info(`[Nodes API] Disabled node ${node.name}`);
            }

            return res.json({
                success: true,
                node: redactNode(disabledNode),
                runtime,
                ...(warning ? { warning } : {}),
            });
        }

        let runtime;
        try {
            runtime = await startNodeRuntime(node);
        } catch (error) {
            runtime = { success: false, attempted: true, error: error.message };
        }

        if (!runtime.success) {
            const errorMessage = runtimeErrorMessage(runtime, 'Node startup could not be confirmed');
            const failedNode = await HyNode.findByIdAndUpdate(
                req.params.id,
                {
                    $set: {
                        active: false,
                        status: 'offline',
                        onlineUsers: 0,
                        lastError: errorMessage,
                    },
                },
                { new: true }
            );

            await invalidateNodesCache();

            logger.warn(`[Nodes API] Enable node ${node.name} failed: ${errorMessage}`);
            return res.status(500).json({
                error: errorMessage,
                node: redactNode(failedNode),
                runtime,
            });
        }

        const enabledNode = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $set: { active: true, status: isServerlessNode(node) || node.xrayStandby ? node.status : 'online', lastError: '' } },
            { new: true }
        );
        syncService.maybePushCdnOrigins(node, enabledNode);

        await invalidateNodesCache();

        logger.info(`[Nodes API] Enabled node ${node.name}`);

        res.json({ success: true, node: redactNode(enabledNode), runtime });
    } catch (error) {
        logger.error(`[Nodes API] ${active ? 'Enable' : 'Disable'} node error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
}

/**
 * GET /nodes - List all nodes
 */
router.get('/', requireScope('nodes:read'), async (req, res) => {
    try {
        const { active, group, status } = req.query;
        
        const filter = {};
        if (active !== undefined) filter.active = active === 'true';
        if (group) filter.groups = group;
        if (status) filter.status = status;
        
        const nodes = await HyNode.find(filter)
            .populate('groups', 'name color')
            .sort({ name: 1 });
        
        const liveBridges = await getCascadeService().liveBridgeIds();
        res.json(nodes.map(node => ({ ...redactNode(node), reachability: nodeReachability(node, liveBridges) })));
    } catch (error) {
        logger.error(`[Nodes API] List error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * GET /nodes/check-ip - Check which protocol nodes exist for a given IP address.
 * Used by the UI to show a sibling-node hint when adding a node.
 * Returns { nodes: [{ type, name, _id, hasSsh }] } — credentials reduced to a flag.
 */
router.get('/check-ip', requireScope('nodes:read'), async (req, res) => {
    try {
        const ip = (req.query.ip || '').trim();
        if (!ip) return res.json({ nodes: [] });
        const found = await HyNode.find({ ip }).select('type name _id ssh.password ssh.privateKey').lean();
        const nodes = found.map(({ _id, type, name, ssh }) => ({
            _id, type, name, hasSsh: !!(ssh?.password || ssh?.privateKey),
        }));
        res.json({ nodes });
    } catch (error) {
        logger.error(`[Nodes API] check-ip error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * GET /nodes/:id - Get a node
 */
router.get('/:id', requireScope('nodes:read'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id).populate('groups', 'name color');
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        // Count users on this node
        const userCount = await HyUser.countDocuments({
            nodes: node._id,
            enabled: true,
            isProbe: { $ne: true }
        });
        
        res.json({
            ...redactNode(node),
            reachability: nodeReachability(node, await getCascadeService().liveBridgeIds()),
            userCount,
        });
    } catch (error) {
        logger.error(`[Nodes API] Get node error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/enable - Enable node in subscriptions
 */
router.post('/:id/enable', requireScope('nodes:write'), (req, res) => setNodeActive(req, res, true));

/**
 * POST /nodes/:id/disable - Disable node from subscriptions without stopping the service
 */
router.post('/:id/disable', requireScope('nodes:write'), (req, res) => setNodeActive(req, res, false));

/**
 * POST /nodes - Create a node
 */
router.post('/', requireScope('nodes:write'), async (req, res) => {
    try {
        const {
            name, ip, domain, sni, port, portRange, subscriptionVariants, statsPort,
            groups, ssh, paths, settings, rankingCoefficient,
            type, xray, virtual, cdn, cascadeRole, country, comment,
            hopInterval, acme, masquerade, bandwidth,
            ignoreClientBandwidth, speedTest, disableUDP,
            udpIdleTimeout, sniff, quic, resolver, acl,
            aclRules, useTlsFiles,
        } = req.body;
        
        if (!name) {
            return res.status(400).json({ error: 'name is required' });
        }

        if (type && !['hysteria', 'xray', 'virtual', 'cdn'].includes(type)) {
            return res.status(400).json({ error: 'type must be hysteria, xray, virtual, or cdn' });
        }

        const nodeType = type || 'hysteria';

        if (!isServerlessNode(nodeType) && !ip) {
            return res.status(400).json({ error: 'ip is required for hysteria and xray nodes' });
        }
        const ipv6Input = normalizeIpv6Input(isServerlessNode(nodeType) ? '' : req.body.ipv6);
        if (ipv6Input.error) return res.status(400).json({ error: ipv6Input.error });
        // The front takes over the public port, so the stored one can differ.
        const frontNode = { port: parseInt(port, 10) || 443, domain, ip };
        if (nodeType === 'xray' && xray) {
            const listenError = normalizeXrayListens(xray);
            if (listenError) return res.status(400).json({ error: listenError });
            const xhttpError = validateXrayXhttp(xray);
            if (xhttpError) return res.status(400).json({ error: xhttpError });
            const frontError = applyFrontPatch(xray, frontNode, null)
                || validateAcme(xray, frontNode);
            if (frontError) return res.status(400).json({ error: frontError });
            vlessEncryption.takeRegenerateIds(xray);
            const encryptionError = await vlessEncryption.applyVlessEncryptionToXray(xray, null);
            if (encryptionError) return res.status(400).json({ error: encryptionError });
        }

        // Validate virtual-specific fields up-front (pre('validate') hook is
        // skipped on findOneAndUpdate but still runs on .save(); keeping the
        // explicit check here gives callers a clear 400 instead of a generic
        // ValidationError 500).
        let virtualObservatory = null;
        if (nodeType === 'virtual') {
            const v = virtual || {};
            const selectMode = v.selectMode === 'group' ? 'group' : 'manual';
            if (selectMode === 'group' && !v.sourceGroup) {
                return res.status(400).json({ error: 'Virtual node (group): sourceGroup required' });
            }
            if (selectMode === 'manual' && (!Array.isArray(v.sources) || v.sources.length === 0)) {
                return res.status(400).json({ error: 'Virtual node (manual): at least one source required' });
            }
            virtualObservatory = normalizeVirtualObservatory(v.observatory);
            if (virtualObservatory.error) return res.status(400).json({ error: virtualObservatory.error });
        }
        let normalizedCdn = null;
        if (nodeType === 'cdn') {
            const normalized = normalizeCdnConfig(cdn);
            if (normalized.error) return res.status(400).json({ error: normalized.error });
            const originCheck = await validateCdnOrigin(normalized.value, HyNode);
            if (originCheck.error) return res.status(400).json({ error: originCheck.error });
            normalizedCdn = normalized.value;
        }

        // Ensure no duplicate node for the same IP + protocol type
        // (skipped for virtual: it has no IP and the partial unique index excludes it).
        if (!isServerlessNode(nodeType)) {
            const existing = await HyNode.findOne({ ip, type: nodeType });
            if (existing) {
                return res.status(409).json({ error: `A ${nodeType} node with this IP already exists` });
            }
        }

        const labelConflict = await HyNode.findLabelConflict(name, req.body.flag);
        if (labelConflict) {
            return res.status(409).json({ error: 'A node with this name and flag already exists — subscription tags must be unique' });
        }

        const statsSecret = cryptoService.generateNodeSecret();

        // Resolve SSH: use caller-provided credentials, or inherit from sibling node on the same IP.
        // Virtual nodes never need SSH — emit empty (still encrypted) shell.
        let resolvedSsh;
        const rawSsh = ssh || {};
        if (isServerlessNode(nodeType)) {
            resolvedSsh = cryptoService.encryptSshCredentials({});
        } else if (rawSsh.password || rawSsh.privateKey) {
            resolvedSsh = cryptoService.encryptSshCredentials(rawSsh);
        } else {
            const sibling = await HyNode.findOne({ ip, type: { $ne: nodeType } }).select('ssh').lean();
            resolvedSsh = sibling?.ssh || cryptoService.encryptSshCredentials({});
        }
        if (!isServerlessNode(nodeType)) {
            const routeInput = await sshRoute.resolveRouteInput(ssh, { ip, ipv6: ipv6Input.value });
            if (routeInput.error) return res.status(400).json({ error: routeInput.error });
            resolvedSsh = { ...resolvedSsh, ...routeInput.fields };
        }
        const tunnelError = tunnelRuleError(nodeType, aclRules);
        if (tunnelError) return res.status(400).json({ error: tunnelError });

        const nodeData = {
            name,
            ip: isServerlessNode(nodeType) ? null : ip,
            ipv6: ipv6Input.value,
            type: nodeType,
            domain: isServerlessNode(nodeType) ? '' : (domain || ''),
            sni: isServerlessNode(nodeType) ? '' : (sni || ''),
            port: frontNode.port,
            portRange: portRange || '20000-50000',
            subscriptionVariants: normalizeSubscriptionVariants(subscriptionVariants),
            statsPort: statsPort || 9999,
            statsSecret,
            groups: groups || [],
            ssh: resolvedSsh,
            paths: paths || {},
            settings: settings || {},
            rankingCoefficient: rankingCoefficient || 1.0,
            cascadeRole: isServerlessNode(nodeType) ? 'standalone' : (cascadeRole || 'standalone'),
            country: country || '',
            comment: typeof comment === 'string' ? comment.trim().slice(0, 500) : '',
            initScript: req.body.initScript || '',
            active: true,
            status: 'offline',
        };

        if (nodeType === 'xray' && xray) {
            nodeData.xray = xray;
        }

        if (nodeType === 'virtual') {
            const v = virtual || {};
            nodeData.virtual = {
                selectMode: v.selectMode === 'group' ? 'group' : 'manual',
                sources: Array.isArray(v.sources) ? v.sources : [],
                sourceGroup: v.sourceGroup || null,
                strategy: ['random', 'roundRobin', 'leastPing', 'leastLoad'].includes(v.strategy)
                    ? v.strategy
                    : 'leastLoad',
                fallbackToFirst: v.fallbackToFirst !== false,
                tolerance: Number.isFinite(v.tolerance)
                    ? Math.min(Math.max(v.tolerance, 0), 5000)
                    : 50,
                idleTimeout: (v.idleTimeout || '').trim(),
                interruptExistConnections: v.interruptExistConnections !== false,
                observatory: virtualObservatory.value,
            };
        }
        if (nodeType === 'cdn') nodeData.cdn = normalizedCdn;

        // Hysteria 2 advanced configuration fields
        const hy2Fields = { hopInterval, acme, masquerade, bandwidth, ignoreClientBandwidth, speedTest, disableUDP, udpIdleTimeout, sniff, quic, resolver, acl, aclRules, useTlsFiles };
        for (const [key, value] of Object.entries(hy2Fields)) {
            if (value !== undefined) nodeData[key] = value;
        }

        const node = new HyNode(nodeData);
        await node.save();
        syncService.maybePushCdnOrigins(null, node);

        await invalidateNodesCache();

        logger.info(`[Nodes API] Created ${nodeType} node ${name} (${isServerlessNode(nodeType) ? 'serverless' : ip})`);

        res.status(201).json(redactNode(node));
    } catch (error) {
        logger.error(`[Nodes API] Create node error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * PUT /nodes/:id - Update a node
 */
router.put('/:id', requireScope('nodes:write'), async (req, res) => {
    try {
        const allowedUpdates = [
            'name', 'ip', 'domain', 'sni', 'port', 'portRange', 'subscriptionVariants', 'statsPort',
            'groups', 'ssh', 'paths', 'settings', 'active', 'rankingCoefficient',
            'type', 'xray', 'virtual', 'cdn', 'cascadeRole', 'country', 'comment',
            'hopInterval', 'acme', 'masquerade', 'bandwidth',
            'ignoreClientBandwidth', 'speedTest', 'disableUDP',
            'udpIdleTimeout', 'sniff', 'quic', 'resolver', 'acl',
            'aclRules', 'useTlsFiles', 'initScript',
        ];

        const updates = {};
        for (const key of allowedUpdates) {
            if (req.body[key] !== undefined) {
                if (key === 'ssh') {
                    updates[key] = cryptoService.encryptSshCredentials(req.body[key]);
                } else if (key === 'comment') {
                    updates[key] = typeof req.body[key] === 'string'
                        ? req.body[key].trim().slice(0, 500)
                        : '';
                } else if (key === 'subscriptionVariants') {
                    updates[key] = normalizeSubscriptionVariants(req.body[key]);
                } else {
                    updates[key] = req.body[key];
                }
            }
        }
        const xrayPatch = updates.xray;
        if (xrayPatch) {
            const listenError = normalizeXrayListens(xrayPatch);
            if (listenError) return res.status(400).json({ error: listenError });
        }

        // findByIdAndUpdate bypasses pre('validate') hooks even with runValidators,
        // so enforce type-specific invariants explicitly here. We need the existing
        // doc to know the resulting type when only one of {type,virtual} is sent.
        // The pending rollback baseline is hidden; the decoy page is not loaded
        // because the front is written by dot-paths that never include it.
        const existing = await HyNode.findById(req.params.id)
            .select(FRONT_HIDDEN_SELECT)
            .lean();
        if (!existing) {
            return res.status(404).json({ error: 'Node not found' });
        }
        // Renames only — pre-existing duplicates stay editable (see panel route).
        if (updates.name !== undefined
            && String(updates.name).trim() !== String(existing.name || '').trim()) {
            const labelConflict = await HyNode.findLabelConflict(updates.name, existing.flag, req.params.id);
            if (labelConflict) {
                return res.status(409).json({ error: 'A node with this name and flag already exists — subscription tags must be unique' });
            }
        }
        // Xray goes in as dot-paths so a partial body keeps the secrets it did
        // not send (realityPrivateKey, realityPublicKey, manualKey) instead of
        // having them wiped by a whole-subdocument $set.
        const nextXray = xrayPatch ? { ...(existing.xray || {}), ...xrayPatch } : existing.xray;
        if (xrayPatch) {
            const regenerateIds = vlessEncryption.takeRegenerateIds(xrayPatch);
            delete nextXray.vlessEncryptionRegenerate;
            const encryptionError = await vlessEncryption.applyVlessEncryptionToXray(
                nextXray,
                existing.xray,
                regenerateIds
            ) || vlessEncryption.versionError(nextXray, existing.xrayVersion, existing.name);
            if (encryptionError) return res.status(400).json({ error: encryptionError });
            // Main-inbound keys live on nextXray; extras were settled in place.
            for (const key of vlessEncryption.FIELDS) xrayPatch[key] = nextXray[key];
            delete updates.xray;
            for (const [key, value] of Object.entries(xrayPatch)) {
                // front is owned by the xray branch below: it merges the
                // provisioning state and the decoy page the caller cannot send.
                if (key === 'front') continue;
                updates[`xray.${key}`] = value;
            }
        }

        const nextType = updates.type || existing.type;
        const nextVirtual = updates.virtual !== undefined ? updates.virtual : existing.virtual;
        const nextCdn = mergeCdnConfig(existing.cdn, updates.cdn);
        const nextIp = updates.ip !== undefined ? updates.ip : existing.ip;

        const cascadeError = await checkCascadeMembership(existing, nextType);
        if (cascadeError) return res.status(409).json({ error: cascadeError });
        const tunnelError = tunnelRuleError(nextType, updates.aclRules, existing.outbounds);
        if (tunnelError) return res.status(400).json({ error: tunnelError });
        if (isServerlessNode(nextType) && !isServerlessNode(existing)) {
            const jumpError = await sshRoute.jumpUsageError(req.params.id);
            if (jumpError) return res.status(409).json({ error: jumpError });
        }

        let ipv6Changed = false;
        if (req.body.ipv6 !== undefined || isServerlessNode(nextType)) {
            const ipv6Input = normalizeIpv6Input(isServerlessNode(nextType) ? '' : req.body.ipv6);
            if (ipv6Input.error) return res.status(400).json({ error: ipv6Input.error });
            if (ipv6Input.value !== (existing.ipv6 || '')) {
                const ipv6Error = await getCascadeService().ipv6ChangeError(req.params.id, ipv6Input.value);
                if (ipv6Error) return res.status(409).json({ error: ipv6Error });
                updates.ipv6 = ipv6Input.value;
                ipv6Changed = true;
            }
        }
        if (!isServerlessNode(nextType)) {
            const routeError = await sshRoute.applyRouteUpdate(updates, req.body.ssh, existing);
            if (routeError) return res.status(400).json({ error: routeError });
        }

        if (nextType === 'virtual') {
            const v = nextVirtual || {};
            if (v.selectMode === 'group' && !v.sourceGroup) {
                return res.status(400).json({ error: 'Virtual node (group): sourceGroup required' });
            }
            if (v.selectMode !== 'group' && (!Array.isArray(v.sources) || v.sources.length === 0)) {
                return res.status(400).json({ error: 'Virtual node (manual): at least one source required' });
            }
            if (updates.virtual && typeof updates.virtual === 'object') {
                const observatory = normalizeVirtualObservatory(updates.virtual.observatory);
                if (observatory.error) return res.status(400).json({ error: observatory.error });
                updates.virtual = { ...updates.virtual, observatory: observatory.value };
            }
            // Virtual nodes carry no IP — clear any leftover from a prior type.
            updates.ip = null;
            updates.domain = '';
            updates.sni = '';
            updates.ssh = cryptoService.encryptSshCredentials({});
            updates.cascadeRole = 'standalone';
        } else if (nextType === 'cdn') {
            const normalized = normalizeCdnConfig(nextCdn);
            if (normalized.error) return res.status(400).json({ error: normalized.error });
            const originCheck = await validateCdnOrigin(normalized.value, HyNode, {
                selfId: req.params.id,
                currentOriginId: existing.type === 'cdn' ? existing.cdn?.originNode : null,
            });
            if (originCheck.error) return res.status(400).json({ error: originCheck.error });
            updates.cdn = normalized.value;
            updates.ip = null;
            updates.domain = '';
            updates.sni = '';
            updates.ssh = cryptoService.encryptSshCredentials({});
            updates.cascadeRole = 'standalone';
        } else if (!nextIp) {
            return res.status(400).json({ error: `Node type ${nextType} requires ip` });
        } else if (nextType === 'xray') {
            const xhttpError = validateXrayXhttp(nextXray);
            if (xhttpError) return res.status(400).json({ error: xhttpError });
            const frontRuntimeTouched = !!xrayPatch
                || updates.domain !== undefined
                || updates.ip !== undefined
                || updates.port !== undefined;
            if (frontRuntimeTouched
                && (nextXray?.front?.enabled || existing.xray?.front?.enabled)) {
                const frontNode = {
                    port: updates.port !== undefined ? parseInt(updates.port, 10) : existing.port,
                    domain: updates.domain !== undefined ? updates.domain : existing.domain,
                    ip: nextIp,
                };
                const frontError = applyFrontPatch(
                    nextXray,
                    frontNode,
                    existing.xray?.front,
                    captureFrontRollbackState(existing)
                );
                if (frontError) return res.status(400).json({ error: frontError });
                // Persist the pending state and everything the layout rewrites,
                // even when a partial patch changed only TLS/path/domain.
                updates.port = frontNode.port;
                for (const key of ['listen', 'security', 'extraInbounds']) {
                    if (nextXray[key] !== undefined) updates[`xray.${key}`] = nextXray[key];
                }
                Object.assign(updates, frontUpdatePaths(nextXray.front));
            }
            if (frontRuntimeTouched) {
                const acmeError = validateAcme(nextXray, {
                    port: updates.port !== undefined ? parseInt(updates.port, 10) : existing.port,
                    domain: updates.domain !== undefined ? updates.domain : existing.domain,
                    ip: nextIp,
                });
                if (acmeError) return res.status(400).json({ error: acmeError });
            }
        }

        // Only an Xray node can be a CDN origin, and only a type or inbound
        // change can break the fronts. Deactivation is allowed: the fronts
        // stay stored and drop out of subscriptions until the origin is back.
        const originTouched = updates.type !== undefined
            || xrayPatch !== undefined
            || updates.active !== undefined;
        if (existing.type === 'xray' && originTouched) {
            const dependentError = await checkCdnDependents(
                req.params.id,
                {
                    type: nextType,
                    name: existing.name,
                    active: updates.active !== undefined ? updates.active : existing.active !== false,
                    xray: nextXray,
                },
                HyNode
            );
            if (dependentError) return res.status(409).json({ error: dependentError });
        }

        const node = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $set: updates },
            { new: true, runValidators: true }
        ).populate('groups', 'name color');

        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }

        // Sync SSH credentials to the sibling node on the same host (if SSH was
        // updated). Matched on the pre-update IP and skipped when the node moved
        // to another one: the credentials belong to the old host, and nodes
        // already sitting on the new IP have their own.
        const ipUnchanged = String(existing.ip || '') === String(node.ip || '');
        const sshChanged = updates.ssh || updates['ssh.route'] !== undefined;
        if (sshChanged && existing.ip && ipUnchanged) {
            await HyNode.updateMany(
                { ip: existing.ip, _id: { $ne: node._id } },
                { $set: { ssh: node.ssh } }
            );
        }

        // Auto-push config to the node if any config-affecting field changed.
        syncService.schedulePush(node._id, updates);
        syncService.maybePushCdnOrigins(existing, node);
        if (ipv6Changed && updates.ipv6) {
            getCascadeService().redeployIpv6LinksInBackground(node._id);
        }

        // Invalidate cache
        await invalidateNodesCache();
        
        logger.info(`[Nodes API] Updated node ${node.name}`);
        
        res.json(redactNode(node));
    } catch (error) {
        logger.error(`[Nodes API] Update error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * DELETE /nodes/:id - Delete a node
 */
router.delete('/:id', requireScope('nodes:write'), async (req, res) => {
    try {
        const dependentCdn = await HyNode.findOne({
            type: 'cdn',
            'cdn.originNode': req.params.id,
        }).select('name').lean();
        if (dependentCdn) {
            return res.status(409).json({
                error: `Node is used as the origin by CDN node "${dependentCdn.name}"`,
            });
        }
        const jumpError = await sshRoute.jumpUsageError(req.params.id);
        if (jumpError) return res.status(409).json({ error: jumpError });
        const node = await HyNode.findByIdAndDelete(req.params.id);
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        // Remove the node from users' node lists
        await HyUser.updateMany(
            { nodes: node._id },
            { $pull: { nodes: node._id } }
        );
        syncService.maybePushCdnOrigins(node, null);
        
        // Invalidate cache
        await invalidateNodesCache();
        
        logger.info(`[Nodes API] Deleted node ${node.name}`);
        
        res.json({ success: true, message: 'Нода удалена' });
    } catch (error) {
        logger.error(`[Nodes API] Delete error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * GET /nodes/:id/status - Get node status
 */
router.get('/:id/status', requireScope('nodes:read'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id).select('name type status agentStatus lastError onlineUsers lastSync traffic');
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        res.json({
            name: node.name,
            status: node.status,
            reachability: nodeReachability(node, await getCascadeService().liveBridgeIds()),
            lastError: node.lastError,
            onlineUsers: node.onlineUsers,
            lastSync: node.lastSync,
            // Average load since the previous stats-collection poll (cron */5 * * * *,
            // see syncService.collectXrayTrafficStats/_collectHysteriaTrafficStats).
            // Not instantaneous — cheap byproduct of traffic accounting that's
            // already happening, not a live SSH probe.
            load: {
                txMbps: node.traffic?.txMbps || 0,
                rxMbps: node.traffic?.rxMbps || 0,
                updatedAt: node.traffic?.speedUpdatedAt || null,
            },
        });
    } catch (error) {
        logger.error(`[Nodes API] Get status error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/reset-status - Reset node status to online
 */
router.post('/:id/reset-status', requireScope('nodes:write'), async (req, res) => {
    try {
        const node = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $set: { status: 'online', lastError: '', healthFailures: 0 } },
            { new: true }
        );
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        await invalidateNodesCache();
        
        logger.info(`[Nodes API] Node ${node.name} status reset to online`);
        
        res.json({ success: true, message: 'Статус сброшен', node });
    } catch (error) {
        logger.error(`[Nodes API] Status reset error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

const sshCheckLimiter = rateLimit({ windowMs: 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false });
const SSH_CHECK_TIMEOUT_MS = 45000;

/**
 * POST /nodes/:id/check-ssh - Connect the way a deploy does, by the saved
 * credentials and SSH route
 */
router.post('/:id/check-ssh', requireScope('nodes:write'), sshCheckLimiter, async (req, res) => {
    let timer;
    try {
        const node = await HyNode.findById(req.params.id);
        if (!node) return res.status(404).json({ error: 'Node not found' });
        if (isServerlessNode(node)) return res.status(400).json({ error: 'This node type has no remote server' });
        if (!hasSshCredentials(node)) return res.status(400).json({ error: 'SSH credentials not configured' });

        const startedAt = Date.now();
        const attempt = (async () => {
            const conn = await nodeSetup.connectSSH(node);
            try {
                return await nodeSetup.execSSH(conn, 'id -u');
            } finally {
                conn.end();
            }
        })();
        const result = await Promise.race([
            attempt,
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error('SSH check timed out')), SSH_CHECK_TIMEOUT_MS);
            }),
        ]);
        if (!result.success) return res.json({ success: false, route: sshRoute.routeOf(node), error: result.error });
        res.json({ success: true, route: sshRoute.routeOf(node), durationMs: Date.now() - startedAt });
    } catch (error) {
        logger.warn(`[Nodes API] SSH check failed: ${error.message}`);
        res.json({ success: false, error: error.message });
    } finally {
        clearTimeout(timer);
    }
});

/**
 * GET /nodes/:id/agent-info - Fetch live info from CC Agent (version, users, uptime)
 */
router.get('/:id/agent-info', requireScope('nodes:read'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        if (!node) return res.status(404).json({ error: 'Node not found' });
        if (node.type !== 'xray') return res.status(400).json({ error: 'Not an Xray node' });

        const syncService = require('../services/syncService');
        const response = await syncService._agentRequest(node, 'GET', '/info');
        res.json(response.data);
    } catch (error) {
        logger.error(`[Nodes API] agent-info error: ${error.message}`);
        res.status(502).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/sync - Force sync a single node
 */
router.post('/:id/sync', requireScope('nodes:write'), async (req, res) => {
    try {
        // Checked before the status write: a serverless node has nothing to sync,
        // and updateNodeConfig would no-op and leave it stuck in `syncing`.
        const existing = await HyNode.findById(req.params.id).select('type').lean();
        if (!existing) {
            return res.status(404).json({ error: 'Node not found' });
        }
        if (isServerlessNode(existing)) {
            return res.status(400).json({ error: 'This node type has no remote server to sync' });
        }

        const node = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $set: { status: 'syncing' } },
            { new: true }
        );
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        await invalidateNodesCache();
        
        const syncService = require('../services/syncService');
        syncService.updateNodeConfig(node).catch(err => {
            logger.error(`[Nodes API] Sync error for ${node.name}: ${err.message}`);
        });
        
        logger.info(`[Nodes API] Started sync for node ${node.name}`);
        
        res.json({ success: true, message: 'Синхронизация запущена' });
    } catch (error) {
        logger.error(`[Nodes API] Start sync error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * GET /nodes/:id/users - Users on the node
 */
router.get('/:id/users', requireScope('nodes:read'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        const users = await HyUser.find({
            nodes: node._id,
            enabled: true,
            isProbe: { $ne: true }
        }).select('userId username traffic');
        
        res.json(users);
    } catch (error) {
        logger.error(`[Nodes API] Get users error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/groups - Add node to groups
 */
router.post('/:id/groups', requireScope('nodes:write'), async (req, res) => {
    try {
        const { groups } = req.body;
        
        if (!Array.isArray(groups)) {
            return res.status(400).json({ error: 'groups должен быть массивом' });
        }

        const existing = await HyNode.findById(req.params.id).select('type active groups cdn').lean();
        if (!existing) {
            return res.status(404).json({ error: 'Node not found' });
        }
        
        const node = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $addToSet: { groups: { $each: groups } } },
            { new: true }
        ).populate('groups', 'name color');
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        syncService.maybePushCdnOrigins(existing, node);
        
        // Invalidate cache
        await invalidateNodesCache();
        
        logger.info(`[Nodes API] Added groups for node ${node.name}`);
        res.json(redactNode(node));
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * DELETE /nodes/:id/groups/:groupId - Remove node from a group
 */
router.delete('/:id/groups/:groupId', requireScope('nodes:write'), async (req, res) => {
    try {
        const existing = await HyNode.findById(req.params.id).select('type active groups cdn').lean();
        if (!existing) {
            return res.status(404).json({ error: 'Node not found' });
        }

        const node = await HyNode.findByIdAndUpdate(
            req.params.id,
            { $pull: { groups: req.params.groupId } },
            { new: true }
        ).populate('groups', 'name color');
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        syncService.maybePushCdnOrigins(existing, node);
        
        // Invalidate cache
        await invalidateNodesCache();
        
        logger.info(`[Nodes API] Removed group ${req.params.groupId} from node ${node.name}`);
        res.json(redactNode(node));
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * GET /nodes/:id/config - Get the node's current config
 */
router.get('/:id/config', requireScope('nodes:read'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        if (isServerlessNode(node)) {
            return res.status(400).json({ error: 'This node type has no server config' });
        }
        
        // Generate config with HTTP authorization
        const configGenerator = require('../services/configGenerator');
        const config = require('../../config');
        
        const baseUrl = process.env.BASE_URL || `http://localhost:${config.PORT}`;
        const authUrl = `${baseUrl}/api/auth`;
        
        const configContent = configGenerator.generateNodeConfig(node, authUrl);
        
        res.type('text/yaml').send(configContent);
    } catch (error) {
        logger.error(`[Nodes API] Config generation error: ${error.message}`);
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/setup-port-hopping - Configure port hopping on the node
 */
router.post('/:id/setup-port-hopping', requireScope('nodes:write'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        if (isServerlessNode(node)) {
            return res.status(400).json({ error: 'This node type has no remote server to configure' });
        }
        
        const syncService = require('../services/syncService');
        const success = await syncService.setupPortHopping(node);
        
        if (success) {
            res.json({ success: true, message: 'Port hopping настроен' });
        } else {
            res.status(500).json({ error: 'Не удалось настроить port hopping' });
        }
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/update-config - Update config on the node via SSH
 */
router.post('/:id/update-config', requireScope('nodes:write'), async (req, res) => {
    try {
        const node = await HyNode.findById(req.params.id);
        
        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }
        if (isServerlessNode(node)) {
            return res.status(400).json({ error: 'This node type has no remote server to update' });
        }
        
        const syncService = require('../services/syncService');
        const success = await syncService.updateNodeConfig(node);
        
        if (success) {
            res.json({ success: true, message: 'Конфиг обновлён' });
        } else {
            res.status(500).json({ error: 'Не удалось обновить конфиг' });
        }
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

/**
 * POST /nodes/:id/setup - Auto-setup node via SSH
 *
 * Installs Hysteria, generates certs, configures port hopping, opens firewall ports
 * and starts the service — same as the one-click setup in the web panel.
 *
 * This is a long-running operation (30s–2min). The response is returned only after
 * all steps complete. Set your HTTP client timeout accordingly (e.g. 3–5 minutes).
 *
 * Body (all optional, all default to true):
 *   installHysteria  {boolean}  Install/update Hysteria binary
 *   setupPortHopping {boolean}  Configure iptables NAT rules for port range
 *   restartService   {boolean}  Enable and restart hysteria-server systemd unit
 *
 * Returns:
 *   200 { success: true,  logs: string[] }
 *   500 { success: false, error: string, logs: string[] }
 */
router.post('/:id/setup', requireScope('nodes:write'), async (req, res) => {
    let lockKey = null;
    try {
        const node = await HyNode.findById(req.params.id);

        if (!node) {
            return res.status(404).json({ error: 'Node not found' });
        }

        if (!node.ssh?.password && !node.ssh?.privateKey) {
            return res.status(400).json({ error: 'SSH credentials not configured for this node' });
        }

        const {
            installHysteria  = true,
            setupPortHopping = true,
            restartService   = true,
        } = req.body || {};

        if (isServerlessNode(node)) {
            return res.status(400).json({ success: false, error: 'This node type has no remote server to set up' });
        }

        // Locked by the canonical id: the one in the URL may differ in case.
        lockKey = String(node._id);
        if (!nodeSetupLock.acquire(lockKey, 'Node setup')) {
            const holder = nodeSetupLock.holder(lockKey);
            lockKey = null;
            return res.status(409).json({
                success: false,
                error: `Node is busy: ${holder} is running`,
            });
        }

        logger.info(`[Nodes API] Auto-setup started for ${node.name} (${node.ip}) via API`);

        const nodeSetup = require('../services/nodeSetup');

        let result;
        if (node.type === 'xray') {
            result = await nodeSetup.setupXrayNode(node, { restartService });
        } else {
            result = await nodeSetup.setupNode(node, {
                installHysteria,
                setupPortHopping,
                restartService,
            });
        }

        if (result.success) {
            const updateFields = { status: 'online', lastSync: new Date(), lastError: '', healthFailures: 0 };
            if (node.type !== 'xray') updateFields.useTlsFiles = result.useTlsFiles;
            await HyNode.findByIdAndUpdate(req.params.id, { $set: updateFields });
            await invalidateNodesCache();
            logger.info(`[Nodes API] Auto-setup completed for ${node.name} (${node.type})`);
            res.json({ success: true, logs: result.logs });
        } else {
            await HyNode.findByIdAndUpdate(req.params.id, {
                $set: { status: 'error', lastError: result.error, healthFailures: 0 },
            });
            logger.warn(`[Nodes API] Auto-setup failed for ${node.name}: ${result.error}`);
            res.status(500).json({ success: false, error: result.error, logs: result.logs });
        }
    } catch (error) {
        logger.error(`[Nodes API] Setup error: ${error.message}`);
        res.status(500).json({ error: error.message });
    } finally {
        if (lockKey) nodeSetupLock.release(lockKey);
    }
});

module.exports = router;
