/**
 * How the panel reaches a node over SSH: by its main address (`direct`), by its
 * IPv6 address (`ipv6`) or through another node (`jump`, one hop only).
 * Every SSH client in the panel connects through connect().
 */

const mongoose = require('mongoose');
const { Client } = require('ssh2');
const cryptoService = require('./cryptoService');
const { isServerlessNode } = require('../utils/nodeTypes');

const SSH_ROUTES = ['direct', 'ipv6', 'jump'];
const ADMINISTRATIVELY_PROHIBITED = 1;

// Loaded on first use: the SSH services are required before the models in scripts.
const getHyNode = () => require('../models/hyNodeModel');

const routeOf = node => node?.ssh?.route || 'direct';
const hasCredentials = node => !!(node?.ssh?.password || node?.ssh?.privateKey);

/** Time allowed for the whole connection: a jump needs two handshakes. */
function connectTimeout(node, baseMs) {
    return routeOf(node) === 'jump' ? baseMs * 2 : baseMs;
}

async function ipv6Of(node) {
    // Partial projections do not carry the address, and nodes on one server share
    // SSH settings while only one of them may have the address filled in.
    const ipv6 = node.ipv6
        || (await getHyNode().findOne({ ip: node.ip, ipv6: { $nin: ['', null] } }).select('ipv6').lean())?.ipv6;
    if (!ipv6) throw new Error(`SSH over IPv6: node "${node.name}" has no IPv6 address`);
    return ipv6;
}

/** Why `jump` cannot forward SSH to a node at `ip`, or null. */
function jumpProblem(jump, ip) {
    if (!jump) return 'the jump node no longer exists';
    if (isServerlessNode(jump) || !jump.ip) return `node "${jump.name}" has no server`;
    if (String(jump.ip) === String(ip)) return `node "${jump.name}" is on the same server`;
    if (!hasCredentials(jump)) return `node "${jump.name}" has no SSH credentials`;
    if (routeOf(jump) === 'jump') return `node "${jump.name}" is itself reached through another node`;
    return null;
}

/** Open a TCP channel to the node's SSH port through its jump node. */
async function openJump(node, config, state) {
    const jump = await getHyNode().findById(node.ssh.jumpNode).select('name type ip ipv6 ssh').lean();
    const problem = jumpProblem(jump, node.ip);
    if (problem) throw new Error(`SSH through another node: ${problem}`);
    const host = routeOf(jump) === 'ipv6' ? await ipv6Of(jump) : jump.ip;
    if (state.aborted) return null;

    return new Promise((resolve, reject) => {
        const client = new Client();
        state.jump = client;
        const fail = (err) => {
            client.end();
            reject(new Error(`SSH through "${jump.name}": ${err.message}`));
        };
        client.on('error', fail);
        client.on('close', () => reject(new Error(`SSH through "${jump.name}": connection closed`)));
        client.on('ready', () => {
            client.forwardOut('127.0.0.1', 0, node.ip, config.port, (err, channel) => {
                if (!err) return resolve(channel);
                fail(err.reason === ADMINISTRATIVELY_PROHIBITED
                    ? new Error('port forwarding is forbidden, set "AllowTcpForwarding yes" in sshd_config on that server')
                    : new Error(`cannot reach ${node.ip}:${config.port} from that server (${err.message})`));
            });
        });
        client.connect({
            host,
            port: jump.ssh.port || 22,
            username: jump.ssh.username || 'root',
            readyTimeout: config.readyTimeout,
            keepaliveInterval: config.keepaliveInterval || 15000,
            keepaliveCountMax: config.keepaliveCountMax || 4,
            ...(jump.ssh.privateKey
                ? { privateKey: cryptoService.decryptPrivateKey(jump.ssh.privateKey) }
                : { password: cryptoService.decryptSafe(jump.ssh.password) }),
        });
    });
}

/**
 * Drop-in replacement for `client.connect(config)` that honours the node's SSH
 * route. Failures arrive as the client's `error` event; a direct connection may
 * also throw synchronously, as ssh2 does.
 * @param {Client} client - ssh2 client with its handlers attached
 * @param {Object} node
 * @param {Object} config - ssh2 config for a direct connection
 */
function connect(client, node, config) {
    const route = routeOf(node);
    if (route === 'direct') {
        client.connect(config);
        return;
    }

    const state = { aborted: false, jump: null };
    const closeJump = () => { if (state.jump) state.jump.end(); };
    // The caller may give up before the target connection even starts.
    for (const method of ['end', 'destroy']) {
        const original = client[method];
        client[method] = function abortable(...args) {
            state.aborted = true;
            const result = original.apply(this, args);
            closeJump();
            return result;
        };
    }
    client.on('close', closeJump);
    client.on('error', closeJump);

    (async () => {
        const target = route === 'ipv6'
            ? { ...config, host: await ipv6Of(node) }
            : { ...config, sock: await openJump(node, config, state) };
        if (state.aborted) return closeJump();
        client.connect(target);
    })().catch((err) => {
        if (!state.aborted) client.emit('error', err);
    });
}

/**
 * Validate `ssh.route` / `ssh.jumpNode` from untrusted input.
 * @param {Object} input - ssh object of the request
 * @param {Object} node - resulting node: `_id` (absent on create), `ip`, `ipv6`
 * @returns {Promise<{ fields: Object, error: string|null }>} no fields when the
 *          input does not mention the route: the stored one stays
 */
async function resolveRouteInput(input, node) {
    if (!input || (input.route === undefined && input.jumpNode === undefined)) return { fields: {}, error: null };
    const fail = error => ({ fields: {}, error });
    const route = input.route === undefined ? 'jump' : input.route;
    if (!SSH_ROUTES.includes(route)) return fail(`ssh.route must be one of: ${SSH_ROUTES.join(', ')}`);
    if (route === 'ipv6' && !node.ipv6) return fail('ssh.route "ipv6" needs an IPv6 address on the node');
    if (route !== 'jump') return { fields: { route, jumpNode: null }, error: null };

    const jumpId = String(input.jumpNode || '');
    if (!/^[0-9a-f]{24}$/i.test(jumpId)) return fail('ssh.jumpNode must be a node ID');
    const HyNode = getHyNode();
    const jump = await HyNode.findById(jumpId).select('name type ip ssh').lean();
    const problem = jumpProblem(jump, node.ip);
    if (problem) return fail(`ssh.jumpNode: ${problem}`);
    // Nodes on one server share SSH settings, so any of them being a jump counts.
    const dependents = await jumpDependents(node);
    if (dependents.length) return fail(`This server is already used to reach: ${dependents.join(', ')}. Only one hop is supported`);
    return { fields: { route, jumpNode: new mongoose.Types.ObjectId(jumpId) }, error: null };
}

/**
 * Put the SSH route into a node update. An ssh object that carries only the
 * route keeps the credentials; a full one keeps the stored route when it does
 * not mention it.
 * @param {Object} updates - $set of the update, mutated
 * @param {Object|undefined} input - ssh object of the request
 * @param {Object} existing - stored node
 * @returns {Promise<string|null>} validation error
 */
async function applyRouteUpdate(updates, input, existing) {
    const next = {
        _id: existing._id,
        ip: updates.ip !== undefined ? updates.ip : existing.ip,
        ipv6: updates.ipv6 !== undefined ? updates.ipv6 : existing.ipv6,
    };
    const { fields, error } = await resolveRouteInput(input, next);
    if (error) return error;
    const route = fields.route || routeOf(existing);
    if (route === 'ipv6' && !next.ipv6) return 'The node is reached over IPv6: change its SSH route before removing the IPv6 address';
    if (!input) return null;

    const routeOnly = Object.keys(input).every(key => key === 'route' || key === 'jumpNode');
    if (routeOnly) {
        delete updates.ssh;
        for (const [key, value] of Object.entries(fields)) updates[`ssh.${key}`] = value;
    } else {
        updates.ssh = { ...updates.ssh, route, jumpNode: fields.route ? fields.jumpNode : (existing.ssh?.jumpNode || null) };
    }
    return null;
}

/**
 * Names of nodes reached through `node`, or through any node on its server.
 * @param {Object} node - `_id` and/or `ip`
 * @param {Object} [opts]
 * @param {boolean} [opts.sameServer] - false counts only this node id
 */
async function jumpDependents(node, { sameServer = true } = {}) {
    const HyNode = getHyNode();
    const ids = node._id ? [node._id] : [];
    if (sameServer && node.ip) ids.push(...await HyNode.distinct('_id', { ip: node.ip }));
    if (ids.length === 0) return [];
    const found = await HyNode.find({ 'ssh.route': 'jump', 'ssh.jumpNode': { $in: ids } }).select('name').lean();
    return found.map(n => n.name);
}

/** Error text when `nodeId` cannot be deleted or lose its server, or null. */
async function jumpUsageError(nodeId) {
    const names = await jumpDependents({ _id: nodeId }, { sameServer: false });
    return names.length ? `Node is used for SSH access to: ${names.join(', ')}. Change their SSH route first` : null;
}

module.exports = {
    SSH_ROUTES,
    routeOf,
    connectTimeout,
    connect,
    resolveRouteInput,
    applyRouteUpdate,
    jumpDependents,
    jumpUsageError,
};
