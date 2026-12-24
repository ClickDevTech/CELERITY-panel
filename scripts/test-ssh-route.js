'use strict';

// SSH routes without a network: direct, over IPv6 and through another node.

const assert = require('assert');
const { EventEmitter } = require('events');
const Module = require('module');

const clients = [];
class FakeClient extends EventEmitter {
    constructor() {
        super();
        this.ended = false;
        this._sock = { writable: true };
        clients.push(this);
    }
    connect(config) { this.config = config; }
    forwardOut(_srcHost, _srcPort, host, port, cb) { this.forward = { host, port, cb }; }
    end() {
        if (this.ended) return;
        this.ended = true;
        this._sock.writable = false;
        setImmediate(() => this.emit('close'));
    }
}

const quietLogger = { debug() {}, info() {}, warn() {}, error() {} };
const originalLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
    if (/[\\/]src[\\/]services[\\/](sshPoolService|sshRoute)\.js$/.test(String(parent?.filename || ''))) {
        if (request === 'ssh2') return { Client: FakeClient };
        if (request === '../utils/logger') return quietLogger;
        if (request === './cryptoService') return { decryptSafe: v => v, decryptPrivateKey: v => v };
    }
    return originalLoad(request, parent, isMain);
};

const HyNode = require('../src/models/hyNodeModel');
const sshRoute = require('../src/services/sshRoute');
const pool = require('../src/services/sshPoolService');
pool.settingsLoaded = true;
pool.config.maxRetries = 1;

const id = n => String(n).padStart(24, '0');
const ssh = extra => ({ port: 22, username: 'root', password: 'secret', privateKey: '', ...extra });
const nodes = [
    { _id: id(1), name: 'portal', type: 'xray', ip: '45.10.20.30', ssh: ssh({ port: 2222 }) },
    { _id: id(2), name: 'exit', type: 'xray', ip: '91.200.10.20', ipv6: '2a01:4f8::2', ssh: ssh() },
    { _id: id(3), name: 'chained', type: 'xray', ip: '91.200.10.30', ssh: ssh({ route: 'jump', jumpNode: id(1) }) },
    { _id: id(4), name: 'same-server', type: 'hysteria', ip: '91.200.10.20', ssh: ssh() },
    { _id: id(5), name: 'no-ssh', type: 'xray', ip: '91.200.10.50', ssh: {} },
    { _id: id(6), name: 'cdn', type: 'cdn' },
];
const byId = n => nodes.find(x => x._id === String(n)) || null;
const query = value => ({ select() { return this; }, lean: async () => value });
HyNode.findById = n => query(byId(n));
HyNode.findOne = filter => query(nodes.find(n => n.ip === filter.ip && n.ipv6) || null);
HyNode.distinct = async (_field, { ip }) => nodes.filter(n => n.ip === ip).map(n => n._id);
HyNode.find = filter => query(nodes.filter(n => n.ssh?.route === 'jump'
    && filter['ssh.jumpNode'].$in.map(String).includes(String(n.ssh.jumpNode))));

const settle = () => new Promise(resolve => setTimeout(resolve, 20));
const last = () => clients[clients.length - 1];

async function connectionTests() {
    // Old documents have no route.
    const direct = pool.getConnection(byId(id(2)));
    assert.strictEqual(last().config.host, '91.200.10.20');
    last().emit('ready');
    await direct;

    // The route is part of the endpoint.
    const v6Node = { ...byId(id(2)), ssh: ssh({ route: 'ipv6' }) };
    const overV6 = pool.getConnection(v6Node);
    await settle();
    assert.strictEqual(last().config.host, '2a01:4f8::2', 'a route change opens a new connection');
    last().emit('ready');
    await overV6;

    // A sibling on the same server may be the one that stores the address.
    const sibling = pool.getConnection({ ...byId(id(4)), ssh: ssh({ route: 'ipv6' }) });
    await settle();
    assert.strictEqual(last().config.host, '2a01:4f8::2');
    last().emit('ready');
    await sibling;

    // Three jumps at once fill all direct slots and still finish.
    pool.closeAll();
    const before = clients.length;
    const jumps = [11, 12, 13].map(n => pool.getConnection({
        _id: id(n), name: `n${n}`, ip: `91.200.11.${n}`, ssh: ssh({ route: 'jump', jumpNode: id(1) }),
    }));
    await settle();
    const hops = clients.slice(before).filter(c => c.config);
    assert.strictEqual(hops.length, 3);
    for (const hop of hops) {
        assert.deepStrictEqual([hop.config.host, hop.config.port], ['45.10.20.30', 2222]);
        hop.emit('ready');
        hop.forward.cb(null, { channel: hop.forward.host });
    }
    await settle();
    const targets = clients.slice(before).filter(c => c.config?.sock);
    assert.deepStrictEqual(targets.map(c => c.config.sock.channel).sort(), ['91.200.11.11', '91.200.11.12', '91.200.11.13']);
    targets.forEach(c => c.emit('ready'));
    await Promise.all(jumps);
    pool.closeAll();
    await settle();
    assert.ok(hops.every(c => c.ended), 'closing a connection closes its jump');

    // Refused forwarding names the setting.
    const target = new FakeClient();
    const failure = new Promise(resolve => target.on('error', resolve));
    sshRoute.connect(target, byId(id(3)), { port: 22, readyTimeout: 1000 });
    await settle();
    last().emit('ready');
    last().forward.cb(Object.assign(new Error('open failed'), { reason: 1 }));
    assert.match((await failure).message, /"portal".*AllowTcpForwarding yes/);

    // Giving up early must not open the target connection later.
    const abandoned = new FakeClient();
    sshRoute.connect(abandoned, byId(id(3)), { port: 22, readyTimeout: 1000 });
    abandoned.end();
    await settle();
    assert.strictEqual(abandoned.config, undefined);
}

async function validationTests() {
    const exit = byId(id(2));
    const problem = async (input, node = exit) => (await sshRoute.resolveRouteInput(input, node)).error;
    assert.deepStrictEqual(await sshRoute.resolveRouteInput({ password: 'x' }, exit), { fields: {}, error: null });
    assert.match(await problem({ route: 'vpn' }), /must be one of/);
    assert.match(await problem({ route: 'ipv6' }, { ip: '1.1.1.1' }), /needs an IPv6/);
    assert.match(await problem({ route: 'jump', jumpNode: { $ne: '' } }), /node ID/);
    assert.match(await problem({ route: 'jump', jumpNode: id(9) }), /no longer exists/);
    assert.match(await problem({ route: 'jump', jumpNode: id(2) }), /same server/);
    assert.match(await problem({ route: 'jump', jumpNode: id(4) }), /same server/, 'compared by address too');
    assert.match(await problem({ route: 'jump', jumpNode: id(3) }), /itself reached/);
    assert.match(await problem({ route: 'jump', jumpNode: id(5) }), /no SSH credentials/);
    assert.match(await problem({ route: 'jump', jumpNode: id(6) }), /no server/);
    assert.match(await problem({ route: 'jump', jumpNode: id(2) }, byId(id(1))), /already used to reach: chained/, 'no cycles');
    assert.strictEqual(await problem({ route: 'jump', jumpNode: id(1) }), null);

    // Saving without the field keeps the route; route-only input keeps credentials.
    const stored = { ...exit, ssh: ssh({ route: 'ipv6' }) };
    let updates = { ssh: { password: 'new' } };
    assert.strictEqual(await sshRoute.applyRouteUpdate(updates, { password: 'new' }, stored), null);
    assert.strictEqual(updates.ssh.route, 'ipv6');
    updates = { name: 'x' };
    assert.strictEqual(await sshRoute.applyRouteUpdate(updates, undefined, stored), null);
    assert.deepStrictEqual(updates, { name: 'x' });
    updates = { ssh: { route: 'direct' } };
    assert.strictEqual(await sshRoute.applyRouteUpdate(updates, { route: 'direct' }, stored), null);
    assert.deepStrictEqual(updates, { 'ssh.route': 'direct', 'ssh.jumpNode': null }, 'never a parent next to its field');
    assert.match(await sshRoute.applyRouteUpdate({ ipv6: '' }, undefined, stored), /before removing the IPv6/);

    assert.match(await sshRoute.jumpUsageError(id(1)), /chained/);
    assert.strictEqual(await sshRoute.jumpUsageError(id(2)), null);
}

connectionTests()
    .then(validationTests)
    .then(() => {
        console.log('ssh route tests passed');
        process.exit(0);
    })
    .catch((err) => {
        console.error(err);
        process.exit(1);
    });
