'use strict';

// Bridge operations without a network: tunnel latency, manual installation,
// stopping and restoring the old Xray, reachability, safe config upload.

const assert = require('assert');
const { EventEmitter } = require('events');
const Module = require('module');

process.env.PANEL_DOMAIN = process.env.PANEL_DOMAIN || 'panel.example.com';
process.env.ACME_EMAIL = process.env.ACME_EMAIL || 'admin@example.com';
process.env.ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'test-encryption-key-32-characters-long';
process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-32-characters-long';

// Every SSH session of the services goes through this fake.
const ssh = { commands: [], uploads: [], reply: () => ({}), connectError: null };
class FakeSSH {
    async connect() { if (ssh.connectError) throw new Error(ssh.connectError); }
    async exec(command) {
        ssh.commands.push(command);
        return { code: 0, stdout: '', stderr: '', ...ssh.reply(command) };
    }
    async uploadContent(content, path) { ssh.uploads.push(path); }
    disconnect() {}
}
function resetSsh(reply = () => ({})) {
    Object.assign(ssh, { commands: [], uploads: [], reply, connectError: null });
}

// The agent answers only on hosts listed here.
const openHosts = new Set();
const agentUrls = [];
const originalLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
    const from = String(parent?.filename || '').replace(/\\/g, '/');
    if (/\/nodeSSH$/.test(request) && from.includes('/src/')) return FakeSSH;
    if (from.endsWith('/src/services/syncService.js')) {
        if (request === 'axios') return async (options) => { agentUrls.push(options.url); return { status: 200, data: {} }; };
        if (request === 'net') {
            return {
                ...require('net'),
                connect: ({ host }) => {
                    const socket = new EventEmitter();
                    socket.setTimeout = () => {};
                    socket.destroy = () => {};
                    setImmediate(() => socket.emit(openHosts.has(host) ? 'connect' : 'error', new Error('refused')));
                    return socket;
                },
            };
        }
    }
    return originalLoad(request, parent, isMain);
};

const HyNode = require('../src/models/hyNodeModel');
const CascadeLink = require('../src/models/cascadeLinkModel');
const cascadeService = require('../src/services/cascadeService');
const syncService = require('../src/services/syncService');
const { parseTunnelSockets, isManualBridge, sanitizeManualBridgeInput } = require('../src/utils/cascadeTransport');
const { nodeReachability } = require('../src/utils/nodeReachability');

const query = value => {
    const q = { select: () => q, populate: () => q, lean: async () => value, then: (ok, fail) => Promise.resolve(value).then(ok, fail) };
    return q;
};
const SSH = { password: 'x' };
const portal = { _id: '64b0000000000000000000a1', name: 'portal', type: 'xray', active: true, ip: '45.10.20.30', ssh: SSH };
const bridge = { _id: '64b0000000000000000000a2', name: 'bridge', type: 'xray', active: true, ip: '91.200.10.20', ipv6: '2a01:4f8::2', ssh: SSH };
const link = (extra = {}) => ({
    _id: '64c000000000000000000001', name: 'l', mode: 'reverse', active: true, status: 'online',
    portalNode: portal._id, bridgeNode: bridge._id,
    tunnelUuid: '5783a3e7-e373-51cd-8642-c83782b807c5', tunnelPort: 10086, tunnelProtocol: 'vless',
    tunnelTransport: 'tcp', tunnelSecurity: 'none', ...extra,
});

async function latencyTests() {
    const line = (peer, rtt) => `0 0 [::ffff:45.10.20.30]:10086 ${peer}\n\t cubic wscale:7,7 rto:240${rtt ? ` rtt:${rtt}/1.5` : ''} minrtt:1\n`;
    const known = [bridge.ip, bridge.ipv6];
    assert.deepStrictEqual(parseTunnelSockets(line('[::ffff:91.200.10.20]:5000', '41.6') + line('10.0.0.9:77', '3'), known),
        { established: true, latencyMs: 42 }, 'the bridge is preferred over other peers');
    assert.deepStrictEqual(parseTunnelSockets(line('[2a01:4f8::2]:5000', '0.3'), known), { established: true, latencyMs: 1 });
    assert.deepStrictEqual(parseTunnelSockets(line('10.0.0.9:77', '12'), known), { established: true, latencyMs: 12 }, 'NAT');
    assert.deepStrictEqual(parseTunnelSockets(line('91.200.10.20:5000'), known), { established: true, latencyMs: null },
        'no RTT does not mark the tunnel down');
    assert.deepStrictEqual(parseTunnelSockets('', known), { established: false, latencyMs: null });

    resetSsh(() => ({ stdout: line('91.200.10.20:5000', '20') }));
    assert.deepStrictEqual(await cascadeService._probeLink(link(), portal, bridge), { healthy: true, latencyMs: 20 });
    assert.strictEqual(ssh.commands.length, 1, 'state and RTT come from one command');

    // A failed SSH to the portal: offline with a reason, and still checked later.
    resetSsh();
    ssh.connectError = 'timeout';
    const failed = await cascadeService._probeLink(link(), portal, bridge);
    assert.strictEqual(failed.healthy, false);
    assert.match(failed.failure, /SSH failed: timeout/);

    // Forward over IPv4: either side reaching the bridge is enough.
    const saved = { dial: cascadeService._dialFromNode, tcp: cascadeService._measureTcpLatency };
    try {
        const probe = async (dial, panelMs) => {
            cascadeService._dialFromNode = async () => dial;
            cascadeService._measureTcpLatency = async () => panelMs;
            const { healthy, latencyMs } = await cascadeService._probeLink(link({ mode: 'forward' }), portal, bridge);
            return [healthy, latencyMs];
        };
        const no = { reachable: false, latencyMs: null };
        assert.deepStrictEqual(await probe({ reachable: true, latencyMs: 30 }, 5), [true, 30]);
        assert.deepStrictEqual(await probe(no, 5), [true, null], 'the delay from the panel is not reported');
        assert.deepStrictEqual(await probe(no, null), [false, null]);
    } finally {
        cascadeService._dialFromNode = saved.dial;
        cascadeService._measureTcpLatency = saved.tcp;
    }
}

async function manualTests() {
    assert.strictEqual(isManualBridge(link(), bridge), false, 'links stored before the field existed');
    assert.strictEqual(isManualBridge(link({ manualBridge: true }), bridge), true);
    assert.strictEqual(isManualBridge(link({ manualBridge: true, mode: 'forward' }), bridge), false, 'a hop in the main config');
    assert.match(sanitizeManualBridgeInput({ manualBridge: 'yes' }).error, /boolean/);

    let stored = link({ manualBridge: true });
    const nodes = { [portal._id]: portal, [bridge._id]: bridge };
    CascadeLink.findById = () => query(stored);
    CascadeLink.find = () => query([]);
    CascadeLink.updateOne = async (_filter, update) => { Object.assign(stored, update.$set); };
    HyNode.findById = id => query(nodes[String(id)] || null);
    cascadeService._invalidateTopologyCache = async () => {};
    cascadeService.buildBridgeServiceConfig = async () => JSON.stringify({ port: stored.tunnelPort });

    assert.strictEqual(await cascadeService.manualConfigState(stored), 'not_issued');
    const issued = await cascadeService.issueManualBridgeConfig(stored._id);
    assert.match(issued.installScript, /^#!\/bin\/bash\n/);
    assert.ok(!issued.installScript.includes('\r'), 'the script runs on Linux');
    assert.ok(issued.installScript.includes(issued.config));
    const order = ['run -test', 'mv -f', 'systemctl enable xray-bridge'].map(s => issued.installScript.indexOf(s));
    assert.ok(order[0] > 0 && order[0] < order[1] && order[1] < order[2], 'the config is checked before it replaces the old one');
    assert.strictEqual(await cascadeService.manualConfigState(stored), 'current');
    stored.tunnelPort = 10099;
    assert.strictEqual(await cascadeService.manualConfigState(stored), 'outdated');

    stored = link({ manualBridge: true, mode: 'forward' });
    assert.strictEqual((await cascadeService.issueManualBridgeConfig(stored._id)).code, 409);
}

async function oldXrayTests() {
    let links = [link()];
    let cdn = null;
    let node = { ...bridge };
    const writes = [];
    CascadeLink.find = () => query(links);
    CascadeLink.countDocuments = async () => links.length;
    HyNode.findById = () => query(node);
    HyNode.findOne = filter => query(filter.type === 'cdn' ? cdn : (node.xrayStandby ? node : null));
    HyNode.updateOne = async (_filter, update) => { writes.push(update.$set); Object.assign(node, update.$set); };
    HyNode.findOneAndUpdate = async (_filter, update) => { Object.assign(node, update.$set); return node; };
    const stopped = () => ({ stdout: 'STOPPED\n' });

    const kept = async (setup, pattern) => {
        links = [link()]; cdn = null; node = { ...bridge };
        resetSsh(stopped);
        const tunnelUp = setup() !== false;
        const result = await cascadeService._standbyMainXray(node._id, tunnelUp);
        assert.strictEqual(result.disabled, false);
        assert.match(result.reason, pattern);
        assert.deepStrictEqual(ssh.commands, [], 'nothing is stopped');
    };
    await kept(() => false, /not confirmed/);
    await kept(() => { cdn = { name: 'cf' }; }, /CDN node "cf"/);
    await kept(() => { links.push(link({ portalNode: bridge._id })); }, /portal or a relay/);
    await kept(() => { links.push(link({ mode: 'forward' })); }, /Forward/);
    await kept(() => { node.xray = { front: { enabled: true } }; }, /Caddy/);

    links = [link()]; cdn = null; node = { ...bridge };
    resetSsh(stopped);
    assert.deepStrictEqual(await cascadeService._standbyMainXray(node._id, true), { node: 'bridge', disabled: true });
    assert.deepStrictEqual(writes, [{ xrayStandby: true }]);
    assert.ok(!ssh.commands.join('\n').includes('rm '), 'config.json stays');
    assert.strictEqual(await cascadeService._standbyMainXray(node._id, true), null, 'already stopped');

    // Sync leaves a stopped Xray alone.
    const report = {};
    syncService.checkXrayAgentHealth = async () => ({ online: true });
    resetSsh();
    assert.strictEqual(await syncService.updateXrayNodeConfig(node, { report }), true);
    assert.strictEqual(report.skipped, 'standby');
    assert.deepStrictEqual(ssh.uploads, []);

    // Restored with the last link only; a failed push is reported.
    const pushes = [];
    syncService.updateXrayNodeConfig = async (n) => { pushes.push(n.xrayStandby); return true; };
    assert.deepStrictEqual(await cascadeService._restoreMainXray(node._id, 'removed'), {});
    assert.deepStrictEqual(pushes, [], 'another link still uses the bridge');
    links = [];
    await cascadeService._restoreMainXray(node._id, 'removed');
    assert.deepStrictEqual(pushes, [false]);
    node.xrayStandby = true;
    syncService.updateXrayNodeConfig = async () => { throw new Error('ssh timeout'); };
    assert.match((await cascadeService._restoreMainXray(node._id)).warning, /ssh timeout/);
    assert.strictEqual(node.xrayStandby, false, 'the next sync starts Xray');
}

async function uploadTests() {
    const session = new FakeSSH();
    resetSsh();
    assert.strictEqual(await syncService.uploadXrayConfig(session, portal, '{}'), null);
    assert.match(ssh.commands.at(-1), /systemctl enable xray/);

    resetSsh(command => (/enable/.test(command) ? { code: 1, stderr: 'masked' } : {}));
    assert.strictEqual(await syncService.uploadXrayConfig(session, portal, '{}'), null, 'autostart never fails a push');

    resetSsh();
    await syncService.uploadXrayConfig(session, { ...portal, os: 'freebsd', osFamily: 'freebsd' }, '{}');

    resetSsh(command => (/run -test/.test(command) ? { code: 23, stdout: 'bad rule' } : {}));
    assert.match(await syncService.uploadXrayConfig(session, portal, '{}'), /bad rule/);
    assert.match(ssh.commands.at(-1), /mv -f \S+\.prev /, 'the previous config is back');
}

async function reachabilityTests() {
    const live = new Set([bridge._id]);
    assert.strictEqual(nodeReachability({ ...bridge, status: 'online' }, live), 'direct');
    assert.strictEqual(nodeReachability({ ...bridge, status: 'offline', agentStatus: 'online' }, live), 'direct');
    assert.strictEqual(nodeReachability({ ...bridge, status: 'offline' }, live), 'cascade');
    assert.strictEqual(nodeReachability({ ...portal, status: 'error' }, live), 'none');
    assert.strictEqual(nodeReachability({ _id: 'c', type: 'cdn', status: 'offline' }, live), null);

    // The family is chosen before the request, so /restart is sent once.
    const node = { ...bridge, xray: { agentToken: 't', agentPort: 62080 } };
    openHosts.add(bridge.ipv6);
    await syncService._agentRequest(node, 'POST', '/restart');
    await syncService._agentRequest(node, 'POST', '/restart');
    assert.deepStrictEqual(agentUrls, Array(2).fill('https://[2a01:4f8::2]:62080/restart'));
    agentUrls.length = 0;
    await syncService._agentRequest({ ...node, _id: 'v4', ipv6: '' }, 'GET', '/info');
    assert.deepStrictEqual(agentUrls, ['https://91.200.10.20:62080/info']);
}

latencyTests()
    .then(manualTests)
    .then(uploadTests)
    .then(oldXrayTests)
    .then(reachabilityTests)
    .then(() => {
        console.log('cascade bridge ops tests passed');
        process.exit(0);
    })
    .catch((err) => {
        console.error(err);
        process.exit(1);
    });
