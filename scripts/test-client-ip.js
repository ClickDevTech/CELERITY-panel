/**
 * Client IP resolution, end to end.
 *
 * Every deployment scenario boots the real index.js in a child process and is
 * attacked over HTTP. Only MongoDB, Redis, cron and Greenlock are replaced, so
 * middleware order, limiters, sessions and WebSocket upgrades are the real ones.
 */

const http = require('http');
const path = require('path');
const assert = require('assert');
const { fork } = require('child_process');

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const PASSWORD = 'correct horse';
const TOTP_USERS = ['totp-panel', 'totp-race', 'totp-reset', 'totp-success'];
const KEYS = {
    stats: { plain: 'ck_stats', scopes: ['stats:read'], allowedIPs: [] },
    users: { plain: 'ck_users', scopes: ['users:read'], allowedIPs: [] },
    bound: { plain: 'ck_bound', scopes: ['stats:read'], allowedIPs: ['198.51.100.10', '2001:DB8:0:0::1'] },
};

const BASE_ENV = {
    PANEL_DOMAIN: 'panel.example.com',
    ACME_EMAIL: 'test@example.com',
    ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef',
    SESSION_SECRET: 'test-session-secret',
    LOG_LEVEL: 'warn',
    NODE_ENV: 'production',
    PORT: '0',
    // Present but empty, so a developer's .env cannot leak into a scenario.
    USE_CADDY: '',
    TRUST_PROXY: '',
    PANEL_IP_WHITELIST: '',
    SESSION_COOKIE_SECURE: '',
};

// ─── Child: the real panel on top of in-memory storage ───────────────────────

function runPanel() {
    const crypto = require('crypto');
    const bcrypt = require('bcryptjs');
    const mongoose = require('mongoose');

    const updates = [];
    const fixtures = {};

    mongoose.set('autoIndex', false);
    mongoose.set('autoCreate', false);
    mongoose.set('bufferCommands', false);
    mongoose.connect = async () => {};
    mongoose.connection.collection = () => ({
        dropIndex: async () => { throw new Error('no such index'); },
        indexes: async () => [],
    });
    mongoose.Query.prototype.exec = async function exec() {
        const filter = this.getFilter();
        if (/update/i.test(this.op)) {
            updates.push({ model: this.model.modelName, update: this.getUpdate() });
            return this.op === 'findOneAndUpdate' ? null : { modifiedCount: 0, matchedCount: 0 };
        }
        if (this.op === 'countDocuments') return this.model.modelName === 'Admin' ? 1 : 0;
        const rows = fixtures[this.model.modelName]?.(filter) || [];
        const docs = this.mongooseOptions().lean ? rows : rows.map(row => this.model.hydrate(row));
        return this.op === 'findOne' ? docs[0] || null : docs;
    };

    require('node-cron').schedule = () => ({ stop() {} });

    const cache = require('../src/services/cacheService');
    const store = new Map();
    cache.connect = async () => {
        cache.redis = {
            get: async key => store.get(key) ?? null,
            set: async (key, value) => { store.set(key, value); return 'OK'; },
            del: async key => store.delete(key),
            expire: async () => 1,
        };
    };

    const cryptoService = require('../src/services/cryptoService');
    const passwordHash = bcrypt.hashSync(PASSWORD, 4);
    const secretEncrypted = cryptoService.encrypt(SECRET);
    const id = () => new mongoose.Types.ObjectId();
    const node = {
        _id: id(), name: 'Node', type: 'hysteria', active: true, status: 'online',
        ip: '192.0.2.50', domain: 'node.example.com', port: 443, groups: [],
    };

    fixtures.Settings = () => [{ _id: 'settings', probes: { enabled: true }, accessLogs: { enabled: true }, deployment: { completed: true } }];
    fixtures.Admin = ({ username }) => [{
        _id: id(), username, passwordHash,
        twoFactor: TOTP_USERS.includes(username)
            ? { enabled: true, secretEncrypted }
            : { enabled: false },
    }];
    fixtures.ApiKey = ({ keyHash }) => Object.values(KEYS)
        .map(key => ({
            _id: id(), name: key.plain, keyPrefix: key.plain, scopes: key.scopes,
            allowedIPs: key.allowedIPs, active: true, rateLimit: 1000,
            keyHash: crypto.createHash('sha256').update(key.plain).digest('hex'),
        }))
        .filter(key => key.keyHash === keyHash);
    fixtures.HyNode = () => [node];
    fixtures.HyUser = (filter) => (JSON.stringify(filter).includes('subtoken')
        ? [{ _id: id(), userId: 'alice', username: 'Alice', enabled: true, subscriptionToken: 'subtoken', nodes: [node], groups: [], password: 'x' }]
        : []);

    const Probe = require('../src/models/probeModel');
    const enroll = require('../src/services/probes/enrollService');
    Probe.findByToken = async () => ({ _id: id(), egressIp: '' });
    enroll.enroll = async (_token, info) => {
        updates.push({ model: 'Enroll', update: info });
        return { token: 't', probe: { _id: id(), name: 'p' } };
    };
    enroll.ensureProbeUser = async () => ({ subscriptionToken: 'subtoken' });
    enroll.syncProbeUserNodes = async () => {};
    require('../src/services/probes/manifestService').buildManifest = async () => ({ ok: true });

    // Hub mode records the domain in greenlock.d; keep the working tree clean.
    const fs = require('fs');
    for (const name of ['writeFileSync', 'mkdirSync']) {
        const original = fs[name];
        fs[name] = (target, ...args) => (String(target).includes('greenlock.d') ? undefined : original(target, ...args));
    }

    // Hub mode terminates TLS itself; plain HTTP is enough to check addressing.
    const greenlockPath = require.resolve('@root/greenlock-express');
    require.cache[greenlockPath] = {
        id: greenlockPath, filename: greenlockPath, loaded: true,
        exports: {
            init: () => ({
                ready: cb => cb({
                    httpServer: () => ({ listen() {}, close(done) { done(); } }),
                    httpsServer: (_opts, app) => http.createServer(app),
                }),
            }),
        },
    };

    const listen = http.Server.prototype.listen;
    http.Server.prototype.listen = function patched(_port, cb) {
        return listen.call(this, 0, () => {
            cb?.();
            process.send({ port: this.address().port });
        });
    };

    process.on('message', (msg) => {
        if (msg === 'updates') process.send({ updates: updates.splice(0) });
    });
    process.on('disconnect', () => process.exit(0));

    require('../index.js');
}

// ─── Parent: scenarios ───────────────────────────────────────────────────────

const failures = [];
let passed = 0;

async function check(name, fn) {
    try {
        await fn();
        passed++;
    } catch (err) {
        failures.push(name);
        console.error(`  FAIL ${name}\n       ${String(err.message).split('\n')[0]}`);
    }
}

function spawnPanel(env) {
    const child = fork(__filename, ['--panel'], {
        cwd: path.join(__dirname, '..'),
        env: { ...process.env, ...BASE_ENV, ...env },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    });
    child.output = '';
    child.stdout.on('data', (d) => { child.output += d; });
    child.stderr.on('data', (d) => { child.output += d; });
    return child;
}

async function withPanel(title, env, run) {
    console.log(title);
    const child = spawnPanel(env);
    try {
        const port = await new Promise((resolve, reject) => {
            child.once('message', msg => resolve(msg.port));
            child.once('exit', code => reject(new Error(`panel exited with ${code}\n${child.output}`)));
            setTimeout(() => reject(new Error(`panel start timeout\n${child.output}`)), 30000).unref();
        });
        await run(new Client(port, child));
    } finally {
        child.kill();
    }
}

class Client {
    constructor(port, child) {
        this.port = port;
        this.child = child;
    }

    request(target, { xff, proto = 'https', from = '127.0.0.1', method, body, cookie, key, bearer, headers = {}, ws } = {}) {
        const h = { host: 'panel.example.com', 'accept-language': 'en', ...headers };
        if (xff) h['x-forwarded-for'] = xff;
        if (proto) h['x-forwarded-proto'] = proto;
        if (cookie) h.cookie = cookie;
        if (key) h['x-api-key'] = key;
        if (bearer) h.authorization = `Bearer ${bearer}`;
        if (ws) {
            Object.assign(h, {
                connection: 'Upgrade', upgrade: 'websocket',
                'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==',
            });
        }
        const payload = body ? JSON.stringify(body) : null;
        if (payload) h['content-type'] = 'application/json';

        return new Promise((resolve, reject) => {
            const req = http.request({
                host: '127.0.0.1', port: this.port, path: target, localAddress: from, agent: false,
                method: method || (payload ? 'POST' : 'GET'), headers: h,
            }, (res) => {
                let text = '';
                res.setEncoding('utf8');
                res.on('data', (d) => { text += d; });
                res.on('end', () => resolve({
                    status: res.statusCode, text, headers: res.headers,
                    cookie: (res.headers['set-cookie'] || []).find(c => c.startsWith('connect.sid'))?.split(';')[0],
                }));
            });
            req.on('upgrade', (res, socket) => { socket.destroy(); resolve({ status: 101 }); });
            req.on('error', reject);
            req.end(payload || undefined);
        });
    }

    updates() {
        return new Promise((resolve) => {
            this.child.once('message', msg => resolve(msg.updates));
            this.child.send('updates');
        });
    }

    /** The address the panel attributes to a request, read back from key usage. */
    async seenIp(opts) {
        await this.updates();
        const res = await this.request('/api/stats', { ...opts, key: 'ck_stats' });
        assert.strictEqual(res.status, 200, res.text);
        const usage = (await this.updates()).find(u => u.model === 'ApiKey');
        return usage.update.lastUsedIP ?? usage.update.$set.lastUsedIP;
    }

    login(username, opts, password = PASSWORD) {
        return this.request('/api/login', { ...opts, body: { username, password } });
    }
}

function totpCode() {
    return require('otplib').generate({ secret: SECRET });
}

async function wrongCode() {
    const valid = await totpCode();
    // Differs from the current code; neighbours of it are 1e-6 unlikely to match.
    return String((Number(valid) + 123457) % 1000000).padStart(6, '0');
}

let clientSeq = 0;
/** A fresh real client address per call, as an attacker with many hosts has. */
const freshIp = () => `198.18.${(clientSeq >> 8) & 255}.${clientSeq++ & 255}`;

async function behindOneProxyWithWhitelist(panel) {
    const inside = '203.0.113.5';
    const outside = '198.51.100.7';
    const spoofed = { xff: `${inside}, ${outside}` };

    await check('spoofed address does not open the panel', async () => {
        assert.strictEqual((await panel.request('/panel/login', spoofed)).status, 403);
    });
    await check('whitelisted client still opens the panel', async () => {
        assert.strictEqual((await panel.request('/panel/login', { xff: inside })).status, 200);
        assert.strictEqual((await panel.request('/panel/login', { xff: `9.9.9.9, ${inside}` })).status, 200);
    });
    await check('invalid mask /33 admits nobody', async () => {
        assert.strictEqual((await panel.request('/panel/login', { xff: '99.9.9.9' })).status, 403);
    });
    await check('IPv6 subnets work in the whitelist', async () => {
        assert.strictEqual((await panel.request('/panel/login', { xff: '2001:db8:1::7' })).status, 200);
        assert.strictEqual((await panel.request('/panel/login', { xff: '2001:db9::7' })).status, 403);
    });
    await check('garbage instead of an address is rejected', async () => {
        assert.strictEqual((await panel.request('/panel/login', { xff: '<script>' })).status, 403);
    });

    await check('spoofed address does not satisfy an API key IP list', async () => {
        const res = await panel.request('/api/stats', { xff: '198.51.100.10, 192.0.2.99', key: 'ck_bound' });
        assert.strictEqual(res.status, 403);
    });
    await check('API key IP list accepts its own client, IPv6 in any notation', async () => {
        for (const xff of ['198.51.100.10', '2001:db8::1', '::ffff:c633:640a']) {
            assert.strictEqual((await panel.request('/api/stats', { xff, key: 'ck_bound' })).status, 200, xff);
        }
    });
    await check('API key usage records the real address', async () => {
        assert.strictEqual(await panel.seenIp(spoofed), outside);
    });

    await check('API login is closed outside the whitelist', async () => {
        const res = await panel.login('admin', spoofed);
        assert.strictEqual(res.status, 403);
        assert.ok(JSON.parse(res.text).error);
        const totp = await panel.request('/api/login/totp', { ...spoofed, body: { token: '000000' } });
        assert.strictEqual(totp.status, 403);
    });

    const session = await panel.login('admin', { xff: inside });
    await check('login behind a TLS proxy issues a Secure cookie', async () => {
        assert.strictEqual(session.status, 200);
        assert.ok(session.cookie, 'no session cookie');
        assert.match(String(session.headers['set-cookie']), /Secure/);
    });
    const { cookie } = session;
    await check('a session cookie works on /api only from the whitelist', async () => {
        assert.strictEqual((await panel.request('/api/stats', { xff: inside, cookie })).status, 200);
        const res = await panel.request('/api/stats', { ...spoofed, cookie });
        assert.strictEqual(res.status, 403);
        assert.ok(JSON.parse(res.text).error);
    });
    await check('WebSocket upgrades honour the whitelist', async () => {
        assert.strictEqual((await panel.request('/ws/logs', { xff: inside, cookie, ws: true })).status, 101);
        assert.strictEqual((await panel.request('/ws/logs', { ...spoofed, cookie, ws: true })).status, 403);
        assert.strictEqual((await panel.request('/ws/logs', { xff: inside, ws: true })).status, 401);
    });
    await check('an API key does not gain scopes from an admin cookie', async () => {
        const res = await panel.request('/api/stats', { xff: inside, cookie, key: 'ck_users' });
        assert.strictEqual(res.status, 403);
    });
    await check('keys, subscriptions and nodes ignore the panel whitelist', async () => {
        assert.strictEqual((await panel.request('/api/stats', { xff: outside, key: 'ck_stats' })).status, 200);
        assert.strictEqual((await panel.request('/api/files/unknown', { xff: outside })).status, 404);
        const auth = await panel.request('/api/auth', { xff: outside, body: { addr: '192.0.2.1:5', auth: 'a:b' } });
        assert.strictEqual(auth.status, 200);
        assert.strictEqual((await panel.request('/api/access-logs/ingest', { xff: outside, method: 'POST' })).status, 401);
    });
}

async function behindOneProxy(panel) {
    await check('panel login limit survives address spoofing', async () => {
        const codes = [];
        for (let i = 0; i < 6; i++) {
            const res = await panel.request('/panel/login', { xff: `9.9.9.${i}, 192.0.2.10`, body: { username: 'admin', password: 'no' } });
            codes.push(res.status);
        }
        assert.deepStrictEqual(codes, [200, 200, 200, 200, 200, 429]);
    });
    await check('addresses of one IPv6 /64 share the login limit', async () => {
        const codes = [];
        for (let i = 1; i <= 11; i++) codes.push((await panel.login('admin', { xff: `2001:db8:5:5::${i}` }, 'no')).status);
        assert.strictEqual(codes[9], 401);
        assert.strictEqual(codes[10], 429);
        assert.strictEqual((await panel.login('admin', { xff: '2001:db8:5:6::1' }, 'no')).status, 401);
    });

    const pendingApi = async (user) => {
        const opts = { xff: freshIp() };
        const res = await panel.login(user, opts);
        assert.strictEqual(res.status, 202, res.text);
        return { xff: opts.xff, cookie: res.cookie };
    };
    const verifyApi = async (session, token) => panel.request('/api/login/totp', { ...session, xff: freshIp(), body: { token } });

    await check('2FA limit follows the account across sessions, addresses and entry points', async () => {
        const user = 'totp-panel';
        for (let i = 0; i < 10; i++) {
            assert.strictEqual((await verifyApi(await pendingApi(user), await wrongCode())).status, 401);
        }
        assert.strictEqual((await verifyApi(await pendingApi(user), await totpCode())).status, 429, 'API');

        const xff = freshIp();
        const login = await panel.request('/panel/login', { xff, body: { username: user, password: PASSWORD } });
        assert.strictEqual(login.status, 302);
        const res = await panel.request('/panel/totp', { xff, cookie: login.cookie, body: { token: await totpCode() } });
        assert.strictEqual(res.status, 429, 'panel');
    });
    await check('2FA limit holds under concurrent requests', async () => {
        const sessions = [];
        for (let i = 0; i < 25; i++) sessions.push(await pendingApi('totp-race'));
        const token = await wrongCode();
        const codes = (await Promise.all(sessions.map(s => verifyApi(s, token)))).map(r => r.status);
        assert.strictEqual(codes.filter(c => c === 401).length, 10);
        assert.strictEqual(codes.filter(c => c === 429).length, 15);
    });
    await check('a successful login resets the 2FA limit', async () => {
        for (let round = 0; round < 2; round++) {
            for (let i = 0; i < 9; i++) await verifyApi(await pendingApi('totp-reset'), await wrongCode());
            assert.strictEqual((await verifyApi(await pendingApi('totp-reset'), await totpCode())).status, 200);
        }
    });
    await check('panel login with 2FA works', async () => {
        const xff = freshIp();
        const login = await panel.request('/panel/login', { xff, body: { username: 'totp-success', password: PASSWORD } });
        const res = await panel.request('/panel/totp', { xff, cookie: login.cookie, body: { token: await totpCode() } });
        assert.strictEqual(res.status, 302);
        assert.strictEqual(res.headers.location, '/panel');
    });

    await check('subscription links stay on https', async () => {
        const res = await panel.request('/api/files/subtoken', {
            xff: '192.0.2.77', headers: { 'user-agent': 'Mozilla/5.0 Chrome/120 Safari/537', accept: 'text/html' },
        });
        assert.strictEqual(res.status, 200, res.text.slice(0, 200));
        assert.ok(res.text.includes('https://panel.example.com/api/files/subtoken'));
        assert.ok(!res.text.includes('http://panel.example.com'));
    });
    await check('probes store the real egress address', async () => {
        await panel.updates();
        const xff = '9.9.9.9, 192.0.2.88';
        assert.strictEqual((await panel.request('/api/probe/enroll', { xff, bearer: 'e', body: {} })).status, 201);
        assert.strictEqual((await panel.request('/api/probe/profile', { xff, bearer: 't' })).status, 200);
        const seen = await panel.updates();
        assert.strictEqual(seen.find(u => u.model === 'Enroll').update.egressIp, '192.0.2.88');
        assert.strictEqual(seen.find(u => u.model === 'Probe').update.$set.egressIp, '192.0.2.88');
    });
}

/** No proxy in front: whatever the header says, only the socket address counts. */
async function direct(panel) {
    await check('header is ignored without a proxy', async () => {
        assert.strictEqual(await panel.seenIp({ xff: '127.0.0.5' }), '127.0.0.1');
        assert.strictEqual((await panel.request('/panel/login', { xff: '127.0.0.5' })).status, 403);
        assert.strictEqual((await panel.request('/panel/login', { from: '127.0.0.5' })).status, 200);
        assert.strictEqual((await panel.request('/panel/login', { from: '127.0.0.5', xff: '9.9.9.9' })).status, 200);
    });
    await check('login limit survives spoofing without a proxy', async () => {
        const codes = [];
        for (let i = 0; i < 6; i++) {
            const res = await panel.request('/panel/login', { from: '127.0.0.5', xff: `9.9.9.${i}`, body: { username: 'admin', password: 'no' } });
            codes.push(res.status);
        }
        assert.strictEqual(codes[5], 429);
    });
    await check('WebSocket ignores the header without a proxy', async () => {
        assert.strictEqual((await panel.request('/ws/logs', { xff: '127.0.0.5', ws: true })).status, 403);
    });
    await check('operator is told once per address about the ignored header', async () => {
        // Requests with the header came from 127.0.0.1 and 127.0.0.5.
        const hits = panel.child.output.match(/TRUST_PROXY/g) || [];
        assert.strictEqual(hits.length, 2, panel.child.output);
        assert.ok(!panel.child.output.includes('ERR_ERL'), 'limiter stack traces in the log');
    });
}

async function refusesToStart(value) {
    await check(`TRUST_PROXY=${value} stops the start`, async () => {
        const child = spawnPanel({ USE_CADDY: 'true', TRUST_PROXY: value });
        try {
            const code = await new Promise((resolve) => {
                child.once('exit', resolve);
                child.once('message', () => resolve('started'));
            });
            assert.strictEqual(code, 1);
            assert.match(child.output, /TRUST_PROXY/);
        } finally {
            child.kill();
        }
    });
}

async function main() {
    await withPanel('One proxy (Caddy, Traefik, nginx) with a whitelist', {
        USE_CADDY: 'true',
        PANEL_IP_WHITELIST: '203.0.113.5, 10.0.0.0/33, 2001:db8:1::/48',
    }, behindOneProxyWithWhitelist);

    await withPanel('One proxy without a whitelist', { USE_CADDY: 'true' }, behindOneProxy);

    await withPanel('Docker Hub, ports 80/443 published', {
        PANEL_IP_WHITELIST: '127.0.0.5', SESSION_COOKIE_SECURE: 'false',
    }, direct);

    await withPanel('Local compose, no proxy', {
        USE_CADDY: 'true', TRUST_PROXY: 'false', PANEL_IP_WHITELIST: '127.0.0.5', SESSION_COOKIE_SECURE: 'false',
    }, direct);

    await withPanel('CDN and own proxy, both listed', {
        USE_CADDY: 'true', TRUST_PROXY: '173.245.48.0/20, 127.0.0.1',
    }, async (panel) => {
        await check('chain resolves to the client', async () => {
            assert.strictEqual(await panel.seenIp({ xff: '9.9.9.9, 192.0.2.1, 173.245.48.9' }), '192.0.2.1');
        });
        await check('bypassing the CDN does not enable spoofing', async () => {
            assert.strictEqual(await panel.seenIp({ xff: '9.9.9.9, 192.0.2.2' }), '192.0.2.2');
        });
        await check('login works', async () => {
            assert.ok((await panel.login('admin', { xff: '192.0.2.1, 173.245.48.9' })).cookie);
        });
    });

    await withPanel('CDN and own proxy, own proxy forgotten', {
        USE_CADDY: 'true', TRUST_PROXY: '173.245.48.0/20',
    }, async (panel) => {
        await check('the log names the proxy missing from TRUST_PROXY', async () => {
            await panel.request('/health', { xff: '192.0.2.1, 173.245.48.9' });
            assert.match(panel.child.output, /TRUST_PROXY/);
            assert.match(panel.child.output, /127\.0\.0\.1/);
        });
    });

    await withPanel('Two proxies by count', { USE_CADDY: 'true', TRUST_PROXY: '2' }, async (panel) => {
        await check('chain resolves to the client', async () => {
            assert.strictEqual(await panel.seenIp({ xff: '9.9.9.9, 192.0.2.1, 173.245.48.9' }), '192.0.2.1');
        });
    });

    await withPanel('Proxy in front of port 443', {
        TRUST_PROXY: '127.0.0.1', SESSION_COOKIE_SECURE: 'false',
    }, async (panel) => {
        await check('listed proxy is trusted, others are not', async () => {
            assert.strictEqual(await panel.seenIp({ xff: '9.9.9.9, 192.0.2.1' }), '192.0.2.1');
            assert.strictEqual(await panel.seenIp({ from: '127.0.0.9', xff: '192.0.2.1' }), '127.0.0.9');
        });
    });

    console.log('Invalid TRUST_PROXY values');
    for (const value of ['true', '0.0.0.0/0', '::/0', '-1', '1.5', 'abc', '10.0.0.0/33', 'loopback', '10.0.0.1,,true']) {
        await refusesToStart(value);
    }

    if (failures.length) {
        console.error(`client ip tests: ${failures.length} failed, ${passed} passed`);
        process.exit(1);
    }
    console.log(`client ip tests passed (${passed})`);
}

if (process.argv.includes('--panel')) runPanel();
else main().catch((err) => { console.error(err); process.exit(1); });
