'use strict';

// ACL rules `tunnel(...)`: matching traffic goes only into the cascade and is
// blocked without one; configs without such rules do not change.

const assert = require('assert');

process.env.PANEL_DOMAIN = process.env.PANEL_DOMAIN || 'panel.example.com';
process.env.ACME_EMAIL = process.env.ACME_EMAIL || 'admin@example.com';
process.env.ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'test-encryption-key-32-characters-long';
process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-32-characters-long';

const gen = require('../src/services/configGenerator');
const { tunnelRuleError } = require('../src/services/nodeConfigFields');

const link = (n, extra = {}) => ({
    _id: `64d00000000000000000000${n}`,
    name: `l${n}`,
    mode: 'reverse',
    tunnelUuid: '5783a3e7-e373-51cd-8642-c83782b807c5',
    tunnelPort: 10086 + n,
    tunnelProtocol: 'vless',
    tunnelTransport: 'tcp',
    tunnelSecurity: 'reality',
    realityPrivateKey: 'k',
    realityPublicKey: 'p',
    bridgeNode: { _id: 'b1', name: 'exit', ip: '91.200.10.20' },
    routeId: n,
    ...extra,
});
const exitTag = n => `portal-0000000${n}`;

function build(aclRules, apply = () => {}, node = {}) {
    const cfg = JSON.parse(gen.generateXrayConfig({ port: 443, xray: { security: 'none' }, aclRules, ...node }, []));
    apply(cfg);
    gen.ensurePrivateIpBlock(cfg);
    return cfg;
}
const reverse = (links, settings) => cfg => gen.applyReversePortal(cfg, links, ['vless-in'], settings);
const forward = links => cfg => gen.applyForwardChain(cfg, links, ['vless-in']);
const tunnelRules = cfg => cfg.routing.rules.filter(r => /^acl-tunnel-/.test(r.ruleTag || ''));
const targets = cfg => tunnelRules(cfg).map(r => r.outboundTag || r.balancerTag);
const TARGETS = ['tunnel(example.com)', 'tunnel(geosite:youtube)', 'tunnel(geoip:ru)', 'tunnel(port:443)', 'tunnel(protocol:bittorrent)'];

// No cascade: blocked, never direct.
{
    const cfg = build([...TARGETS, 'tunnel(all)']);
    assert.deepStrictEqual(targets(cfg), Array(6).fill('block'));
    assert.strictEqual(new Set(tunnelRules(cfg).map(r => r.ruleTag)).size, 6, 'the core refuses duplicate rule tags');
    assert.ok(tunnelRules(cfg).every(r => r.inboundTag.includes('vless-in')));
}

// One exit, every target kind, order kept.
{
    const cfg = build(['direct(first.example)', ...TARGETS, 'reject(last.example)'], reverse([link(1)]));
    assert.deepStrictEqual(targets(cfg), Array(5).fill(exitTag(1)));
    const [domain, geosite, geoip, port, protocol] = tunnelRules(cfg);
    assert.deepStrictEqual(domain.domain, ['full:example.com']);
    assert.deepStrictEqual(geosite.domain, ['geosite:youtube']);
    assert.deepStrictEqual(geoip.ip, ['geoip:ru']);
    assert.strictEqual(port.port, '443');
    assert.deepStrictEqual(protocol.protocol, ['bittorrent']);
    const at = value => cfg.routing.rules.findIndex(r => r.domain?.[0] === `full:${value}`);
    assert.ok(at('first.example') < at('example.com') && at('example.com') < at('last.example'));
    assert.ok(cfg.routing.rules.some(r => !r.ruleTag && r.inboundTag?.includes('vless-in') && r.outboundTag === exitTag(1)),
        'the default route into the cascade stays');
}

// The rest follows the general rule.
for (const apply of [reverse([link(1)]), reverse([link(1), link(2)]), forward([link(1, { mode: 'forward' })])]) {
    const cfg = build(['tunnel(example.com)', 'direct(all)'], apply);
    assert.strictEqual(cfg.routing.rules.at(-1).ruleTag, 'acl-catch-all');
    assert.strictEqual(cfg.routing.rules.at(-1).outboundTag, 'direct');
    assert.notStrictEqual(targets(cfg)[0], 'block');
    const intoCascade = cfg.routing.rules.filter(r => r.inboundTag?.includes('vless-in') && !r.ruleTag && !r.vlessRoute);
    assert.deepStrictEqual(intoCascade, [], 'the cascade does not take the remaining traffic');
}

// Several exits: random becomes leastPing, a dead cascade blocks.
for (const [strategy, expected] of [['random', 'leastPing'], ['leastPing', 'leastPing'], ['leastLoad', 'leastLoad']]) {
    const cfg = build(['tunnel(example.com)'], reverse([link(1), link(2)], { balancerStrategy: strategy, fallback: 'direct' }));
    assert.deepStrictEqual(targets(cfg), ['cascade-tunnel']);
    const balancer = cfg.routing.balancers.find(b => b.tag === 'cascade-tunnel');
    assert.deepStrictEqual(balancer.selector, [exitTag(1), exitTag(2)]);
    assert.strictEqual(balancer.strategy.type, expected);
    assert.strictEqual(cfg.outbounds.find(o => o.tag === balancer.fallbackTag).protocol, 'blackhole');
    assert.ok(expected === 'leastPing' ? cfg.observatory : cfg.burstObservatory, 'exits are probed');
}

// An exit the user picked explicitly wins over tunnel rules.
{
    const cfg = build(['tunnel(all)'], reverse([link(1), link(2)], { publishMode: 'both' }));
    assert.strictEqual(tunnelRules(cfg)[0].vlessRoute, '0,3-65535');
}

// Pinned listeners keep their exit.
{
    const pinned = { cascadePortal: { inboundRoutes: [{ inboundId: 'main', linkId: link(1)._id }] } };
    assert.deepStrictEqual(tunnelRules(build(['tunnel(all)'], () => {}, pinned)), [], 'the only listener is pinned');
    const two = { ...pinned, xray: { security: 'none', extraInbounds: [{ id: 'x', port: 8443, inboundTag: 'second', transport: 'ws', security: 'none' }] } };
    assert.deepStrictEqual(tunnelRules(build(['tunnel(all)'], () => {}, two))[0].inboundTag, ['second']);
}

// Forward chains resolve to the exit.
{
    const cfg = build(['tunnel(example.com)', 'tunnel(all)'], forward([link(1, { mode: 'forward' })]));
    const [first, all] = targets(cfg);
    assert.strictEqual(first, all);
    assert.strictEqual(cfg.outbounds.find(o => o.tag === first).protocol, 'vless');
}

// A proxy named `tunnel` and `proxy(...)` keep their meaning.
{
    const node = { outbounds: [{ name: 'tunnel', type: 'socks5', addr: '127.0.0.1:1080' }] };
    const cfg = build(['tunnel(example.com)', 'proxy(two.example)'], reverse([link(1)]), node);
    assert.deepStrictEqual(tunnelRules(cfg), []);
    assert.deepStrictEqual(cfg.routing.rules.filter(r => r.domain).map(r => r.outboundTag), ['tunnel', 'tunnel']);
}

// Without tunnel(...) the cascade claims client traffic exactly as before.
{
    const cfg = build(['direct(example.com)', 'direct(all)'], reverse([link(1), link(2)]));
    assert.deepStrictEqual(cfg.routing.balancers, [{ tag: 'cascade-balancer', selector: [exitTag(1), exitTag(2)], strategy: { type: 'random' } }]);
    assert.strictEqual(cfg.observatory, undefined);
    assert.ok(cfg.routing.rules.some(r => r.balancerTag === 'cascade-balancer'));
    assert.ok(!JSON.stringify(cfg).includes('acl-tunnel'));
}

// Hysteria has no cascade.
assert.match(tunnelRuleError('hysteria', ['direct(all)', 'tunnel(all)']), /only on Xray/);
assert.strictEqual(tunnelRuleError('hysteria', ['tunnel(all)'], [{ name: 'tunnel' }]), null);
assert.strictEqual(tunnelRuleError('hysteria', undefined), null);
assert.strictEqual(tunnelRuleError('xray', ['tunnel(all)']), null);

console.log('cascade tunnel acl tests passed');
process.exit(0);
