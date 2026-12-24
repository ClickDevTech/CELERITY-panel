/**
 * Hysteria + Xray node model with cascade topology support
 */

const mongoose = require('mongoose');
const net = require('net');
const { isServerlessNode } = require('../utils/nodeTypes');
const { isGlobalIpv6 } = require('../utils/netAddress');
const {
    CDN_ALPN_VALUES,
    CDN_FINGERPRINT_VALUES,
    normalizeCdnConfig,
    validateCdnOrigin,
} = require('../utils/cdnConfig');
const {
    XHTTP_DATA_PLACEMENT_VALUES,
    XHTTP_METHOD_VALUES,
    XHTTP_PADDING_METHOD_VALUES,
    XHTTP_PADDING_PLACEMENT_VALUES,
    XHTTP_PLACEMENT_VALUES,
    XHTTP_SESSION_TABLE_VALUES,
    isValidXhttpRange,
    validateXrayXhttp,
} = require('../utils/xhttpOptions');
const {
    CASCADE_PUBLISH_MODES,
    CASCADE_BALANCER_STRATEGIES,
    CASCADE_FALLBACKS,
    DURATION_RE,
    PROBE_URL_RE,
    PORTAL_DEFAULTS,
} = require('../utils/cascadePublish');

const xhttpRangeValidator = {
    validator: value => !value || isValidXhttpRange(value),
    message: props => `"${props.value}" is not a valid XHTTP range (expected "N" or an ascending "min-max")`,
};

const ipLiteralField = {
    type: String,
    default: '0.0.0.0',
    trim: true,
    maxlength: 45,
    validate: {
        validator: value => net.isIP(String(value || '')) !== 0,
        message: 'listen must be a valid IPv4 or IPv6 address',
    },
};

const portConfigSchema = new mongoose.Schema({
    name: { type: String, default: '' },
    port: { type: Number, required: true },
    portRange: { type: String, default: '' },
    enabled: { type: Boolean, default: true },
}, { _id: false });

const outboundSchema = new mongoose.Schema({
    name: { type: String, required: true },
    type: { type: String, enum: ['direct', 'socks5', 'http'], required: true },
    addr: { type: String, default: '' },
    username: { type: String, default: '' },
    password: { type: String, default: '' },
    insecure: { type: Boolean, default: false },
    direct: {
        mode: { type: String, default: '' },
        bindIPv4: { type: String, default: '' },
        bindIPv6: { type: String, default: '' },
        bindDevice: { type: String, default: '' },
        fastOpen: { type: Boolean, default: false },
    },
}, { _id: false });

const acmeOptionsSchema = new mongoose.Schema({
    email: { type: String, default: '' },
    ca: { type: String, default: 'letsencrypt' },
    listenHost: { type: String, default: '0.0.0.0' },
    type: { type: String, enum: ['', 'http', 'tls', 'dns'], default: '' },
    httpAltPort: { type: Number, default: 0 },
    tlsAltPort: { type: Number, default: 0 },
    dnsName: { type: String, default: '' },
    dnsConfig: { type: Object, default: {} },
}, { _id: false });

const masqueradeSchema = new mongoose.Schema({
    type: { type: String, enum: ['proxy', 'string'], default: 'proxy' },
    proxy: {
        url: { type: String, default: 'https://www.google.com' },
        rewriteHost: { type: Boolean, default: true },
        insecure: { type: Boolean, default: false },
    },
    string: {
        content: { type: String, default: 'Service Unavailable' },
        headers: { type: Object, default: { 'content-type': 'text/plain' } },
        statusCode: { type: Number, default: 503 },
    },
    listenHTTP: { type: String, default: '' },
    listenHTTPS: { type: String, default: '' },
    forceHTTPS: { type: Boolean, default: false },
}, { _id: false });

const bandwidthSchema = new mongoose.Schema({
    up: { type: String, default: '' },
    down: { type: String, default: '' },
}, { _id: false });

const resolverSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    type: { type: String, enum: ['udp', 'tcp', 'tls', 'https'], default: 'udp' },
    udpAddr: { type: String, default: '8.8.4.4:53' },
    udpTimeout: { type: String, default: '4s' },
    tcpAddr: { type: String, default: '8.8.8.8:53' },
    tcpTimeout: { type: String, default: '4s' },
    tlsAddr: { type: String, default: '1.1.1.1:853' },
    tlsTimeout: { type: String, default: '10s' },
    tlsSni: { type: String, default: 'cloudflare-dns.com' },
    tlsInsecure: { type: Boolean, default: false },
    httpsAddr: { type: String, default: '1.1.1.1:443' },
    httpsTimeout: { type: String, default: '10s' },
    httpsSni: { type: String, default: 'cloudflare-dns.com' },
    httpsInsecure: { type: Boolean, default: false },
}, { _id: false });

const aclSettingsSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: true },
    type: { type: String, enum: ['inline', 'file'], default: 'inline' },
    file: { type: String, default: '' },
    geoip: { type: String, default: '' },
    geosite: { type: String, default: '' },
    geoUpdateInterval: { type: String, default: '' },
}, { _id: false });

const sniffSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    enable: { type: Boolean, default: true },
    timeout: { type: String, default: '2s' },
    rewriteDomain: { type: Boolean, default: false },
    tcpPorts: { type: String, default: '80,443,8000-9000' },
    udpPorts: { type: String, default: '443,80,53' },
}, { _id: false });

const quicSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    initStreamReceiveWindow: { type: Number, default: 8388608 },
    maxStreamReceiveWindow: { type: Number, default: 8388608 },
    initConnReceiveWindow: { type: Number, default: 20971520 },
    maxConnReceiveWindow: { type: Number, default: 20971520 },
    maxIdleTimeout: { type: String, default: '60s' },
    maxIncomingStreams: { type: Number, default: 256 },
    disablePathMTUDiscovery: { type: Boolean, default: false },
}, { _id: false });

// Field names follow the DB history, not the wire: xray-core v26.6.22 renamed
// `sessionPlacement`/`sessionKey` to `sessionID*` with no fallback, and the
// generators emit the new keys — renaming the columns too would drop the values
// of every inbound saved before the upgrade.
function xhttpAdvancedFields() {
    return {
        xhttpUplinkHTTPMethod: { type: String, enum: XHTTP_METHOD_VALUES, default: '' },
        xhttpUplinkDataPlacement: { type: String, enum: XHTTP_DATA_PLACEMENT_VALUES, default: '' },
        xhttpUplinkDataKey: { type: String, default: '', trim: true, maxlength: 64, match: /^$|^[A-Za-z0-9_-]{1,64}$/ },
        xhttpUplinkChunkSize: { type: String, default: '', validate: xhttpRangeValidator },
        xhttpScMinPostsIntervalMs: { type: String, default: '', validate: xhttpRangeValidator },
        xhttpServerMaxHeaderBytes: { type: Number, default: 0, min: 0, max: 1048576 },
        xhttpXPaddingObfsMode: { type: Boolean, default: false },
        xhttpXPaddingKey: { type: String, default: '', trim: true, maxlength: 64, match: /^$|^[A-Za-z0-9_-]{1,64}$/ },
        xhttpXPaddingHeader: { type: String, default: '', trim: true, maxlength: 64, match: /^$|^[A-Za-z0-9-]{1,64}$/ },
        xhttpXPaddingPlacement: { type: String, enum: XHTTP_PADDING_PLACEMENT_VALUES, default: '' },
        xhttpXPaddingMethod: { type: String, enum: XHTTP_PADDING_METHOD_VALUES, default: '' },
        xhttpSessionPlacement: { type: String, enum: XHTTP_PLACEMENT_VALUES, default: '' },
        xhttpSessionKey: { type: String, default: '', trim: true, maxlength: 64, match: /^$|^[A-Za-z0-9_-]{1,64}$/ },
        xhttpSessionIDTable: { type: String, enum: XHTTP_SESSION_TABLE_VALUES, default: '' },
        xhttpSessionIDLength: { type: String, default: '', validate: xhttpRangeValidator },
        xhttpSeqPlacement: { type: String, enum: XHTTP_PLACEMENT_VALUES, default: '' },
        xhttpSeqKey: { type: String, default: '', trim: true, maxlength: 64, match: /^$|^[A-Za-z0-9_-]{1,64}$/ },
    };
}

// VLESS Encryption (src/utils/vlessEncryption.js). Keys are panel-generated:
// the server key is stored encrypted with ENCRYPTION_KEY and must never be
// returned by APIs; the public key is what subscriptions publish.
function vlessEncryptionFields() {
    return {
        vlessEncryption: { type: Boolean, default: false },
        vlessEncryptionAuth: { type: String, enum: ['x25519', 'mlkem768'], default: 'x25519' },
        vlessEncryptionMode: { type: String, enum: ['native', 'xorpub', 'random'], default: 'native' },
        vlessEncryptionTicket: { type: String, default: '600s', match: /^\d{1,5}(-\d{1,5})?s$/ },
        vlessEncryptionPrivateKey: { type: String, default: '' },
        vlessEncryptionPublicKey: { type: String, default: '', match: /^[A-Za-z0-9_-]*$/ },
    };
}

// Per-inbound stream/security settings shared by the main inbound and extras.
// Extras add `id`, `label`, `port` and reuse their own `inboundTag` instead of
// the node-level fields.
const xrayExtraInboundSchema = new mongoose.Schema({
    // Stable client-generated id (uuid) used to track edits across form submits
    id: { type: String, required: true },
    label: { type: String, default: '' },
    // When true, the subscription server name is just the label (issue #74)
    // instead of "<node name> (<label>)".
    uniqueName: { type: Boolean, default: false },
    port: { type: Number, required: true },
    listen: ipLiteralField,
    inboundTag: { type: String, required: true },

    transport: { type: String, enum: ['tcp', 'ws', 'grpc', 'xhttp'], default: 'tcp' },
    security: { type: String, enum: ['reality', 'tls', 'none'], default: 'reality' },
    flow: { type: String, default: 'xtls-rprx-vision' },

    fingerprint: { type: String, default: 'chrome' },
    // Optional set of fingerprints; when non-empty, one is chosen at random when
    // the subscription cache is (re)built, rotating per cache TTL rather than on
    // every request (overrides the single `fingerprint`).
    fingerprintPool: { type: [String], default: [] },
    alpn: { type: [String], default: [] },

    realityDest: { type: String, default: 'www.google.com:443' },
    realitySni: { type: [String], default: ['www.google.com'] },
    realityPrivateKey: { type: String, default: '' },
    realityPublicKey: { type: String, default: '' },
    realityShortIds: { type: [String], default: [''] },
    realitySpiderX: { type: String, default: '' },

    wsPath: { type: String, default: '/' },
    wsHost: { type: String, default: '' },

    grpcServiceName: { type: String, default: 'grpc' },

    xhttpPath: { type: String, default: '/' },
    xhttpHost: { type: String, default: '' },
    xhttpMode: { type: String, enum: ['auto', 'packet-up', 'stream-up', 'stream-one'], default: 'auto' },
    // XHTTP tuning. Stored core-neutral: ranges as the Xray-style "min-max"
    // string (a bare number means min==max), empty = let the core default.
    // Generators map them to camelCase `extra` for Xray and snake_case for
    // sing-box forks that implement the transport.
    xhttpXPaddingBytes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpScMaxEachPostBytes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpNoGrpcHeader: { type: Boolean, default: false },
    xhttpXmuxMaxConcurrency: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpXmuxHMaxRequestTimes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpXmuxHMaxReusableSecs: { type: String, default: '', validate: xhttpRangeValidator },
    ...xhttpAdvancedFields(),

    // VLESS fallbacks[].dest — emitted only on tcp+tls; empty = no fallback.
    fallbackDest: { type: String, default: '', trim: true, maxlength: 253 },
    ...vlessEncryptionFields(),
}, { _id: false });

// Caddy front owning the public port: fronted inbounds move to loopback with
// security='none', so only ws/grpc/xhttp can be fronted. Domain and TLS
// source stay in node.domain / xray.tlsSource; a listener can override its TLS name. ALPN is
// not configurable: the front advertises h2 and http/1.1, and the client picks
// per transport (see frontClientAlpn).
const xrayFrontSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    // Owned by Caddy, not by any inbound.
    publicPort: { type: Number, default: 443, min: 1, max: 65535 },
    siteMode: { type: String, enum: ['nginx', 'custom'], default: 'nginx' },
    // Caddy global log level. ERROR silences the per-request warnings CDN
    // cancellations produce, at the cost of hiding other warnings too.
    logLevel: { type: String, enum: ['WARN', 'ERROR'], default: 'WARN' },
    // select:false — up to 256 KB no hot path needs.
    siteHtml: { type: Buffer, default: null, select: false },
    // 'main' for the main inbound, otherwise extraInbounds[].id.
    inboundIds: { type: [String], default: [] },
    serverNames: { type: [new mongoose.Schema({
        inboundId: { type: String, required: true },
        serverName: { type: String, required: true, lowercase: true, trim: true },
    }, { _id: false })], default: [] },
    // Public listener state captured before the inbounds move behind Caddy.
    // It is required for exact disable and provisioning rollback.
    layoutSnapshot: {
        main: {
            port: { type: Number },
            listen: { type: String },
            security: { type: String },
        },
        extras: [{
            _id: false,
            id: { type: String },
            port: { type: Number },
            listen: { type: String },
            security: { type: String },
        }],
    },
    // Exact panel-side state before a front mutation. The remote transaction
    // already backs up Xray/Caddy; this hidden copy lets a failed cutover roll
    // MongoDB and subscriptions back to the same runtime.
    rollbackSnapshot: {
        type: mongoose.Schema.Types.Mixed,
        default: null,
        select: false,
    },
    // Provisioning is skipped while this matches the desired state.
    appliedFingerprint: { type: String, default: '' },
    status: {
        type: String,
        enum: ['disabled', 'pending', 'active', 'error'],
        default: 'disabled',
    },
    lastError: { type: String, default: '' },
    caddyVersion: { type: String, default: '' },
}, { _id: false });

const xrayConfigSchema = new mongoose.Schema({
    // Client-facing inbound bind address. Keep the public wildcard for
    // backwards compatibility; advanced setups can bind to loopback/LAN.
    listen: ipLiteralField,
    // Transport: tcp, ws, grpc, xhttp (splithttp)
    transport: { type: String, enum: ['tcp', 'ws', 'grpc', 'xhttp'], default: 'tcp' },
    // Security: reality (no cert needed), tls (cert files), none
    security: { type: String, enum: ['reality', 'tls', 'none'], default: 'reality' },
    // XTLS flow — only for tcp+reality/tls
    flow: { type: String, default: 'xtls-rprx-vision' },

    // TLS Fingerprint (uTLS) — chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized
    fingerprint: { type: String, default: 'chrome' },
    // Optional set of fingerprints; when non-empty, one is chosen at random when
    // the subscription cache is (re)built, rotating per cache TTL rather than on
    // every request (overrides the single `fingerprint`).
    fingerprintPool: { type: [String], default: [] },
    // ALPN — comma-separated or array: h3, h2, http/1.1
    alpn: { type: [String], default: [] },

    // Reality-specific
    realityDest: { type: String, default: 'www.google.com:443' },
    realitySni: { type: [String], default: ['www.google.com'] },
    realityPrivateKey: { type: String, default: '' },
    realityPublicKey: { type: String, default: '' },
    realityShortIds: { type: [String], default: [''] },
    realitySpiderX: { type: String, default: '' },

    // WebSocket-specific
    wsPath: { type: String, default: '/' },
    wsHost: { type: String, default: '' },

    // gRPC-specific
    grpcServiceName: { type: String, default: 'grpc' },

    // xhttp (splithttp) specific
    xhttpPath: { type: String, default: '/' },
    xhttpHost: { type: String, default: '' },
    xhttpMode: { type: String, enum: ['auto', 'packet-up', 'stream-up', 'stream-one'], default: 'auto' },
    // See xrayExtraInboundSchema above for the storage format of these.
    xhttpXPaddingBytes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpScMaxEachPostBytes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpNoGrpcHeader: { type: Boolean, default: false },
    xhttpXmuxMaxConcurrency: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpXmuxHMaxRequestTimes: { type: String, default: '', validate: xhttpRangeValidator },
    xhttpXmuxHMaxReusableSecs: { type: String, default: '', validate: xhttpRangeValidator },
    ...xhttpAdvancedFields(),

    // VLESS fallbacks[].dest — emitted only on tcp+tls; empty = no fallback.
    fallbackDest: { type: String, default: '', trim: true, maxlength: 253 },
    ...vlessEncryptionFields(),

    // TLS provisioning strategy (security==='tls'):
    //   panel       — inline panel's LE cert (PANEL_DOMAIN); no node files.
    //   acme        — acme.sh on node issues LE cert for node.domain; auto-renews.
    //   manual      — operator pastes node.domain + PEM; inlined into config.json.
    //   self-signed — openssl on node; clients pin tlsCertSha256 (testing only).
    tlsSource: { type: String, enum: ['panel', 'acme', 'manual', 'self-signed'], default: 'panel' },
    // Empty acmeEmail = use panel-wide ACME_EMAIL env var.
    acmeEmail: { type: String, default: '' },
    // Public PEM (full chain) for tlsSource==='manual'. Stored as-is; safe to return.
    manualCert: { type: String, default: '' },
    // Private key PEM for tlsSource==='manual'. select:false → never returned by
    // .find()/.findOne() unless explicitly selected. API responses must use a
    // ***SET*** placeholder when surfacing the field to the form (see routes).
    manualKey: { type: String, default: '', select: false },

    // gRPC API port for user management (local, not exposed)
    apiPort: { type: Number, default: 61000 },

    // Xray policy connIdle, seconds. 300 is the Xray default and is not written
    // to the config; lower values free stale sessions sooner but also drop
    // long-lived quiet connections (SSH, push channels).
    connIdle: {
        type: Number,
        default: 300,
        min: 10,
        max: 86400,
        validate: { validator: Number.isInteger, message: 'connIdle must be an integer' },
    },

    // Inbound tag used in config and API calls
    inboundTag: { type: String, default: 'vless-in' },

    // CC Agent settings
    agentPort: { type: Number, default: 62080 },
    agentToken: { type: String, default: '' },
    agentTls: { type: Boolean, default: true },

    // Additional VLESS inbounds running alongside the main one with their own
    // ports and transports (Reality TCP + WS+TLS + gRPC, etc). Optional, the
    // main inbound is still defined by the flat fields above.
    extraInbounds: { type: [xrayExtraInboundSchema], default: [] },

    // Caddy front on the node's public port (see xrayFrontSchema).
    front: { type: xrayFrontSchema, default: () => ({}) },

    // Per-node access-log shipping state. Independent of the node's core
    // health: a shipping failure never marks the node offline.
    accessLogs: {
        // Effective state for THIS node (may lag the global setting while
        // reconciliation is in progress or the agent is too old).
        enabled: { type: Boolean, default: false },
        status: {
            type: String,
            enum: ['disabled', 'pending', 'active', 'degraded', 'error', 'agent-outdated'],
            default: 'disabled',
        },
        // Per-node ingest credential. Encrypted at rest for re-provisioning;
        // a separate hash (below) is used for constant-time verification.
        // select:false so it never leaks via ordinary .find()/.findOne().
        ingestTokenEncrypted: { type: String, default: '', select: false },
        ingestTokenHash: { type: String, default: '' },
        // Fingerprint of the last successfully applied access-log config
        // (enabled + ingest URL + token). Reconciliation skips the expensive
        // config push + Xray restart when the fingerprint is unchanged.
        appliedFingerprint: { type: String, default: '' },
        lastError: { type: String, default: '' },
        lastBatchAt: { type: Date, default: null },
        spoolBytes: { type: Number, default: 0 },
        droppedEvents: { type: Number, default: 0 },
        lastReconcileAt: { type: Date, default: null },
    },

    // Reality dest watchdog state (see realityGuardService). Written with
    // targeted $set updates only, so a check never triggers a config sync.
    realityGuard: {
        mode: { type: String, enum: ['auto', 'notify', 'off'], default: 'auto' },
        status: { type: String, enum: ['ok', 'failing', 'dead', 'no_candidate'], default: 'ok' },
        failCount: { type: Number, default: 0 },
        lastCheckAt: { type: Date, default: null },
        lastError: { type: String, default: '', maxlength: 300 },
        lastRotatedAt: { type: Date, default: null },
        lastRotatedFrom: { type: String, default: '', maxlength: 300 },
        lastRotatedTo: { type: String, default: '', maxlength: 300 },
        warning: { type: String, default: '', maxlength: 300 },
        nodeConfirmedAt: { type: Date, default: null },
        // Operator-owned replacement candidates; the guard never edits this list.
        reserveSnis: { type: [String], default: [] },
        // Guard-owned: reserve domains that failed recently and are skipped for a while.
        reserveFailed: {
            type: [new mongoose.Schema({
                domain: { type: String, maxlength: 253 },
                at: { type: Date },
                reason: { type: String, maxlength: 40 },
            }, { _id: false })],
            default: [],
        },
    },
}, { _id: false });

// Virtual node: a balancer entry that aggregates other nodes into a single
// subscription record. Carries no transport/server fields itself — only the
// selection rule and observatory config consumed by Xray's load balancer.
const virtualConfigSchema = new mongoose.Schema({
    // 'manual' — explicit list of HyNode ids; 'group' — all active nodes from one ServerGroup.
    selectMode: { type: String, enum: ['manual', 'group'], default: 'manual' },
    sources: [{ type: mongoose.Schema.Types.ObjectId, ref: 'HyNode' }],
    sourceGroup: { type: mongoose.Schema.Types.ObjectId, ref: 'ServerGroup', default: null },
    // Xray balancer strategy. leastLoad/leastPing require an observatory.
    strategy: {
        type: String,
        enum: ['random', 'roundRobin', 'leastPing', 'leastLoad'],
        default: 'leastLoad',
    },
    // When all probes fail, route through the first source instead of dropping traffic.
    fallbackToFirst: { type: Boolean, default: true },
    observatory: {
        destination: { type: String, default: 'http://www.gstatic.com/generate_204' },
        connectivity: { type: String, default: '' },
        interval: { type: String, default: '1m' },
        timeout: { type: String, default: '5s' },
        sampling: { type: Number, default: 3 },
        // burstObservatory (leastLoad) only: GET makes the client download the
        // whole probe response instead of the headers alone.
        httpMethod: { type: String, enum: ['HEAD', 'GET'], default: 'HEAD', uppercase: true, trim: true },
    },
    // Clients that resolve the balancer with a latency test (sing-box urltest,
    // Mihomo url-test) rather than Xray's observatory. Xray ignores these and
    // keeps using `strategy` + `observatory` above.
    // Milliseconds a candidate must beat the current pick by before switching —
    // guards against flapping between nodes of near-equal latency.
    tolerance: { type: Number, default: 50, min: 0, max: 5000 },
    // Pause probing after this long without traffic (sing-box only). Empty keeps
    // the core default.
    idleTimeout: { type: String, default: '' },
    // Drop established connections when the pick changes, so traffic actually
    // moves to the new node instead of staying on the old one.
    interruptExistConnections: { type: Boolean, default: true },
}, { _id: false });

// Reverse-cascade portal: how its exits are published to subscriptions and how
// the default (non-geo, non-explicit) traffic is spread across them.
const cascadePortalSchema = new mongoose.Schema({
    inboundRoutes: { type: [new mongoose.Schema({
        inboundId: { type: String, required: true },
        linkId: { type: mongoose.Schema.Types.ObjectId, required: true },
    }, { _id: false })], default: [] },
    // single  — one entry, traffic is balanced across exits (legacy behaviour)
    // perExit — one entry per exit, selected through the VLESS UUID route bytes
    // both    — the balanced entry plus one entry per exit
    publishMode: { type: String, enum: CASCADE_PUBLISH_MODES, default: PORTAL_DEFAULTS.publishMode },
    balancerStrategy: {
        type: String, enum: CASCADE_BALANCER_STRATEGIES, default: PORTAL_DEFAULTS.balancerStrategy,
    },
    // Outbound used by the balancer when no exit is alive. 'direct' leaks the
    // portal IP, 'block' drops the connection instead.
    fallback: { type: String, enum: CASCADE_FALLBACKS, default: PORTAL_DEFAULTS.fallback },
    probeUrl: {
        type: String, default: PORTAL_DEFAULTS.probeUrl, trim: true, maxlength: 255, match: PROBE_URL_RE,
    },
    probeInterval: { type: String, default: PORTAL_DEFAULTS.probeInterval, trim: true, match: DURATION_RE },
    // Exit flags changed but the portal config was not pushed yet; the next
    // settings save or portal deploy applies them.
    redeployPending: { type: Boolean, default: false },
}, { _id: false });

const cdnEdgeSchema = new mongoose.Schema({
    id: { type: String, required: true, trim: true, maxlength: 64 },
    label: { type: String, default: '', trim: true, maxlength: 64 },
    address: { type: String, required: true, trim: true, maxlength: 253 },
    enabled: { type: Boolean, default: true },
}, { _id: false });

const cdnConfigSchema = new mongoose.Schema({
    originNode: { type: mongoose.Schema.Types.ObjectId, ref: 'HyNode', default: null },
    // Empty selects the origin's main inbound; otherwise this is extraInbounds[].id.
    originInboundId: { type: String, default: '', trim: true, maxlength: 64 },
    edges: {
        type: [cdnEdgeSchema],
        default: [],
        validate: {
            validator: edges => Array.isArray(edges) && edges.length <= 32,
            message: 'CDN node supports at most 32 edge addresses',
        },
    },
    domain: { type: String, default: '', trim: true, maxlength: 253 },
    port: { type: Number, default: 443, min: 1, max: 65535 },
    security: { type: String, enum: ['tls', 'none'], default: 'tls' },
    sni: { type: String, default: '', trim: true, maxlength: 253 },
    host: { type: String, default: '', trim: true, maxlength: 253 },
    path: { type: String, default: '', trim: true, maxlength: 255 },
    alpn: { type: [String], default: [], enum: CDN_ALPN_VALUES },
    fingerprint: { type: String, default: 'chrome', enum: CDN_FINGERPRINT_VALUES },
    fingerprintPool: {
        type: [{ type: String, enum: CDN_FINGERPRINT_VALUES }],
        default: [],
    },
    allowInsecure: { type: Boolean, default: false },
    xhttpMode: { type: String, enum: ['', 'auto', 'packet-up', 'stream-up', 'stream-one'], default: '' },
}, { _id: false });

const hyNodeSchema = new mongoose.Schema({
    // 'hysteria' (default), 'xray', 'virtual' (balancer), or 'cdn' (edge front).
    type: { type: String, enum: ['hysteria', 'xray', 'virtual', 'cdn'], default: 'hysteria' },

    name: { type: String, required: true },
    flag: { type: String, default: '' },
    // Free-form operator note displayed in the node list and dashboard.
    // Trimmed and capped to avoid abuse / excessive payload size.
    comment: { type: String, default: '', trim: true, maxlength: 500 },
    // Required for hysteria/xray; null for serverless virtual/CDN nodes.
    ip: { type: String, default: null },
    // Optional public IPv6 used only by cascade links with ipVersion 6; the
    // panel itself keeps reaching the node over `ip`.
    ipv6: {
        type: String,
        default: '',
        trim: true,
        lowercase: true,
        maxlength: 45,
        validate: {
            validator: value => !value || isGlobalIpv6(value),
            message: 'ipv6 must be a public (global unicast) IPv6 address',
        },
    },
    domain: { type: String, default: '' },
    sni: { type: String, default: '' },
    port: { type: Number, default: 443 },
    portRange: { type: String, default: '20000-50000' },
    hopInterval: { type: String, default: '' },
    // Subscription entries to publish: TLS (single port), Hopping (portRange),
    // or both. Subscription-only; the node itself is not reconfigured.
    subscriptionVariants: { type: String, enum: ['both', 'tls', 'hopping'], default: 'both' },
    portConfigs: { type: [portConfigSchema], default: [] },
    obfs: {
        type: { type: String, enum: ['', 'salamander', 'gecko'], default: '' },
        password: { type: String, default: '' },
    },
    acme: { type: acmeOptionsSchema, default: () => ({}) },
    masquerade: { type: masqueradeSchema, default: () => ({}) },
    bandwidth: { type: bandwidthSchema, default: () => ({}) },
    ignoreClientBandwidth: { type: Boolean, default: false },
    speedTest: { type: Boolean, default: false },
    disableUDP: { type: Boolean, default: false },
    udpIdleTimeout: { type: String, default: '' },
    sniff: { type: sniffSchema, default: () => ({}) },
    quic: { type: quicSchema, default: () => ({}) },
    resolver: { type: resolverSchema, default: () => ({}) },
    acl: { type: aclSettingsSchema, default: () => ({}) },
    statsPort: { type: Number, default: 9999 },
    statsSecret: { type: String, default: '' },

    // Xray-specific configuration (only used when type === 'xray')
    xray: { type: xrayConfigSchema, default: () => ({}) },

    // Virtual-specific configuration (only used when type === 'virtual')
    virtual: { type: virtualConfigSchema, default: () => ({}) },

    // CDN-specific publication configuration (only used when type === 'cdn')
    cdn: { type: cdnConfigSchema, default: () => ({}) },

    groups: [{
        type: mongoose.Schema.Types.ObjectId,
        ref: 'ServerGroup',
    }],
    
    ssh: {
        port: { type: Number, default: 22 },
        username: { type: String, default: 'root' },
        privateKey: { type: String, default: '' },
        password: { type: String, default: '' },
        // How the panel connects: see services/sshRoute.js.
        route: { type: String, enum: ['direct', 'ipv6', 'jump'], default: 'direct' },
        jumpNode: { type: mongoose.Schema.Types.ObjectId, ref: 'HyNode', default: null },
    },
    
    paths: {
        config: { type: String, default: '/etc/hysteria/config.yaml' },
        cert: { type: String, default: '/etc/hysteria/cert.pem' },
        key: { type: String, default: '/etc/hysteria/key.pem' },
    },
    // Leaf SHA-256 (hex) of the certificate the node serves when clients cannot
    // verify it by name. Read at setup. Clients pin it: Xray 26.2.6+ rejects allowInsecure.
    tlsCertSha256: { type: String, default: '', match: /^([a-f0-9]{64})?$/ },
    
    outbounds: { type: [outboundSchema], default: [] },
    aclRules: { type: [String], default: [] },
    
    active: { type: Boolean, default: true },
    status: { type: String, enum: ['online', 'offline', 'error', 'syncing'], default: 'offline' },
    lastError: { type: String, default: '' },
    lastSync: { type: Date, default: null },

    // Detected by Xray auto-setup (`uname -s`); selects service/package commands.
    osFamily: { type: String, enum: ['linux', 'freebsd'], default: 'linux' },

    // Agent & Xray version info (populated by health checks)
    xrayVersion: { type: String, default: '' },
    agentVersion: { type: String, default: '' },
    agentStatus: { type: String, enum: ['online', 'offline', 'unknown'], default: 'unknown' },
    agentLastSeen: { type: Date, default: null },
    onlineUsers: { type: Number, default: 0 },
    maxOnlineUsers: { type: Number, default: 0 },
    healthFailures: { type: Number, default: 0 },
    
    traffic: {
        tx: { type: Number, default: 0 },
        rx: { type: Number, default: 0 },
        lastUpdate: { type: Date, default: null },
        // Average load over the last stats-collection interval (cron */5 * * * *),
        // computed as bits transferred / interval seconds / 1e6. Not instantaneous —
        // see collectXrayTrafficStats / _collectHysteriaTrafficStats in syncService.
        txMbps: { type: Number, default: 0 },
        rxMbps: { type: Number, default: 0 },
        speedUpdatedAt: { type: Date, default: null },
    },
    
    rankingCoefficient: { type: Number, default: 1.0 },
    settings: { type: Object, default: {} },
    customConfig: { type: String, default: '' },
    useCustomConfig: { type: Boolean, default: false },
    useTlsFiles: { type: Boolean, default: false },
    initScript: { type: String, default: '' },

    // Cascade topology fields
    cascadeRole: {
        type: String,
        enum: ['standalone', 'portal', 'relay', 'bridge'],
        default: 'standalone',
    },
    // The main xray service was stopped because this node only serves reverse
    // links through xray-bridge. Kept outside `xray` so form saves preserve it.
    xrayStandby: { type: Boolean, default: false },
    // Only meaningful while this xray node is the portal of reverse links.
    cascadePortal: { type: cascadePortalSchema, default: () => ({}) },
    mapPosition: {
        x: { type: Number, default: null },
        y: { type: Number, default: null },
    },
    country: { type: String, default: '' },

}, { timestamps: true });

// One IP may host at most one node per protocol type. Serverless nodes have no
// IP, so the partial filter excludes them from the unique constraint.
hyNodeSchema.index(
    { ip: 1, type: 1 },
    { unique: true, partialFilterExpression: { ip: { $type: 'string' } } }
);
hyNodeSchema.index({ active: 1 });
hyNodeSchema.index({ groups: 1 });
hyNodeSchema.index({ status: 1 });
hyNodeSchema.index(
    { 'cdn.originNode': 1 },
    { partialFilterExpression: { type: 'cdn' } }
);

// Type-conditional validation keeps serverless node references safe even when a
// caller bypasses the panel form and writes through the REST API.
hyNodeSchema.pre('validate', async function() {
    if (isServerlessNode(this)) {
        // Only the two fields that would corrupt shared state if left over from
        // a previous type: `ip` feeds the {ip,type} unique index and cascade
        // roles are meaningless without a remote server. Credentials and TLS
        // hints are cleared by the write paths, not here.
        this.ip = null;
        this.cascadeRole = 'standalone';
    }
    if (this.type === 'virtual') {
        const v = this.virtual || {};
        if (v.selectMode === 'manual' && (!v.sources || v.sources.length === 0)) {
            throw new Error('Virtual node (manual): at least one source required');
        }
        if (v.selectMode === 'group' && !v.sourceGroup) {
            throw new Error('Virtual node (group): sourceGroup required');
        }
        return;
    }
    if (this.type === 'cdn') {
        // Reuse the same rules the REST/MCP/panel paths apply so a direct
        // save() (seed, migration, script) cannot store a CDN front that would
        // hand clients an unusable config.
        const cdn = typeof this.cdn?.toObject === 'function'
            ? this.cdn.toObject({ depopulate: true })
            : (this.cdn || {});
        const normalized = normalizeCdnConfig(cdn);
        if (normalized.error) throw new Error(normalized.error);
        const stored = this.isNew
            ? null
            : await this.constructor.findById(this._id).select('type cdn.originNode').lean();
        const originCheck = await validateCdnOrigin(normalized.value, this.constructor, {
            selfId: this._id,
            currentOriginId: stored?.type === 'cdn' ? stored.cdn?.originNode : null,
        });
        if (originCheck.error) throw new Error(originCheck.error);
        return;
    }
    if (this.type === 'xray') {
        const xray = typeof this.xray?.toObject === 'function'
            ? this.xray.toObject()
            : (this.xray || {});
        const xhttpError = validateXrayXhttp(xray);
        if (xhttpError) throw new Error(xhttpError);
    }
    if (!this.ip) {
        throw new Error(`Node type ${this.type} requires ip`);
    }
});

/**
 * Report a node that would produce the same subscription label as the candidate.
 * Labels are built as `flag + name`, and in sing-box/Clash a repeated tag is a
 * fatal parse error, so callers reject the save instead of shipping a config the
 * client cannot load. Generators still deduplicate defensively for legacy data.
 *
 * @param {string} name
 * @param {string} flag
 * @param {string|null} excludeId  node being updated, skipped from the check
 * @returns {Promise<Object|null>} conflicting node (lean) or null
 */
hyNodeSchema.statics.findLabelConflict = async function(name, flag, excludeId = null) {
    const trimmedName = (name || '').trim();
    if (!trimmedName) return null;
    const query = {
        name: trimmedName,
        flag: (flag || '').trim(),
    };
    if (excludeId) query._id = { $ne: excludeId };
    return this.findOne(query).select('name flag type').lean();
};

hyNodeSchema.virtual('serverAddress').get(function() {
    if (isServerlessNode(this)) return '';
    const host = this.domain || this.ip;
    return `${host}:${this.portRange}`;
});

hyNodeSchema.methods.getSubscriptionAddress = function() {
    if (isServerlessNode(this)) return '';
    const host = this.domain || this.ip;
    if (this.portRange && this.portRange.includes('-')) {
        return `${host}:${this.portRange}`;
    }
    return `${host}:${this.port}`;
};

module.exports = mongoose.model('HyNode', hyNodeSchema);
