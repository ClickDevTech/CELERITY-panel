'use strict';

const assert = require('assert');

process.env.PANEL_DOMAIN = process.env.PANEL_DOMAIN || 'panel.example.com';
process.env.ACME_EMAIL = process.env.ACME_EMAIL || 'admin@example.com';
process.env.ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'test-encryption-key-32-characters-long';
process.env.SESSION_SECRET = process.env.SESSION_SECRET || 'test-session-secret-32-characters-long';

const service = require('../src/services/xrayVersionService');

assert.deepStrictEqual(service.parseVersion('v26.7.28'), [26, 7, 28]);
assert.strictEqual(service.normalizeVersion('26.03.027'), '26.3.27');
assert.strictEqual(service.normalizeVersion('latest'), '');
assert.strictEqual(service.compareVersions('26.7.28', '26.3.27'), 1);
assert.strictEqual(service.compareVersions('1.8.24', '26.3.27'), -1);

const fixture = [
    {
        tag_name: 'v26.3.27',
        name: 'Stable',
        body: 'Stable release',
        draft: false,
        prerelease: false,
        published_at: '2026-03-27T00:00:00Z',
        html_url: 'https://github.com/XTLS/Xray-core/releases/tag/v26.3.27',
        assets: [
            {
                name: 'Xray-linux-64.zip',
                browser_download_url: 'https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-linux-64.zip',
            },
            {
                name: 'Xray-linux-64.zip.dgst',
                browser_download_url: 'https://github.com/XTLS/Xray-core/releases/download/v26.3.27/Xray-linux-64.zip.dgst',
            },
        ],
    },
    {
        tag_name: 'v26.7.28',
        name: 'Preview',
        body: 'Preview release',
        draft: false,
        prerelease: true,
        published_at: '2026-07-28T00:00:00Z',
        html_url: 'https://github.com/XTLS/Xray-core/releases/tag/v26.7.28',
        assets: [
            {
                name: 'Xray-linux-64.zip',
                browser_download_url: 'https://github.com/XTLS/Xray-core/releases/download/v26.7.28/Xray-linux-64.zip',
            },
            {
                name: 'Xray-linux-64.zip.dgst',
                browser_download_url: 'https://github.com/XTLS/Xray-core/releases/download/v26.7.28/Xray-linux-64.zip.dgst',
            },
        ],
    },
    { tag_name: 'v99.0.0', draft: true, prerelease: false, assets: [] },
    { tag_name: 'latest; rm -rf /', draft: false, prerelease: false, assets: [] },
];

for (const entry of fixture.filter(r => r.assets?.length)) {
    for (const name of ['Xray-freebsd-64.zip', 'Xray-freebsd-64.zip.dgst']) {
        entry.assets.push({ name, browser_download_url: `https://github.com/XTLS/Xray-core/releases/download/${entry.tag_name}/${name}` });
    }
}
const releases = service.normalizeReleases(fixture);
assert.deepStrictEqual(releases.map(release => release.version), ['26.7.28', '26.3.27']);
assert.strictEqual(releases[0].prerelease, true);
assert.strictEqual(releases[1].prerelease, false);

const asset = service.selectReleaseAsset(releases[0], 'x86_64');
assert.ok(asset);
assert.strictEqual(asset.archiveName, 'Xray-linux-64.zip');
assert.strictEqual(service.selectReleaseAsset(releases[0], 'unknown-arch'), null);

assert.strictEqual(service.selectReleaseAsset(releases[0], 'amd64', 'freebsd').archiveName, 'Xray-freebsd-64.zip');
assert.strictEqual(service.selectReleaseAsset(releases[0], 'arm64', 'freebsd'), null);
const poisonedRelease = {
    ...releases[0],
    assets: releases[0].assets.map(item => ({
        ...item,
        url: item.url.replace('https://github.com/', 'https://example.com/'),
    })),
};
assert.strictEqual(service.selectReleaseAsset(poisonedRelease, 'x86_64'), null);

const requestId = '123e4567-e89b-42d3-a456-426614174000';
const script = service.buildUpdateScript({
    release: releases[0],
    asset,
    requestId,
});
assert.match(script, /SHA2-256/);
assert.match(script, /checksum mismatch/);
assert.match(script, /run -test -config/);
assert.match(script, /test_config "\$BACKUP_ROOT\/candidate-config\.json" "generated config"/);
assert.match(script, /test_config "\$BACKUP_ROOT\/candidate-bridge\.json"/);
// A running xray-bridge with no candidate still gets its config checked.
assert.match(script, /systemctl is-active --quiet xray-bridge && \[ -f "\$BRIDGE_CONFIG" \]/);
assert.match(script, /ROLLBACK: previous Xray binary restored/);
assert.match(script, /mv -f "\$BIN\.new" "\$BIN"/);
assert.match(script, /^echo "SWAPPED=1"$/m);
// The swap keeps the running process alive; restarting is the sync step's job,
// so a successful run must cost exactly one restart.
assert.doesNotMatch(script, /systemctl (stop|start|restart) xray/);


const rollback = service.buildRollbackScript(requestId);
assert.match(rollback, /previous Xray version restored/);
assert.match(rollback, /systemctl start xray/);

assert.throws(() => service.buildUpdateScript({
    release: { ...releases[0], tag: 'v26.7.28; touch /tmp/pwned' },
    asset,
    requestId,
}), /Invalid Xray update parameters/);
assert.throws(() => service.buildRollbackScript('../../etc'), /Invalid Xray update task id/);

async function simulateVersionChange({
    currentVersion,
    release,
    syncSuccess,
    scriptFailure = 'none',
    syncFailureReason = null,
    onFinish = null,
}) {
    const HyNode = require('../src/models/hyNodeModel');
    const nodeSetup = require('../src/services/nodeSetup');
    const syncService = require('../src/services/syncService');
    const cascadeService = require('../src/services/cascadeService');
    const CascadeLink = require('../src/models/cascadeLinkModel');
    const logger = require('../src/utils/logger');
    const originals = {
        findById: HyNode.findById,
        updateOne: HyNode.updateOne,
        connectSSH: nodeSetup.connectSSH,
        execSSH: nodeSetup.execSSH,
        uploadFile: nodeSetup.uploadFile,
        updateXrayNodeConfig: syncService.updateXrayNodeConfig,
        buildXrayConfigCandidate: syncService.buildXrayConfigCandidate,
        buildBridgeServiceConfig: cascadeService.buildBridgeServiceConfig,
        countDocuments: CascadeLink.countDocuments,
        loggerInfo: logger.info,
        loggerError: logger.error,
    };
    const commands = [];
    const uploads = [];
    const versionWrites = [];
    const node = {
        _id: '507f1f77bcf86cd799439011',
        name: 'test-node',
        type: 'xray',
        status: 'online',
        cascadeRole: 'standalone',
        ssh: { password: 'encrypted' },
        xray: {},
    };
    const task = {
        id: '123e4567-e89b-42d3-a456-426614174000',
        nodeId: String(node._id),
        state: 'running',
        step: 'queued',
        currentVersion: null,
        targetVersion: release.version,
        error: null,
        rollbackSucceeded: false,
        logs: [],
        startedAt: new Date().toISOString(),
        finishedAt: null,
        onFinish,
    };

    try {
        HyNode.findById = async () => node;
        HyNode.updateOne = async (_filter, update) => {
            if (update?.$set && Object.keys(update.$set).length === 1 && update.$set.xrayVersion) {
                versionWrites.push(update.$set.xrayVersion);
            }
            return { acknowledged: true };
        };
        nodeSetup.connectSSH = async () => ({ end() {} });
        nodeSetup.uploadFile = async (_conn, _content, remotePath) => { uploads.push(remotePath); };
        syncService.buildXrayConfigCandidate = async () => '{}';
        cascadeService.buildBridgeServiceConfig = async () => null;
        CascadeLink.countDocuments = async () => 1;
        nodeSetup.execSSH = async (_conn, command) => {
            commands.push(command);
            if (command.includes('ARCH="$(uname -m)"')) {
                return { success: true, output: `ARCH=x86_64\nVERSION=${currentVersion}\n` };
            }
            if (command.includes('VERSION="$(xray version')) {
                return { success: true, output: `VERSION=${release.version}\n` };
            }
            if (command.includes('curl -fL')) {
                if (scriptFailure === 'before-swap') {
                    return { success: false, output: 'ERROR: Xray archive checksum mismatch\n' };
                }
                if (scriptFailure === 'after-swap') {
                    return {
                        success: false,
                        output: 'SWAPPED=1\nERROR: installed version does not match target\n'
                            + 'ROLLBACK: previous Xray binary restored\n',
                    };
                }
                return { success: true, output: `SWAPPED=1\nUPDATED_VERSION=${release.version}\n` };
            }
            if (command.includes('previous Xray version restored')) {
                return { success: true, output: 'ROLLBACK: previous Xray version restored\n' };
            }
            return { success: true, output: '' };
        };
        syncService.updateXrayNodeConfig = async (_node, { report } = {}) => {
            if (!syncSuccess && report && syncFailureReason) report.error = syncFailureReason;
            return syncSuccess;
        };
        logger.info = () => {};
        logger.error = () => {};
        await service._test.runVersionChange(task, release);
        return { task, commands, uploads, versionWrites };
    } finally {
        HyNode.findById = originals.findById;
        HyNode.updateOne = originals.updateOne;
        nodeSetup.connectSSH = originals.connectSSH;
        nodeSetup.execSSH = originals.execSSH;
        nodeSetup.uploadFile = originals.uploadFile;
        syncService.updateXrayNodeConfig = originals.updateXrayNodeConfig;
        syncService.buildXrayConfigCandidate = originals.buildXrayConfigCandidate;
        cascadeService.buildBridgeServiceConfig = originals.buildBridgeServiceConfig;
        CascadeLink.countDocuments = originals.countDocuments;
        logger.info = originals.loggerInfo;
        logger.error = originals.loggerError;
    }
}

(async () => {
    const upgraded = await simulateVersionChange({
        currentVersion: '1.8.24',
        release: releases[1],
        syncSuccess: true,
    });
    assert.strictEqual(upgraded.task.state, 'done');
    assert.ok(upgraded.task.logs.some(l => /restart xray-bridge/.test(typeof l === 'string' ? l : JSON.stringify(l))),
        'a manual bridge is not restarted by the panel');
    assert.strictEqual(upgraded.task.currentVersion, '1.8.24');
    // The config the sync will push is what gets tested on the new core.
    assert.deepStrictEqual(upgraded.uploads, [
        '/var/lib/celerity-xray-updates/123e4567-e89b-42d3-a456-426614174000/candidate-config.json',
    ]);
    assert.ok(upgraded.commands.some(c => /mkdir -p -m 700 '\/var\/lib\/celerity-xray-updates\//.test(c)));
    assert.deepStrictEqual(upgraded.versionWrites, [releases[1].version], 'stored version moves before the sync');

    const reinstalled = await simulateVersionChange({
        currentVersion: '26.3.27',
        release: releases[1],
        syncSuccess: true,
    });
    assert.strictEqual(reinstalled.task.state, 'done');

    const rolledBack = await simulateVersionChange({
        currentVersion: '26.7.28',
        release: releases[1],
        syncSuccess: false,
    });
    assert.strictEqual(rolledBack.task.state, 'error');
    assert.strictEqual(rolledBack.task.rollbackSucceeded, true);
    assert.strictEqual(rolledBack.task.nodeUnchanged, false);
    assert.ok(rolledBack.commands.some(command => command.includes('previous Xray version restored')));
    assert.match(rolledBack.task.error, /synchronization failed: unknown reason$/);
    assert.deepStrictEqual(rolledBack.versionWrites, [releases[1].version, '26.7.28'], 'rollback restores the stored version');

    // The sync's own reason must reach the task instead of a generic message.
    const restartReason = 'Xray restart failed: connect ECONNREFUSED 10.0.0.1:62080; rollback succeeded';
    const reasoned = await simulateVersionChange({
        currentVersion: '26.7.28',
        release: releases[1],
        syncSuccess: false,
        syncFailureReason: restartReason,
    });
    assert.strictEqual(reasoned.task.state, 'error');
    assert.ok(reasoned.task.error.endsWith(restartReason));
    assert.ok(reasoned.task.logs.some(line => line.includes(restartReason)));

    // Failing before the swap must not be reported as a failed rollback: the
    // remote script never touched the binary.
    const abortedEarly = await simulateVersionChange({
        currentVersion: '26.3.27',
        release: releases[1],
        syncSuccess: true,
        scriptFailure: 'before-swap',
    });
    assert.strictEqual(abortedEarly.task.state, 'error');
    assert.strictEqual(abortedEarly.task.nodeUnchanged, true);
    assert.strictEqual(abortedEarly.task.rollbackSucceeded, false);

    // Failing after the swap: the script's own trap restored the binary.
    const selfHealed = await simulateVersionChange({
        currentVersion: '26.3.27',
        release: releases[1],
        syncSuccess: true,
        scriptFailure: 'after-swap',
    });
    assert.strictEqual(selfHealed.task.state, 'error');
    assert.strictEqual(selfHealed.task.nodeUnchanged, false);
    assert.strictEqual(selfHealed.task.rollbackSucceeded, true);

    // Bulk runs wait on onFinish, so it must fire exactly once on both outcomes,
    // after the node lock is released, and a throwing callback must not leak.
    const nodeSetupLock = require('../src/utils/nodeSetupLock');
    const finished = [];
    const recordFinish = (snapshot) => {
        finished.push({ state: snapshot.state, lockFree: !nodeSetupLock.holder(snapshot.nodeId), logs: snapshot.logs });
    };
    await simulateVersionChange({ currentVersion: '1.8.24', release: releases[1], syncSuccess: true, onFinish: recordFinish });
    await simulateVersionChange({ currentVersion: '26.7.28', release: releases[1], syncSuccess: false, onFinish: recordFinish });
    assert.deepStrictEqual(finished.map(item => item.state), ['done', 'error']);
    assert.ok(finished.every(item => item.lockFree));
    assert.ok(finished.every(item => Array.isArray(item.logs)));
    const throwing = await simulateVersionChange({
        currentVersion: '1.8.24',
        release: releases[1],
        syncSuccess: true,
        onFinish: () => { throw new Error('callback boom'); },
    });
    assert.strictEqual(throwing.task.state, 'done');

    assert.deepStrictEqual(service.getTaskProgress('507f1f77bcf86cd799439099'), { state: 'idle', step: null });

    // Bulk preview decides from stored data only: no SSH, one verdict per node.
    const lockedId = '507f1f77bcf86cd7994390a5';
    assert.ok(nodeSetupLock.acquire(lockedId, 'Node setup'));
    try {
        const ssh = { password: 'encrypted' };
        const verdicts = service.bulkPreview([
            { _id: '507f1f77bcf86cd7994390a1', name: 'ok', type: 'xray', status: 'online', xrayVersion: '26.3.27', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390a2', name: 'hy', type: 'hysteria', status: 'online', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390a3', name: 'nossh', type: 'xray', status: 'online', ssh: {}, xray: {} },
            { _id: '507f1f77bcf86cd7994390a4', name: 'same', type: 'xray', status: 'online', xrayVersion: '26.7.28', ssh, xray: {} },
            { _id: lockedId, name: 'busy', type: 'xray', status: 'online', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390a6', name: 'off', type: 'xray', status: 'offline', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390a7', name: 'warn', type: 'xray', status: 'error', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390a8', name: 'bridge', type: 'xray', status: 'offline', cascadeRole: 'bridge', xrayVersion: '26.3.27', ssh, xray: {} },
        ], releases[0]);
        const byName = Object.fromEntries(verdicts.map((v, i) => [['ok', 'hy', 'nossh', 'same', 'busy', 'off', 'warn', 'bridge'][i], v]));
        assert.strictEqual(byName.ok.ready, true);
        assert.deepStrictEqual(byName.ok.warnings, []);
        assert.match(byName.hy.reason, /Not an Xray node/);
        assert.match(byName.nossh.reason, /SSH credentials/);
        assert.match(byName.same.reason, /Already on 26\.7\.28/);
        assert.match(byName.busy.reason, /Node is busy: Node setup/);
        assert.match(byName.off.reason, /offline/);
        assert.strictEqual(byName.bridge.ready, true, 'bridges are offline by design');
        assert.strictEqual(byName.warn.ready, true);
        assert.strictEqual(byName.warn.warnings.length, 2);

        const downgrade = { ...releases[1], version: '25.1.1' };
        const encrypted = service.bulkPreview([
            { _id: '507f1f77bcf86cd7994390b1', name: 'enc', type: 'xray', status: 'online', xrayVersion: '26.3.27', ssh, xray: { vlessEncryption: true } },
            { _id: '507f1f77bcf86cd7994390b2', name: 'kcp', type: 'xray', status: 'online', xrayVersion: '26.7.28', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390b3', name: 'plain', type: 'xray', status: 'online', xrayVersion: '26.7.28', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390b4', name: 'rev', type: 'xray', status: 'online', xrayVersion: '26.7.28', ssh, xray: {} },
            { _id: '507f1f77bcf86cd7994390b5', name: 'fwd', type: 'xray', status: 'online', xrayVersion: '26.7.28', ssh, xray: {} },
        ], downgrade, new Map([
            ['507f1f77bcf86cd7994390b2', [{ mode: 'forward', tunnelTransport: 'kcp', tunnelSecurity: 'tls' }]],
            ['507f1f77bcf86cd7994390b4', [{ mode: 'reverse', tunnelTransport: 'tcp', tunnelSecurity: 'reality' }]],
            ['507f1f77bcf86cd7994390b5', [{ mode: 'forward', tunnelTransport: 'tcp', tunnelSecurity: 'reality' }]],
        ]));
        assert.match(encrypted[0].reason, /VLESS Encryption requires/);
        assert.match(encrypted[1].reason, /mKCP requires/);
        assert.strictEqual(encrypted[2].ready, true);
        assert.deepStrictEqual(encrypted[2].warnings, ['Downgrade from 26.7.28']);
        assert.match(encrypted[3].reason, /VLESS Reverse Proxy requires Xray >= 25\.9\.11, rev runs 25\.1\.1/);
        assert.strictEqual(encrypted[4].ready, true, 'forward REALITY has no core floor');
    } finally {
        nodeSetupLock.release(lockedId);
    }

    // The version list must stay lightweight: changelog bodies are fetched
    // per release instead of being shipped with every status response.
    const cacheService = require('../src/services/cacheService');
    const originalIsConnected = cacheService.isConnected;
    const originalFetch = global.fetch;
    try {
        cacheService.isConnected = () => false;
        global.fetch = async () => ({ ok: true, json: async () => fixture });
        const info = await service.getVersionInfo({ force: true });
        assert.ok(info.releases.length > 0);
        assert.ok(info.releases.every(item => item.body === undefined));
        assert.strictEqual(info.releases[0].hasChangelog, true);
        const changelog = await service.getReleaseChangelog('26.3.27');
        assert.strictEqual(changelog.body, 'Stable release');
        assert.strictEqual(await service.getReleaseChangelog('0.0.1'), null);
    } finally {
        cacheService.isConnected = originalIsConnected;
        global.fetch = originalFetch;
    }

    console.log('xray version service tests passed');
    process.exit(0);
})().catch(error => {
    console.error(error);
    process.exit(1);
});
