'use strict';

/**
 * Xray release discovery and transactional per-node binary changes.
 *
 * Release metadata is cached in Redis. A version change downloads an official
 * release asset on the node, verifies its digest, validates the current config
 * with the new binary, then atomically swaps binaries. The previous binary and
 * config remain available until panel-driven user/cascade synchronization has
 * completed, allowing a full rollback on any failure.
 */

const crypto = require('crypto');

const cache = require('./cacheService');
const nodeSetup = require('./nodeSetup');
const { nodeOsFamily } = require('../utils/nodeOs');
const HyNode = require('../models/hyNodeModel');
const logger = require('../utils/logger');
const { invalidateNodesCache } = require('../utils/helpers');
const { shellQuote } = require('../utils/shell');
const nodeSetupLock = require('../utils/nodeSetupLock');

const RELEASES_URL = 'https://api.github.com/repos/XTLS/Xray-core/releases?per_page=100';
const RELEASE_DOWNLOAD_PREFIX = 'https://github.com/XTLS/Xray-core/releases/download/';
const CACHE_KEY = 'xray:updates:releases';
// A single entry is kept for a long time and reused as the stale fallback when
// GitHub is unreachable; FRESH_TTL_MS decides when a refetch is attempted.
const CACHE_TTL_SECONDS = 30 * 24 * 60 * 60;
const FRESH_TTL_MS = 6 * 60 * 60 * 1000;
const TASK_TTL_MS = 60 * 60 * 1000;
const VERSION_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;
const TASK_ID_RE = /^[0-9a-f-]{36}$/i;

const tasks = new Map();

function parseVersion(value) {
    const match = VERSION_RE.exec(String(value || '').trim());
    if (!match) return null;
    return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function normalizeVersion(value) {
    const parsed = parseVersion(value);
    return parsed ? parsed.join('.') : '';
}

function compareVersions(a, b) {
    const left = parseVersion(a);
    const right = parseVersion(b);
    if (!left || !right) return 0;
    for (let i = 0; i < left.length; i++) {
        if (left[i] > right[i]) return 1;
        if (left[i] < right[i]) return -1;
    }
    return 0;
}

function normalizeReleases(raw) {
    if (!Array.isArray(raw)) return [];
    return raw
        .filter(release => release && !release.draft && parseVersion(release.tag_name))
        .map(release => ({
            version: normalizeVersion(release.tag_name),
            tag: `v${normalizeVersion(release.tag_name)}`,
            name: String(release.name || release.tag_name || '').slice(0, 200),
            body: String(release.body || '').slice(0, 4000),
            prerelease: !!release.prerelease,
            publishedAt: release.published_at || null,
            htmlUrl: String(release.html_url || '').slice(0, 500),
            assets: Array.isArray(release.assets)
                ? release.assets
                    .filter(asset => asset && typeof asset.name === 'string'
                        && typeof asset.browser_download_url === 'string')
                    .map(asset => ({
                        name: asset.name.slice(0, 200),
                        url: asset.browser_download_url.slice(0, 1000),
                    }))
                : [],
        }))
        .sort((a, b) => compareVersions(b.version, a.version));
}

async function fetchReleasesFromGitHub() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
        const response = await fetch(RELEASES_URL, {
            headers: {
                Accept: 'application/vnd.github+json',
                'User-Agent': 'celerity-xray-updater',
            },
            signal: controller.signal,
        });
        if (!response.ok) {
            throw new Error(`GitHub API returned HTTP ${response.status}`);
        }
        return normalizeReleases(await response.json());
    } finally {
        clearTimeout(timer);
    }
}

async function readCachedReleases() {
    if (!cache.isConnected()) return null;
    const raw = await cache.redis.get(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return {
        releases: Array.isArray(parsed.releases) ? parsed.releases : [],
        checkedAt: parsed.checkedAt || null,
    };
}

function isFresh(cached) {
    if (!cached?.checkedAt) return false;
    const age = Date.now() - new Date(cached.checkedAt).getTime();
    return Number.isFinite(age) && age >= 0 && age < FRESH_TTL_MS;
}

async function loadReleases({ force = false } = {}) {
    let cached = null;
    try {
        cached = await readCachedReleases();
    } catch (error) {
        logger.warn(`[Xray Update] Release cache read failed: ${error.message}`);
    }
    if (!force && isFresh(cached)) return { ...cached, error: null };

    try {
        const releases = await fetchReleasesFromGitHub();
        const checkedAt = new Date().toISOString();
        if (cache.isConnected()) {
            await cache.redis.setex(
                CACHE_KEY,
                CACHE_TTL_SECONDS,
                JSON.stringify({ releases, checkedAt })
            );
        }
        return { releases, checkedAt, error: null };
    } catch (error) {
        logger.warn(`[Xray Update] Release fetch failed: ${error.message}`);
        return {
            releases: cached?.releases || [],
            checkedAt: cached?.checkedAt || null,
            error: error.message,
        };
    }
}

/**
 * Release entry for the version list. Changelog bodies are intentionally left
 * out: with ~100 releases they dominate the payload, so the UI pulls the text
 * of a single release on demand through getReleaseChangelog().
 */
function publicRelease(release) {
    return {
        version: release.version,
        tag: release.tag,
        name: release.name,
        hasChangelog: !!release.body,
        prerelease: release.prerelease,
        publishedAt: release.publishedAt,
        htmlUrl: release.htmlUrl,
    };
}

async function getVersionInfo({ force = false } = {}) {
    const data = await loadReleases({ force });
    const stable = data.releases.find(release => !release.prerelease) || null;
    const prerelease = data.releases.find(release => release.prerelease) || null;
    return {
        latestVersion: stable?.version || null,
        latestPrereleaseVersion: prerelease?.version || null,
        releases: data.releases.map(publicRelease),
        checkedAt: data.checkedAt,
        error: data.error,
    };
}

async function getKnownRelease(version) {
    const target = normalizeVersion(version);
    if (!target) return null;
    const data = await loadReleases();
    return data.releases.find(release => release.version === target) || null;
}

async function getReleaseChangelog(version) {
    const release = await getKnownRelease(version);
    if (!release) return null;
    return {
        version: release.version,
        tag: release.tag,
        name: release.name,
        body: release.body,
        htmlUrl: release.htmlUrl,
    };
}

const ARCH_ASSETS = {
    x86_64: 'Xray-linux-64.zip',
    amd64: 'Xray-linux-64.zip',
    i386: 'Xray-linux-32.zip',
    i486: 'Xray-linux-32.zip',
    i586: 'Xray-linux-32.zip',
    i686: 'Xray-linux-32.zip',
    aarch64: 'Xray-linux-arm64-v8a.zip',
    arm64: 'Xray-linux-arm64-v8a.zip',
    armv7l: 'Xray-linux-arm32-v7a.zip',
    armv6l: 'Xray-linux-arm32-v6.zip',
    armv5l: 'Xray-linux-arm32-v5.zip',
    mips: 'Xray-linux-mips32.zip',
    mipsel: 'Xray-linux-mips32le.zip',
    mips64: 'Xray-linux-mips64.zip',
    mips64el: 'Xray-linux-mips64le.zip',
    ppc64: 'Xray-linux-ppc64.zip',
    ppc64le: 'Xray-linux-ppc64le.zip',
    riscv64: 'Xray-linux-riscv64.zip',
    s390x: 'Xray-linux-s390x.zip',
    loongarch64: 'Xray-linux-loong64.zip',
};

const FREEBSD_ARCH_ASSETS = {
    x86_64: 'Xray-freebsd-64.zip',
    amd64: 'Xray-freebsd-64.zip',
    i386: 'Xray-freebsd-32.zip',
    i486: 'Xray-freebsd-32.zip',
    i586: 'Xray-freebsd-32.zip',
    i686: 'Xray-freebsd-32.zip',
    aarch64: 'Xray-freebsd-arm64-v8a.zip',
    arm64: 'Xray-freebsd-arm64-v8a.zip',
    armv7: 'Xray-freebsd-arm32-v7a.zip',
    armv7l: 'Xray-freebsd-arm32-v7a.zip',
};

function selectReleaseAsset(release, architecture, osFamily = 'linux') {
    const assets = osFamily === 'freebsd' ? FREEBSD_ARCH_ASSETS : ARCH_ASSETS;
    const archiveName = assets[String(architecture || '').trim().toLowerCase()];
    if (!archiveName) return null;
    const digestName = `${archiveName}.dgst`;
    const archive = release?.assets?.find(asset => asset.name === archiveName);
    const digest = release?.assets?.find(asset => asset.name === digestName);
    if (!archive || !digest) return null;

    const expectedPrefix = `${RELEASE_DOWNLOAD_PREFIX}${release.tag}/`;
    if (archive.url !== `${expectedPrefix}${archiveName}` || digest.url !== `${expectedPrefix}${digestName}`) {
        return null;
    }
    return {
        archiveName,
        archiveUrl: archive.url,
        digestUrl: digest.url,
    };
}

function buildFreebsdUpdateScript({ release, asset, requestId }) {
    const target = normalizeVersion(release.tag);
    return `#!/bin/sh
set -eu
umask 077
TARGET=${shellQuote(target)}
ARCHIVE_URL=${shellQuote(asset.archiveUrl)}
DIGEST_URL=${shellQuote(asset.digestUrl)}
BIN="/usr/local/bin/xray"
CONFIG="/usr/local/etc/xray/config.json"
ASSET_DIR="/usr/local/share/xray-core"
BACKUP_ROOT=${shellQuote(`/var/lib/celerity-xray-updates/${requestId}`)}
TMP_DIR="$(mktemp -d /tmp/celerity-xray-update.XXXXXX)"
SWAPPED=0
OWN_BACKUP=0

finish() {
    code=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$code" -ne 0 ]; then
        restored=1
        if [ "$SWAPPED" = "1" ]; then
            if install -m 0755 "$BACKUP_ROOT/xray" "$BIN.rollback" && mv -f "$BIN.rollback" "$BIN" && cp -p "$BACKUP_ROOT/config.json" "$CONFIG"; then
                echo "ROLLBACK: previous Xray binary restored"
            else
                restored=0
                echo "ROLLBACK ERROR: backup retained at $BACKUP_ROOT"
            fi
        fi
        if [ "$OWN_BACKUP" = "1" ] && [ "$restored" = "1" ]; then rm -rf "$BACKUP_ROOT"; fi
    fi
    if [ "$OWN_BACKUP" = "1" ]; then rm -f "$BIN.new" "$BIN.rollback"; fi
    rm -rf "$TMP_DIR"
    exit "$code"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

for command in curl unzip sha256 service install pgrep; do
    command -v "$command" >/dev/null 2>&1 || { echo "ERROR: required command not found: $command"; exit 1; }
done
[ -x "$BIN" ] || { echo "ERROR: Xray is not installed"; exit 1; }
[ -f "$CONFIG" ] || { echo "ERROR: Xray config not found"; exit 1; }
[ ! -e "$BACKUP_ROOT/xray" ] || { echo "ERROR: update backup already exists"; exit 1; }
mkdir -p "$BACKUP_ROOT"
OWN_BACKUP=1
cp -p "$BIN" "$BACKUP_ROOT/xray"
cp -p "$CONFIG" "$BACKUP_ROOT/config.json"
if service xray status >/dev/null 2>&1; then
    touch "$BACKUP_ROOT/was-active"
    pgrep -x xray >"$BACKUP_ROOT/previous-pids" || true
fi
# The pkg keeps owning this path. Pin it after verification so a later pkg
# upgrade cannot silently replace the panel-managed official binary.
if command -v pkg >/dev/null 2>&1; then
    case "$(pkg which -qo "$BIN" 2>/dev/null || true)" in
        security/xray-core|net/xray-core)
            PKG_LOCK="$(pkg query '%k' xray-core)"
            case "$PKG_LOCK" in 0|1) ;; *) echo "ERROR: cannot read xray-core package lock"; exit 1 ;; esac
            printf '%s\\n' "$PKG_LOCK" >"$BACKUP_ROOT/pkg-lock-state"
            ;;
    esac
fi

curl -fL --connect-timeout 15 --max-time 300 "$ARCHIVE_URL" -o "$TMP_DIR/xray.zip"
curl -fL --connect-timeout 15 --max-time 60 "$DIGEST_URL" -o "$TMP_DIR/xray.zip.dgst"
EXPECTED="$(awk '/^SHA2-256=/{print $2; exit}' "$TMP_DIR/xray.zip.dgst")"
printf '%s\\n' "$EXPECTED" | grep -Eq '^[0-9a-fA-F]{64}$' || { echo "ERROR: SHA-256 digest missing"; exit 1; }
ACTUAL="$(sha256 -q "$TMP_DIR/xray.zip")"
[ "$ACTUAL" = "$EXPECTED" ] || { echo "ERROR: Xray archive checksum mismatch"; exit 1; }
echo "CHECKSUM: verified"
mkdir -p "$TMP_DIR/unpack"
unzip -q "$TMP_DIR/xray.zip" -d "$TMP_DIR/unpack"
NEW_BIN="$TMP_DIR/unpack/xray"
[ -s "$NEW_BIN" ] || { echo "ERROR: Xray binary missing from archive"; exit 1; }
chmod 0755 "$NEW_BIN"
NEW_VERSION="$("$NEW_BIN" version 2>/dev/null | awk 'NR==1 {print $2}')"
NEW_VERSION="\${NEW_VERSION#v}"
[ "$NEW_VERSION" = "$TARGET" ] || { echo "ERROR: downloaded Xray version does not match target"; exit 1; }
TEST_CONFIG="$CONFIG"
if [ -s "$BACKUP_ROOT/candidate-config.json" ]; then TEST_CONFIG="$BACKUP_ROOT/candidate-config.json"; fi
if ! XRAY_LOCATION_ASSET="$ASSET_DIR" "$NEW_BIN" run -test -config "$TEST_CONFIG" >"$TMP_DIR/config-test.log" 2>&1; then
    if ! XRAY_LOCATION_ASSET="$ASSET_DIR" "$NEW_BIN" -test -config "$TEST_CONFIG" >>"$TMP_DIR/config-test.log" 2>&1; then
        echo "ERROR: config is incompatible with Xray $TARGET"
        exit 1
    fi
fi
echo "CONFIG: compatible with Xray $TARGET"
install -m 0755 "$NEW_BIN" "$BIN.new"
mv -f "$BIN.new" "$BIN"
SWAPPED=1
echo "SWAPPED=1"
INSTALLED_VERSION="$("$BIN" version 2>/dev/null | awk 'NR==1 {print $2}')"
INSTALLED_VERSION="\${INSTALLED_VERSION#v}"
[ "$INSTALLED_VERSION" = "$TARGET" ] || { echo "ERROR: installed version does not match target"; exit 1; }
echo "UPDATED_VERSION=$INSTALLED_VERSION"
echo "BACKUP_ROOT=$BACKUP_ROOT"
`;
}

function buildUpdateScript({ release, asset, requestId, osFamily = 'linux' }) {
    if (!release || !parseVersion(release.tag) || !TASK_ID_RE.test(requestId)) {
        throw new Error('Invalid Xray update parameters');
    }
    if (!asset || !asset.archiveUrl || !asset.digestUrl) {
        throw new Error('Missing Xray release assets');
    }

    if (osFamily === 'freebsd') return buildFreebsdUpdateScript({ release, asset, requestId });

    const target = normalizeVersion(release.tag);
    const archiveUrl = shellQuote(asset.archiveUrl);
    const digestUrl = shellQuote(asset.digestUrl);
    const backupRoot = `/var/lib/celerity-xray-updates/${requestId}`;

    return `#!/bin/bash
set -Eeuo pipefail

TARGET=${shellQuote(target)}
ARCHIVE_URL=${archiveUrl}
DIGEST_URL=${digestUrl}
BIN="/usr/local/bin/xray"
CONFIG="/usr/local/etc/xray/config.json"
BRIDGE_CONFIG="/usr/local/etc/xray-bridge/config.json"
BACKUP_ROOT=${shellQuote(backupRoot)}
TMP_DIR="$(mktemp -d /tmp/celerity-xray-update.XXXXXX)"
SWAPPED=0

cleanup_tmp() {
    rm -rf "$TMP_DIR"
}

# The binary is swapped by rename while the old process keeps running from its
# own inode, so restoring the file is enough here: the service is restarted
# once later, by the panel-driven configuration sync.
rollback() {
    local code=$?
    trap - ERR HUP INT TERM
    set +e
    if [ "$SWAPPED" = "1" ] && [ -x "$BACKUP_ROOT/xray" ]; then
        install -m 0755 "$BACKUP_ROOT/xray" "$BIN"
        [ -f "$BACKUP_ROOT/config.json" ] && cp -a "$BACKUP_ROOT/config.json" "$CONFIG"
        echo "ROLLBACK: previous Xray binary restored"
    fi
    rm -rf "$BACKUP_ROOT"
    cleanup_tmp
    exit "$code"
}

trap cleanup_tmp EXIT
trap rollback ERR HUP INT TERM

for command in curl unzip sha256sum systemctl; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "ERROR: required command not found: $command"
        exit 1
    }
done
[ -x "$BIN" ] || { echo "ERROR: Xray is not installed"; exit 1; }
[ -f "$CONFIG" ] || { echo "ERROR: Xray config not found at $CONFIG"; exit 1; }

mkdir -p "$BACKUP_ROOT"
cp -a "$BIN" "$BACKUP_ROOT/xray"
cp -a "$CONFIG" "$BACKUP_ROOT/config.json"
if systemctl is-active --quiet xray; then
    touch "$BACKUP_ROOT/was-active"
fi

curl -fL --connect-timeout 15 --max-time 300 "$ARCHIVE_URL" -o "$TMP_DIR/xray.zip"
curl -fL --connect-timeout 15 --max-time 60 "$DIGEST_URL" -o "$TMP_DIR/xray.zip.dgst"
EXPECTED="$(awk '/^SHA2-256=/{print $2; exit}' "$TMP_DIR/xray.zip.dgst")"
[ -n "$EXPECTED" ] || { echo "ERROR: SHA-256 digest missing"; exit 1; }
ACTUAL="$(sha256sum "$TMP_DIR/xray.zip" | awk '{print $1}')"
[ "$ACTUAL" = "$EXPECTED" ] || { echo "ERROR: Xray archive checksum mismatch"; exit 1; }
echo "CHECKSUM: verified"

mkdir -p "$TMP_DIR/unpack"
unzip -q "$TMP_DIR/xray.zip" -d "$TMP_DIR/unpack"
NEW_BIN="$TMP_DIR/unpack/xray"
[ -s "$NEW_BIN" ] || { echo "ERROR: Xray binary missing from archive"; exit 1; }
chmod 0755 "$NEW_BIN"

NEW_VERSION="$("$NEW_BIN" version 2>/dev/null | awk 'NR==1 {print $2}')"
NEW_VERSION="\${NEW_VERSION#v}"
[ "$NEW_VERSION" = "$TARGET" ] || {
    echo "ERROR: downloaded version $NEW_VERSION does not match target $TARGET"
    exit 1
}

test_config() {
    if ! XRAY_LOCATION_ASSET=/usr/local/share/xray "$NEW_BIN" run -test -config "$1" >"$TMP_DIR/config-test.log" 2>&1; then
        if ! XRAY_LOCATION_ASSET=/usr/local/share/xray "$NEW_BIN" -test -config "$1" >>"$TMP_DIR/config-test.log" 2>&1; then
            cat "$TMP_DIR/config-test.log"
            echo "ERROR: $2 is incompatible with Xray $TARGET"
            exit 1
        fi
    fi
    echo "CONFIG: $2 is compatible with Xray $TARGET"
}

# The panel uploads the configs its next sync will push; they are what has
# to run on the new core. Without them the configs on disk are checked.
if [ -f "$BACKUP_ROOT/candidate-config.json" ]; then
    test_config "$BACKUP_ROOT/candidate-config.json" "generated config"
else
    test_config "$CONFIG" "current config"
fi
if [ -f "$BACKUP_ROOT/candidate-bridge.json" ]; then
    test_config "$BACKUP_ROOT/candidate-bridge.json" "generated cascade bridge config"
elif systemctl is-active --quiet xray-bridge && [ -f "$BRIDGE_CONFIG" ]; then
    test_config "$BRIDGE_CONFIG" "cascade bridge config"
fi

# Atomic rename; a running Xray keeps serving from the old inode until the
# configuration sync restarts it, so the whole change costs one restart.
install -m 0755 "$NEW_BIN" "$BIN.new"
mv -f "$BIN.new" "$BIN"
SWAPPED=1
echo "SWAPPED=1"

INSTALLED_VERSION="$("$BIN" version 2>/dev/null | awk 'NR==1 {print $2}')"
INSTALLED_VERSION="\${INSTALLED_VERSION#v}"
[ "$INSTALLED_VERSION" = "$TARGET" ] || {
    echo "ERROR: installed version $INSTALLED_VERSION does not match target $TARGET"
    exit 1
}

trap - ERR HUP INT TERM
echo "UPDATED_VERSION=$INSTALLED_VERSION"
echo "BACKUP_ROOT=$BACKUP_ROOT"
`;
}

function buildRollbackScript(requestId, osFamily = 'linux') {
    if (!TASK_ID_RE.test(requestId)) throw new Error('Invalid Xray update task id');
    const backupRoot = `/var/lib/celerity-xray-updates/${requestId}`;
    if (osFamily === 'freebsd') {
        return `#!/bin/sh
set -eu
BACKUP_ROOT=${shellQuote(backupRoot)}
BIN="/usr/local/bin/xray"
CONFIG="/usr/local/etc/xray/config.json"
[ -x "$BACKUP_ROOT/xray" ] || { echo "ERROR: rollback binary not found"; exit 1; }
if service xray status >/dev/null 2>&1; then
    service xray stop </dev/null >/dev/null 2>&1
fi
install -m 0755 "$BACKUP_ROOT/xray" "$BIN.rollback"
mv -f "$BIN.rollback" "$BIN"
cp -p "$BACKUP_ROOT/config.json" "$CONFIG"
if [ -f "$BACKUP_ROOT/pkg-lock-state" ]; then
    case "$(cat "$BACKUP_ROOT/pkg-lock-state")" in
        1) pkg lock -y xray-core >/dev/null ;;
        0) pkg unlock -y xray-core >/dev/null ;;
        *) echo "ERROR: invalid saved package lock state"; exit 1 ;;
    esac
fi
if [ -f "$BACKUP_ROOT/was-active" ]; then
    sysrc xray_enable=YES >/dev/null 2>&1 || echo "WARN: could not enable Xray autostart"
    service xray start </dev/null >/dev/null 2>&1
    sleep 2
    service xray status >/dev/null 2>&1
fi
rm -rf "$BACKUP_ROOT"
echo "ROLLBACK: previous Xray version restored"
`;
    }
    return `#!/bin/bash
set -euo pipefail
BACKUP_ROOT=${shellQuote(backupRoot)}
BIN="/usr/local/bin/xray"
CONFIG="/usr/local/etc/xray/config.json"
[ -x "$BACKUP_ROOT/xray" ] || { echo "ERROR: rollback binary not found"; exit 1; }
systemctl stop xray >/dev/null 2>&1 || true
install -m 0755 "$BACKUP_ROOT/xray" "$BIN"
[ -f "$BACKUP_ROOT/config.json" ] && cp -a "$BACKUP_ROOT/config.json" "$CONFIG"
if [ -f "$BACKUP_ROOT/was-active" ]; then
    systemctl enable xray >/dev/null 2>&1 || echo "WARN: could not enable Xray autostart"
    systemctl start xray
    sleep 2
    systemctl is-active --quiet xray
fi
rm -rf "$BACKUP_ROOT"
echo "ROLLBACK: previous Xray version restored"
`;
}

function buildCleanupScript(requestId) {
    if (!TASK_ID_RE.test(requestId)) throw new Error('Invalid Xray update task id');
    return `rm -rf ${shellQuote(`/var/lib/celerity-xray-updates/${requestId}`)}`;
}

function buildVerificationScript(requestId, version, osFamily = 'linux') {
    if (!TASK_ID_RE.test(requestId) || !parseVersion(version)) throw new Error('Invalid Xray verification parameters');
    const backupRoot = `/var/lib/celerity-xray-updates/${requestId}`;
    if (osFamily === 'freebsd') {
        return `#!/bin/sh
set -eu
BACKUP_ROOT=${shellQuote(backupRoot)}
VERSION="$(/usr/local/bin/xray version 2>/dev/null | awk 'NR==1 {print $2}')"
VERSION="\${VERSION#v}"
echo "VERSION=$VERSION"
[ "$VERSION" = ${shellQuote(normalizeVersion(version))} ]
if [ -f "$BACKUP_ROOT/was-active" ]; then
    NEED_RESTART=0
    if ! service xray status >/dev/null 2>&1; then NEED_RESTART=1; fi
    # The configuration sync normally restarts the rc.d service. If it skipped
    # an unchanged config, a surviving old pid is still executing the old inode.
    if [ -f "$BACKUP_ROOT/previous-pids" ]; then
        while IFS= read -r old_pid; do
            case "$old_pid" in ''|*[!0-9]*) continue ;; esac
            if kill -0 "$old_pid" 2>/dev/null; then NEED_RESTART=1; fi
        done <"$BACKUP_ROOT/previous-pids"
    fi
    if [ "$NEED_RESTART" = "1" ]; then
        echo "RESTART: activating the new Xray binary"
        service xray restart </dev/null >/dev/null 2>&1
        sleep 2
    fi
    service xray status >/dev/null 2>&1
    sysrc xray_enable=YES >/dev/null 2>&1 || echo "WARN: could not enable Xray autostart"
fi
if [ -f "$BACKUP_ROOT/pkg-lock-state" ]; then
    pkg lock -y xray-core >/dev/null
    [ "$(pkg query '%k' xray-core)" = "1" ]
    echo "PKG: xray-core locked against automatic replacement"
fi
`;
    }
    return `
VERSION="$(xray version 2>/dev/null | awk 'NR==1 {print $2}')"
VERSION="\${VERSION#v}"
echo "VERSION=$VERSION"
[ "$VERSION" = ${shellQuote(normalizeVersion(version))} ]
if [ -f ${shellQuote(`${backupRoot}/was-active`)} ]; then
    MAIN_PID="$(systemctl show -p MainPID --value xray 2>/dev/null || echo 0)"
    if [ -n "$MAIN_PID" ] && [ "$MAIN_PID" != "0" ]; then
        case "$(readlink "/proc/$MAIN_PID/exe" 2>/dev/null || true)" in
            *"(deleted)"*)
                echo "RESTART: activating the new Xray binary"
                systemctl restart xray
                sleep 2
                ;;
        esac
    fi
    systemctl is-active --quiet xray
    systemctl enable xray >/dev/null 2>&1 || echo "WARN: could not enable Xray autostart"
fi
`;
}

function appendLog(task, message) {
    const text = String(message || '').trim();
    if (!text) return;
    for (const line of text.split(/\r?\n/)) {
        task.logs.push(line.slice(0, 1000));
    }
    if (task.logs.length > 300) {
        task.logs.splice(0, task.logs.length - 300);
    }
}

function taskSnapshot(task) {
    if (!task) return { state: 'idle' };
    return {
        id: task.id,
        nodeId: task.nodeId,
        state: task.state,
        step: task.step,
        currentVersion: task.currentVersion,
        targetVersion: task.targetVersion,
        error: task.error,
        rollbackSucceeded: task.rollbackSucceeded,
        nodeUnchanged: task.nodeUnchanged,
        logs: [...task.logs],
        startedAt: task.startedAt,
        finishedAt: task.finishedAt,
    };
}

function getTask(nodeId) {
    return taskSnapshot(tasks.get(String(nodeId)));
}

/**
 * State and step only; avoids copying the log buffer on frequent polls.
 */
function getTaskProgress(nodeId) {
    const task = tasks.get(String(nodeId));
    return task ? { state: task.state, step: task.step } : { state: 'idle', step: null };
}

/**
 * Decide, without SSH, which nodes can take `release` in a bulk run.
 * @param {Array<Object>} nodes - lean HyNode docs (type, status, xrayVersion, ssh, xray)
 * @param {Object} release - known release entry
 * @param {Map<string, Array>} nodeLinks - node id -> cascade links its core has to run
 * @returns {Array<{nodeId: string, ready: boolean, reason: string|null, warnings: string[]}>}
 */
function bulkPreview(nodes, release, nodeLinks = new Map()) {
    const vlessEncryption = require('../utils/vlessEncryption');
    const cascadeService = require('./cascadeService');
    return (nodes || []).map((node) => {
        const nodeId = String(node._id);
        const storedVersion = normalizeVersion(node.xrayVersion);
        const result = { nodeId, ready: false, reason: null, warnings: [] };

        let reason = null;
        if (node.type !== 'xray') {
            reason = 'Not an Xray node';
        } else if (!node.ssh?.password && !node.ssh?.privateKey) {
            reason = 'SSH credentials are required';
        } else if (storedVersion && storedVersion === release.version) {
            reason = `Already on ${release.version}`;
        } else if (nodeSetupLock.holder(nodeId)) {
            reason = `Node is busy: ${nodeSetupLock.holder(nodeId)} is running`;
        } else if (node.status === 'offline' && node.cascadeRole !== 'bridge') {
            // Bridges are never health-checked and always stay 'offline'.
            reason = 'Node is offline';
        } else {
            reason = vlessEncryption.versionError(node.xray, release.version, node.name)
                || (nodeLinks.get(nodeId) || [])
                    .map(link => cascadeService.linkVersionError(link, node, release.version))
                    .find(Boolean)
                || null;
        }

        if (reason) {
            result.reason = reason;
            return result;
        }
        result.ready = true;
        if (node.status === 'error') result.warnings.push('Node is in error state');
        if (!storedVersion) result.warnings.push('Current Xray version is unknown');
        else if (compareVersions(release.version, storedVersion) < 0) result.warnings.push(`Downgrade from ${storedVersion}`);
        return result;
    });
}

function scheduleTaskCleanup(nodeId, taskId) {
    const timer = setTimeout(() => {
        const task = tasks.get(String(nodeId));
        if (task?.id === taskId && task.state !== 'running') {
            tasks.delete(String(nodeId));
        }
    }, TASK_TTL_MS);
    timer.unref?.();
}

async function execRequired(conn, command, label) {
    const result = await nodeSetup.execSSH(conn, command);
    if (!result.success) {
        const error = new Error(`${label} failed`);
        error.remoteOutput = result.output || result.error || '';
        throw error;
    }
    return result.output || '';
}

function parsePreflight(output) {
    const architecture = output.match(/^ARCH=(.+)$/m)?.[1]?.trim() || '';
    const version = normalizeVersion(output.match(/^VERSION=(.+)$/m)?.[1]?.trim() || '');
    const os = output.match(/^OS=(.+)$/m)?.[1]?.trim() || '';
    const active = output.match(/^SERVICE_ACTIVE=([01])$/m)?.[1];
    return { architecture, version, os, serviceActive: active === undefined ? null : active === '1' };
}

async function detectInstalledVersion(node, { forceSsh = false } = {}) {
    if (!node || node.type !== 'xray') return '';
    const storedVersion = normalizeVersion(node.xrayVersion);

    if (node.xray?.agentToken) {
        try {
            const syncService = require('./syncService');
            const response = await syncService._agentRequest(node, 'GET', '/info');
            const version = normalizeVersion(response?.data?.xray_version);
            if (version) {
                await HyNode.updateOne({ _id: node._id }, { $set: { xrayVersion: version } });
                return version;
            }
        } catch (error) {
            logger.debug(`[Xray Update] Agent version lookup failed for ${node.name}: ${error.message}`);
        }
    }

    if (storedVersion && !forceSsh) return storedVersion;
    if (!node.ssh?.password && !node.ssh?.privateKey) return storedVersion;

    let conn;
    try {
        conn = await nodeSetup.connectSSH(node);
        const output = await execRequired(
            conn,
            `xray version 2>/dev/null | awk 'NR==1 {print $2}'`,
            'Xray version detection'
        );
        const version = normalizeVersion(output.trim());
        if (version) {
            await HyNode.updateOne({ _id: node._id }, { $set: { xrayVersion: version } });
            return version;
        }
    } catch (error) {
        logger.debug(`[Xray Update] SSH version lookup failed for ${node.name}: ${error.message}`);
    } finally {
        if (conn) conn.end();
    }
    return storedVersion;
}

/**
 * Upload the configs the post-update sync will push, so the update script
 * tests them instead of the ones on disk (which may still use syntax the new
 * core dropped and the sync is about to replace). A config that cannot be
 * built is skipped: the script then tests the file on disk.
 */
async function stageCandidateConfigs(conn, node, release, task) {
    const cascadeService = require('./cascadeService');
    const syncService = require('./syncService');
    const dir = `/var/lib/celerity-xray-updates/${task.id}`;
    const candidates = [];
    if (node.cascadeRole !== 'bridge') {
        try {
            candidates.push(['candidate-config.json', await syncService.buildXrayConfigCandidate(node, release.version)]);
        } catch (error) {
            appendLog(task, `WARN: could not build the node config for the test, checking the one on disk: ${error.message}`);
        }
    }
    try {
        const bridgeConfig = await cascadeService.buildBridgeServiceConfig(node);
        if (bridgeConfig) candidates.push(['candidate-bridge.json', bridgeConfig]);
    } catch (error) {
        appendLog(task, `WARN: could not build the cascade bridge config for the test: ${error.message}`);
    }
    if (candidates.length === 0) return;

    await execRequired(conn, `mkdir -p -m 700 ${shellQuote(dir)}`, 'Candidate config staging');
    for (const [name, content] of candidates) {
        await nodeSetup.uploadFile(conn, content, `${dir}/${name}`, 0o600);
    }
}

async function synchronizeNode(node, report) {
    const cascadeService = require('./cascadeService');
    if (node.cascadeRole !== 'bridge') {
        const syncService = require('./syncService');
        const synced = await syncService.updateXrayNodeConfig(node, { lockHeld: true, report });
        if (!synced || node.cascadeRole !== 'relay') return synced;
    }
    // Bridges and relays also run xray-bridge, which only a link deploy rewrites.
    const errors = await cascadeService.redeployAllLinksForNode(node._id, {
        asBridgeOnly: node.cascadeRole === 'relay',
    });
    if (errors.length > 0) {
        if (report) report.error = `cascade redeploy failed: ${errors.join('; ')}`;
        return false;
    }
    return true;
}

async function runVersionChange(task, release) {
    let conn = null;
    let changed = false;
    let rollbackSucceeded = false;
    let osFamily = 'linux';
    let originalStatus;
    try {
        task.step = 'preflight';
        const node = await HyNode.findById(task.nodeId);
        if (!node) throw new Error('Node not found');
        if (node.type !== 'xray') throw new Error('Node is not an Xray node');
        originalStatus = node.status;
        osFamily = nodeOsFamily(node);
        if (!node.ssh?.password && !node.ssh?.privateKey) {
            throw new Error('SSH credentials are required');
        }

        conn = await nodeSetup.connectSSH(node);
        // A missing core is reported below instead of failing the script, so
        // the operator gets a reason rather than "Xray preflight failed".
        const preflightOutput = await execRequired(conn, `
ARCH="$(uname -m)"
OS="$(uname -s)"
echo "OS=$OS"
if [ "$OS" = FreeBSD ]; then
    if service xray status >/dev/null 2>&1; then echo "SERVICE_ACTIVE=1"; else echo "SERVICE_ACTIVE=0"; fi
fi
VERSION="$(xray version 2>/dev/null | awk 'NR==1 {print $2}')"
echo "ARCH=$ARCH"
echo "VERSION=$VERSION"
`, 'Xray preflight');
        const preflight = parsePreflight(preflightOutput);
        if (preflight.os && !/^(linux|freebsd)$/i.test(preflight.os)) throw new Error('Unsupported Xray node OS');
        if (preflight.os) {
            osFamily = preflight.os.toLowerCase();
            if (nodeOsFamily(node) !== osFamily) {
                await HyNode.updateOne({ _id: node._id }, { $set: { osFamily } });
                node.osFamily = osFamily;
            }
        }
        if (osFamily === 'freebsd' && (!preflight.serviceActive || ['bridge', 'relay'].includes(node.cascadeRole))) {
            throw new Error('FreeBSD version changes require a running Xray node without a bridge service');
        }
        if (!preflight.version) {
            throw new Error('Xray is not installed on this node — run the initial setup first');
        }
        task.currentVersion = preflight.version;
        appendLog(task, `Current Xray version: ${preflight.version}`);

        const asset = selectReleaseAsset(release, preflight.architecture, osFamily);
        if (!asset) {
            throw new Error(`Release ${release.tag} has no verified asset for ${preflight.architecture || 'this architecture'}`);
        }

        await stageCandidateConfigs(conn, node, release, task);

        task.step = 'download';
        appendLog(task, `Installing Xray ${release.tag} for ${preflight.architecture}`);
        const updateOutput = await execRequired(
            conn,
            buildUpdateScript({ release, asset, requestId: task.id, osFamily }),
            'Xray version change'
        );
        changed = true;
        appendLog(task, updateOutput);
        conn.end();
        conn = null;
        // The sync below filters cascade links by the stored version.
        await HyNode.updateOne({ _id: task.nodeId }, { $set: { xrayVersion: release.version } });

        task.step = 'sync';
        const freshNode = await HyNode.findById(task.nodeId);
        const syncReport = {};
        const synchronized = await synchronizeNode(freshNode, syncReport);
        if (!synchronized) {
            throw new Error(`Node configuration synchronization failed: ${syncReport.error || 'unknown reason'}`);
        }
        // A rollback would not fix the far end of a link; failed links are marked as errors.
        for (const cascadeError of syncReport.cascadeErrors || []) {
            appendLog(task, `WARN: cascade link redeploy failed: ${cascadeError}`);
        }

        const manualLinks = await require('../models/cascadeLinkModel')
            .countDocuments({ bridgeNode: task.nodeId, manualBridge: true, active: true })
            .catch(() => 0);
        if (manualLinks > 0) {
            appendLog(task, 'WARN: xray-bridge on this node is maintained manually, restart it to run the new version: systemctl restart xray-bridge');
        }

        task.step = 'verify';
        conn = await nodeSetup.connectSSH(freshNode);
        // The swap keeps a running Xray alive on the replaced inode, so the
        // configuration sync above is what activates the new binary. If that
        // restart silently failed, /proc/<pid>/exe still points at the deleted
        // file and the service is restarted here as a fallback.
        const verifyOutput = await execRequired(conn, buildVerificationScript(task.id, release.version, osFamily), 'Xray verification');
        appendLog(task, verifyOutput);
        await HyNode.updateOne(
            { _id: task.nodeId },
            {
                $set: {
                    xrayVersion: release.version,
                    status: freshNode.cascadeRole === 'bridge' ? freshNode.status : 'online',
                    lastError: '',
                    lastSync: new Date(),
                    healthFailures: 0,
                },
            }
        );
        await invalidateNodesCache();
        try {
            await execRequired(conn, buildCleanupScript(task.id), 'Xray backup cleanup');
        } catch (err) {
            appendLog(task, `WARN: update backup retained: ${err.message}`);
        }

        task.state = 'done';
        task.step = 'done';
        appendLog(task, `Xray ${release.tag} is running`);
    } catch (error) {
        appendLog(task, error.remoteOutput);
        appendLog(task, `ERROR: ${error.message}`);

        // The remote script swaps the binary only after printing SWAPPED=1 and
        // restores it through its own trap, so a failure inside the script can
        // still leave the node healthy. Trust those markers instead of
        // reporting a rollback failure the operator would have to chase.
        const remoteOutput = String(error.remoteOutput || '');
        const swappedRemotely = /^SWAPPED=1$/m.test(remoteOutput);
        let nodeUnchanged = !changed && !swappedRemotely;
        if (!changed && swappedRemotely) {
            rollbackSucceeded = /ROLLBACK: previous Xray binary restored/.test(remoteOutput);
        }

        if (changed) {
            nodeUnchanged = false;
            task.step = 'rollback';
            try {
                if (!conn) {
                    const node = await HyNode.findById(task.nodeId);
                    conn = await nodeSetup.connectSSH(node);
                }
                const rollbackOutput = await execRequired(
                    conn,
                    buildRollbackScript(task.id, osFamily),
                    'Xray rollback'
                );
                appendLog(task, rollbackOutput);
                rollbackSucceeded = true;
                if (task.currentVersion) {
                    await HyNode.updateOne({ _id: task.nodeId }, { $set: { xrayVersion: task.currentVersion } });
                }
            } catch (rollbackError) {
                appendLog(task, rollbackError.remoteOutput);
                appendLog(task, `ROLLBACK ERROR: ${rollbackError.message}`);
            }
        }

        task.state = 'error';
        task.step = 'error';
        task.error = error.message;
        task.rollbackSucceeded = rollbackSucceeded;
        task.nodeUnchanged = nodeUnchanged;

        const status = nodeUnchanged || rollbackSucceeded ? (originalStatus || 'online') : 'error';
        let lastError;
        if (nodeUnchanged) {
            lastError = `Xray version change aborted before the node was modified: ${error.message}`;
        } else if (rollbackSucceeded) {
            lastError = `Xray version change failed; previous version restored: ${error.message}`;
        } else {
            lastError = `Xray version change failed: ${error.message}`;
        }
        await HyNode.updateOne(
            { _id: task.nodeId },
            { $set: { status, lastError, healthFailures: 0 } }
        ).catch(() => {});
        await invalidateNodesCache().catch(() => {});
        logger.error(`[Xray Update] Node ${task.nodeId}: ${lastError}`);
    } finally {
        if (conn) conn.end();
        nodeSetupLock.release(task.nodeId);
        task.finishedAt = new Date().toISOString();
        scheduleTaskCleanup(task.nodeId, task.id);
        if (typeof task.onFinish === 'function') {
            try {
                task.onFinish(taskSnapshot(task));
            } catch (error) {
                logger.warn(`[Xray Update] onFinish callback failed: ${error.message}`);
            }
        }
    }
}

async function startVersionChange(nodeId, version, { onFinish = null } = {}) {
    const key = String(nodeId);
    const existing = tasks.get(key);
    if (existing?.state === 'running') {
        const error = new Error('An Xray version change is already running for this node');
        error.statusCode = 409;
        throw error;
    }

    const release = await getKnownRelease(version);
    if (!release) {
        const error = new Error('Unknown Xray release');
        error.statusCode = 400;
        throw error;
    }

    const node = await HyNode.findById(key).select('name xray.vlessEncryption xray.extraInbounds.vlessEncryption').lean();
    const encryptionError = require('../utils/vlessEncryption')
        .versionError(node?.xray, release.version, node?.name);
    if (encryptionError) {
        const error = new Error(`${encryptionError}; disable it before switching to this release`);
        error.statusCode = 400;
        throw error;
    }
    const cascadeError = node
        ? await require('./cascadeService').nodeLinkVersionError(node, release.version)
        : null;
    if (cascadeError) {
        const error = new Error(`${cascadeError}; this release cannot run the node's cascade links`);
        error.statusCode = 400;
        throw error;
    }

    const task = {
        id: crypto.randomUUID(),
        nodeId: key,
        state: 'running',
        step: 'queued',
        currentVersion: null,
        targetVersion: release.version,
        error: null,
        rollbackSucceeded: false,
        nodeUnchanged: false,
        logs: [],
        startedAt: new Date().toISOString(),
        finishedAt: null,
        onFinish,
    };
    if (!nodeSetupLock.acquire(key, 'Xray version change')) {
        const error = new Error(`Node is busy: ${nodeSetupLock.holder(key)} is running`);
        error.statusCode = 409;
        throw error;
    }
    tasks.set(key, task);
    setImmediate(() => runVersionChange(task, release));
    return taskSnapshot(task);
}

/**
 * Write outbound servers of a generated config in the form the node's core
 * reads. The core is asked for its version only when it matters and is unknown.
 * @param {Object} config - Parsed Xray config object (mutated in place)
 * @param {Object} node - HyNode document
 * @param {string} [version] - target version instead of the installed one
 */
async function fitOutboundFormat(config, node, version = '') {
    if (!(config.outbounds || []).some(o => o.settings?.vnext || o.settings?.servers)) return;
    const known = version || node.xrayVersion || await detectInstalledVersion(node).catch(() => '');
    require('./configGenerator').flattenOutboundServers(config, known);
}

module.exports = {
    fitOutboundFormat,
    parseVersion,
    normalizeVersion,
    compareVersions,
    normalizeReleases,
    selectReleaseAsset,
    buildUpdateScript,
    buildRollbackScript,
    getVersionInfo,
    getKnownRelease,
    getReleaseChangelog,
    detectInstalledVersion,
    getTask,
    getTaskProgress,
    bulkPreview,
    startVersionChange,
    _test: {
        runVersionChange,
        buildVerificationScript,
    },
};
