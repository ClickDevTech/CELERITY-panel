/**
 * Cascade link actions shared by all views and the inspector.
 * Each action confirms destructive steps, shows an optimistic status,
 * reports the outcome with a toast and schedules follow-up refreshes.
 */

import { api, linkIdOf } from './api.js';
import { t } from './i18n.js';
import { toast, copyText } from '../ui/dom.js';

/** Extra confirmation text for bridges whose own Xray the deploy will stop. */
export function oldXrayWarning(names) {
    return names.length ? `\n\n${t('map.oldXray.warning', { names: names.join(', ') })}` : '';
}

/** Follow-ups the operator has to know about after a deploy or removal. */
export function reportOutcome(res) {
    for (const item of (res && res.oldXray) || []) {
        if (item.disabled) toast(t('map.oldXray.stopped', { name: item.node }), 'success');
        else toast(t('map.oldXray.kept', { name: item.node, reason: item.reason }), 'warning');
    }
    if (res && res.warning) toast(res.warning, 'warning');
    if (res && res.manualCleanup) window.prompt(t('map.manual.cleanup'), res.manualCleanup);
}

export function createActions(store, hooks = {}) {
    const busy = new Set();

    function linkOf(edgeId) {
        return store.index.links.get(edgeId) || null;
    }

    async function run(edgeId, { confirmText, optimistic, call, success, failure, affected }) {
        const link = linkOf(edgeId);
        const id = linkIdOf(edgeId);
        if (!link || !id) return false;
        if (busy.has(edgeId)) return false;

        busy.add(edgeId);
        const targets = affected || [edgeId];
        const prev = new Map();
        try {
            const prompt = typeof confirmText === 'function' ? await confirmText(id) : confirmText;
            if (prompt && !window.confirm(prompt)) return false;
            if (optimistic) {
                for (const e of targets) prev.set(e, store.setLinkStatus(e, optimistic));
            }
            const res = await call(id, link);
            if (success) {
                const msg = typeof success === 'function' ? success(res) : success;
                toast(msg, res && res.healthy === false ? 'warning' : 'success');
            }
            for (const e of targets) store.clearLinkStatus(e, null);
            reportOutcome(res);
            await store.refresh();
            store.pokeSoon();
            return true;
        } catch (err) {
            for (const e of targets) store.clearLinkStatus(e, prev.get(e));
            toast(`${failure || t('networkError')}: ${err.message}`, 'error');
            store.refresh();
            return false;
        } finally {
            busy.delete(edgeId);
        }
    }

    /** Names of bridges in `edgeIds` whose own Xray a deploy would stop. */
    function stoppedXray(edgeIds) {
        const { model, index } = store;
        const names = edgeIds.map(linkOf)
            .filter(l => l && model.stopsOldXray(index, l.target, l))
            .map(l => model.nodeOf(index, l.target).label);
        return [...new Set(names)];
    }

    const chainLinks = edgeId => Array.from(store.model.related(store.index, 'link', edgeId).links)
        .filter(e => store.index.links.has(e));

    return {
        isBusy: edgeId => busy.has(edgeId),

        deploy: edgeId => run(edgeId, {
            confirmText: () => t('confirmDeploy') + oldXrayWarning(stoppedXray([edgeId])),
            optimistic: 'syncing',
            call: id => api.deployLink(id),
            success: t('deploySuccess'),
            failure: t('deployFailed'),
        }),

        deployChain: edgeId => run(edgeId, {
            confirmText: () => t('confirmDeployChain') + oldXrayWarning(stoppedXray(chainLinks(edgeId))),
            optimistic: 'syncing',
            affected: chainLinks(edgeId),
            call: id => api.deployChain(id),
            success: res => `${t('chainDeploySuccess')}: ${Number(res && res.deployed) || 0} ${t('nodes')}`,
            failure: t('chainDeployFailed'),
        }),

        undeploy: edgeId => run(edgeId, {
            confirmText: t('confirmUndeploy'),
            optimistic: 'syncing',
            call: id => api.undeployLink(id),
            success: t('undeploySuccess'),
            failure: t('networkError'),
        }),

        remove: async edgeId => {
            let pins;
            const ok = await run(edgeId, {
                confirmText: async id => {
                    pins = (await api.deleteImpact(id)).pinnedListeners;
                    const names = pins.map(pin => pin.label || pin.inboundTag || pin.id).join(', ');
                    return names ? t('confirmDeleteLink') + '\n' + t('pinnedDeleteWarning', { names }) : t('confirmDeleteLink');
                },
                optimistic: 'syncing',
                call: id => api.deleteLink(id, pins.map(pin => pin.id)),
                success: t('deleteSuccess'),
                failure: t('networkError'),
            });
            if (ok && store.state.selection && store.state.selection.id === edgeId) store.select(null);
            return ok;
        },

        check: edgeId => run(edgeId, {
            call: id => api.checkHealth(id),
            success: res => (res && res.healthy
                ? t('map.toast.healthOk', { ms: res.latencyMs != null ? res.latencyMs : '—' })
                : t('map.toast.healthFail')),
            failure: t('networkError'),
        }),

        copyBridgeConfig: async edgeId => {
            const id = linkIdOf(edgeId);
            if (!id) return;
            try {
                const res = await api.bridgeConfig(id);
                const copied = await copyText(res.installScript);
                toast(copied ? t('map.manual.copied', { name: res.nodeName }) : t('map.manual.copyFailed'), copied ? 'success' : 'error');
                store.refresh();
            } catch (err) {
                toast(err.message, 'error');
            }
        },

        edit: edgeId => {
            const id = linkIdOf(edgeId);
            if (id && hooks.editLink) hooks.editLink(id);
        },

        reconnect: (edgeId, side) => {
            const id = linkIdOf(edgeId);
            if (id && hooks.reconnect) hooks.reconnect(id, edgeId, side === 'portal' ? 'portal' : 'bridge');
        },

        createLink: (sourceId, targetId) => {
            if (hooks.createLink) hooks.createLink(sourceId || null, targetId || null);
        },
    };
}
