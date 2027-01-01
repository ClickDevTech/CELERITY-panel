// Nodes page: activation, deletion, priority order, the "more" menu and the map tab.
(() => {
    const desk = window.CelerityDesk;
    const strings = desk.strings;
    const root = document.querySelector('.desk');
    const tbody = root.querySelector('#nodesTable tbody');
    const script = document.querySelector('script[data-network]');

    // ---------- Activation ----------
    const toggles = id => [...document.querySelectorAll(`[data-toggle-active="${id}"]`)];

    function setActiveUi(id, active, status) {
        const row = desk.allRows().find(item => item.dataset.open === id);
        if (!row) return;
        const toggle = row.querySelector('[data-toggle-active]');
        toggle.setAttribute('aria-checked', String(active));
        toggle.title = active ? strings.nodeDisableTitle : strings.nodeEnableTitle;
        row.querySelector('[data-off-badge]').hidden = active;
        if (status && !['virtual', 'cdn'].includes(row.dataset.type)) desk.setStatus(id, status);
        desk.refreshInspector();
    }

    async function toggleActive(id, active) {
        let serverStateApplied = false;
        setActiveUi(id, active);
        toggles(id).forEach(button => { button.disabled = true; });
        try {
            const response = await fetch(`/api/nodes/${id}/${active ? 'enable' : 'disable'}`, { method: 'POST', credentials: 'include' })
                .catch(() => { throw new Error(strings.nodeActiveNetworkError); });
            const data = await response.json().catch(() => ({}));
            const node = data.node && typeof data.node.active === 'boolean' ? data.node : null;
            if (!response.ok) {
                if (node) {
                    setActiveUi(id, node.active, node.status);
                    serverStateApplied = true;
                }
                throw new Error(data.error || strings.nodeActiveError);
            }
            const final = node ? node.active : active;
            setActiveUi(id, final, node && node.status);
            if (data.warning) window.showToast(strings.nodeActiveWarning.replace('{error}', data.warning), 'warning', 8000);
            else desk.toast(final ? strings.nodeEnabled : strings.nodeDisabled);
        } catch (error) {
            if (!serverStateApplied) setActiveUi(id, !active);
            window.showToast(error.message || strings.nodeActiveError, 'error', 8000);
        } finally {
            toggles(id).forEach(button => { button.disabled = false; });
        }
    }

    async function deleteNode(id) {
        if (!confirm(strings.confirmDelete)) return;
        try {
            const response = await fetch(`/api/nodes/${id}`, { method: 'DELETE', credentials: 'include' });
            if (response.ok) return location.reload();
            const data = await response.json().catch(() => ({}));
            desk.toast(data.error || strings.deleteError, 'error');
        } catch {
            desk.toast(strings.deleteError, 'error');
        }
    }

    document.addEventListener('click', event => {
        const toggle = event.target.closest('[data-toggle-active]');
        if (toggle) return void toggleActive(toggle.dataset.toggleActive, toggle.getAttribute('aria-checked') !== 'true');
        const remove = event.target.closest('[data-delete]');
        if (remove) {
            closeMore();
            deleteNode(remove.dataset.delete);
        }
    });

    // ---------- "More" menu ----------
    // Moved to <body> while open so that the scrolling list does not clip it.
    function closeMore() {
        document.querySelectorAll('.node-more-menu[data-node-more-open]').forEach(menu => {
            menu.removeAttribute('data-node-more-open');
            menu.hidden = true;
            menu.style.left = '';
            menu.style.top = '';
            const owner = menu.nodeMoreOwner;
            if (!owner) return;
            owner.querySelector('[data-node-more-toggle]').setAttribute('aria-expanded', 'false');
            owner.appendChild(menu);
        });
    }

    function openMore(toggle) {
        const owner = toggle.closest('.node-more');
        const menu = owner.querySelector('.node-more-menu');
        menu.nodeMoreOwner = owner;
        toggle.setAttribute('aria-expanded', 'true');
        document.body.appendChild(menu);
        menu.hidden = false;
        menu.setAttribute('data-node-more-open', '');
        const rect = toggle.getBoundingClientRect();
        const width = menu.offsetWidth || 240;
        const height = menu.offsetHeight || 0;
        menu.style.left = Math.min(Math.max(8, rect.right - width), Math.max(8, innerWidth - width - 8)) + 'px';
        const upwards = innerHeight - rect.bottom < height + 12 && rect.top > innerHeight - rect.bottom;
        menu.style.top = (upwards ? Math.max(8, rect.top - height - 6) : rect.bottom + 6) + 'px';
        menu.querySelector('[role=menuitem]')?.focus({ preventScroll: true });
    }

    document.addEventListener('click', event => {
        const toggle = event.target.closest('[data-node-more-toggle]');
        if (toggle) {
            event.preventDefault();
            const wasOpen = toggle.getAttribute('aria-expanded') === 'true';
            closeMore();
            if (!wasOpen) openMore(toggle);
        } else if (!event.target.closest('.node-more-menu')) {
            closeMore();
        }
    });
    document.addEventListener('keydown', event => {
        const menu = document.querySelector('.node-more-menu[data-node-more-open]');
        if (!menu) return;
        if (event.key === 'Escape' || event.key === 'Tab') {
            const toggle = menu.nodeMoreOwner.querySelector('[data-node-more-toggle]');
            closeMore();
            toggle.focus();
        } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            const items = [...menu.querySelectorAll('[role=menuitem]')];
            const next = items.indexOf(document.activeElement) + (event.key === 'ArrowDown' ? 1 : -1);
            items[(next + items.length) % items.length].focus();
        }
    });
    window.addEventListener('resize', closeMore);
    window.addEventListener('scroll', closeMore, true);

    // ---------- Priority order ----------
    // Positions are only meaningful for the complete list in priority order.
    let locked = false;
    let saved = desk.allRows();
    let sortable = null;
    let saving = Promise.resolve();
    let debounce;

    const handles = () => [...tbody.querySelectorAll('.reorder')];

    function titles() {
        desk.allRows().forEach((row, i) => {
            const handle = row.querySelector('.reorder');
            handle.title = locked ? strings.reorderBlocked : `${strings.priority}: ${i + 1} · ↑ ↓`;
        });
    }

    function saveOrder() {
        const rows = desk.allRows();
        desk.resetOrder(rows);
        saving = saving.then(async () => {
            try {
                const response = await fetch('/panel/nodes/reorder', {
                    method: 'PATCH',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ order: rows.map((row, i) => ({ id: row.dataset.open, position: i + 1 })) }),
                });
                const data = await response.json();
                if (!response.ok || !data.success) throw new Error(data.error || strings.reorderFailed);
                saved = rows;
                titles();
                desk.toast(strings.reorderSaved);
            } catch (error) {
                desk.resetOrder(saved);
                saved.forEach(row => tbody.appendChild(row));
                desk.apply();
                titles();
                desk.toast(strings.reorderFailed + (error.message && error.message !== strings.reorderFailed ? ': ' + error.message : ''), 'error');
            }
        });
    }

    tbody.addEventListener('keydown', event => {
        const handle = event.target.closest('.reorder');
        if (!handle || (event.key !== 'ArrowUp' && event.key !== 'ArrowDown')) return;
        event.preventDefault();
        if (locked) return;
        const row = handle.closest('tr');
        const other = event.key === 'ArrowUp' ? row.previousElementSibling : row.nextElementSibling;
        if (!other) return;
        tbody.insertBefore(row, event.key === 'ArrowUp' ? other : other.nextElementSibling);
        handle.focus();
        desk.resetOrder(desk.allRows());
        clearTimeout(debounce);
        debounce = setTimeout(saveOrder, 500);
    });

    const library = document.createElement('script');
    library.src = '/js/vendor/Sortable.min.js';
    library.onload = () => {
        sortable = new window.Sortable(tbody, {
            handle: '.reorder',
            animation: 150,
            ghostClass: 'sortable-ghost',
            disabled: locked,
            onEnd: event => { if (event.oldIndex !== event.newIndex) saveOrder(); },
        });
    };
    document.body.appendChild(library);

    const priority = root.querySelector('[data-priority]');
    const count = root.querySelector('[data-count]');
    function filtered({ reordering, shown, total }) {
        locked = reordering;
        priority.setAttribute('aria-pressed', String(!reordering));
        count.textContent = shown === total ? '' : strings.shown.replace('{shown}', shown).replace('{total}', total);
        handles().forEach(handle => handle.setAttribute('aria-disabled', String(locked)));
        if (sortable) sortable.option('disabled', locked);
        titles();
    }
    root.addEventListener('desk:filtered', event => filtered(event.detail));
    desk.apply();

    // ---------- List / network map ----------
    const viewList = document.getElementById('viewList');
    const viewNetwork = document.getElementById('viewNetwork');
    const toolbar = document.getElementById('networkToolbar');
    let networkLoaded = false;

    window.switchNodesView = view => {
        const network = view === 'network';
        viewList.style.display = network ? 'none' : '';
        viewNetwork.style.display = network ? '' : 'none';
        toolbar.style.display = network ? '' : 'none';
        document.getElementById('tabList').setAttribute('aria-current', String(!network));
        document.getElementById('tabNetwork').setAttribute('aria-current', String(network));
        root.querySelectorAll('[data-list-only]').forEach(el => { el.hidden = network; });
        root.querySelectorAll('[data-network-only]').forEach(el => { el.hidden = !network; });
        desk.setParam('view', network ? 'network' : '');
        if (!network) return desk.setParam('map', '');
        if (!networkLoaded) {
            const module = document.createElement('script');
            module.type = 'module';
            module.src = script.dataset.network;
            document.body.appendChild(module);
            networkLoaded = true;
        } else if (window._networkResize) {
            setTimeout(window._networkResize, 50);
        }
    };

    toolbar.addEventListener('click', event => {
        const button = event.target.closest('[data-nm-view]');
        if (button) desk.setParam('map', button.dataset.nmView);
    });
    root.addEventListener('click', event => {
        if (!event.target.closest('[data-open-network]') || event.ctrlKey || event.metaKey) return;
        event.preventDefault();
        window.switchNodesView('network');
    });

    // node-form.ejs returns to the map through sessionStorage.
    const restore = sessionStorage.getItem('nodesView') === 'network';
    sessionStorage.removeItem('nodesView');
    const map = desk.params.get('map');
    if (['chains', 'graph', 'geo'].includes(map)) {
        try { localStorage.setItem('celerity.networkView', map); } catch {}
    }
    if (restore || desk.params.get('view') === 'network') window.switchNodesView('network');
})();
