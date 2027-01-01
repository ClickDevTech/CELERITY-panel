// Shared behaviour of the dashboard, nodes and users lists: inspector, copy,
// restart and (for lists rendered in full) filtering and sorting.
(() => {
    const desk = document.querySelector('.desk');
    if (!desk) return;
    const strings = JSON.parse(document.getElementById('deskStrings').textContent);
    const tbody = desk.querySelector('.list-viewport tbody');
    const allRows = () => [...tbody.querySelectorAll('tr[data-open]')];
    const visibleRows = () => allRows().filter(row => !row.hidden);
    const toast = (message, type) => window.showToast && window.showToast(message, type);
    const params = new URLSearchParams(location.search);

    function setParam(key, value) {
        if (value) params.set(key, value);
        else params.delete(key);
        history.replaceState(null, '', location.pathname + (params.size ? '?' + params : ''));
    }

    // ---------- Inspector ----------
    const dialog = document.getElementById('inspect');
    const body = dialog.querySelector('[data-inspect-body]');
    const previous = dialog.querySelector('[data-prev]');
    const next = dialog.querySelector('[data-next]');
    let current = null;

    function refreshInspector() {
        if (!current || !dialog.open) return;
        body.querySelectorAll('[data-from]').forEach(target => {
            const source = current.querySelector(`[data-cell="${target.dataset.from}"]`);
            if (source) target.innerHTML = source.innerHTML;
        });
    }

    function show(row) {
        const template = row && row.querySelector('template.inspect-tpl');
        if (!template) return;
        current = row;
        body.replaceChildren(template.content.cloneNode(true));
        const rows = visibleRows();
        previous.disabled = rows.indexOf(row) <= 0;
        next.disabled = rows.indexOf(row) === rows.length - 1;
        if (!dialog.open) dialog.showModal();
        dialog.scrollTop = 0;
        refreshInspector();
        if (body.querySelector('[data-from="cpu"]')) loadNode(row);
        setParam('open', row.dataset.open);
    }

    // ---------- Live node metrics over SSH ----------
    const requested = new Set();
    const cellValue = (row, cell, html) => { row.querySelector(`[data-cell="${cell}"]`).innerHTML = html; };
    const percent = value => value == null ? '—' : `<span class="${value >= 80 ? 'warning' : ''}">${value}%</span>`;
    const mbps = bytes => { const value = bytes * 8 / 1e6; return value >= 10 ? Math.round(value) : value.toFixed(1); };
    const bitrate = bytes => {
        const bits = bytes * 8;
        if (bits < 1e3) return `${bits.toFixed(0)} bit/s`;
        if (bits < 1e6) return `${(bits / 1e3).toFixed(1)} Kbit/s`;
        if (bits < 1e9) return `${(bits / 1e6).toFixed(1)} Mbit/s`;
        return `${(bits / 1e9).toFixed(2)} Gbit/s`;
    };

    async function loadNode(row) {
        const id = row.dataset.open;
        if (requested.has(id) || row.dataset.ssh !== '1') return;
        requested.add(id);
        const stats = fetch(`/panel/nodes/${id}/stats`).then(response => response.json()).then(data => {
            if (!data.success) return;
            const cpu = data.cpu.percent != null ? data.cpu.percent : Math.min(Math.round(data.cpu.load1 / data.cpu.cores * 100), 100);
            row.dataset.cpu = cpu;
            row.dataset.ram = data.mem.percent;
            cellValue(row, 'cpu', percent(cpu));
            cellValue(row, 'ram', percent(data.mem.percent));
            cellValue(row, 'disk', percent(data.disk && data.disk.total > 0 ? data.disk.percent : null));
            row.querySelector('[data-cpu-warning]').textContent = cpu >= 80 ? `CPU ${cpu}%` : '';
            desk.dispatchEvent(new CustomEvent('desk:changed'));
        }).catch(() => {});
        const speed = fetch(`/panel/nodes/${id}/speed`).then(response => response.json()).then(data => {
            if (!data.success) return;
            row.dataset.rate = data.tx + data.rx;
            cellValue(row, 'rate', `<span><i class="ti ti-arrow-up"></i>${mbps(data.tx)}</span><span><i class="ti ti-arrow-down"></i>${mbps(data.rx)}</span>`);
            cellValue(row, 'speed', `↑ ${bitrate(data.tx)} · ↓ ${bitrate(data.rx)}`);
        }).catch(() => {});
        await Promise.all([stats, speed]);
        refreshInspector();
    }

    const step = offset => {
        const rows = visibleRows();
        show(rows[rows.indexOf(current) + offset]);
    };
    previous.addEventListener('click', () => step(-1));
    next.addEventListener('click', () => step(1));
    dialog.querySelector('[data-close]').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
    dialog.addEventListener('keydown', event => {
        if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
        event.preventDefault();
        step(event.key === 'ArrowUp' ? -1 : 1);
    });
    dialog.addEventListener('close', () => {
        setParam('open', '');
        if (current && current.isConnected) current.focus();
    });

    tbody.addEventListener('click', event => {
        if (event.target.closest('a, button, input, label, select, .node-more')) return;
        const row = event.target.closest('tr[data-open]');
        if (row) show(row);
    });

    // ---------- Copy and restart ----------
    document.addEventListener('click', async event => {
        const copy = event.target.closest('[data-copy]');
        if (copy && desk.contains(copy)) {
            try {
                await navigator.clipboard.writeText(copy.dataset.copy);
                toast(copy.dataset.message || strings.copied);
            } catch {
                toast(strings.copyFailed, 'error');
            }
            return;
        }
        const restart = event.target.closest('[data-restart]');
        if (restart && desk.contains(restart)) {
            const id = restart.dataset.restart;
            const icon = restart.innerHTML;
            restart.disabled = true;
            restart.innerHTML = '<i class="ti ti-loader-2"></i>';
            try {
                const response = await fetch(`/panel/nodes/${id}/restart`, { method: 'POST' });
                const data = await response.json();
                if (!data.success) throw new Error(data.error || '');
                toast(strings.restarted);
                window.CelerityDesk.setStatus(id, 'online');
            } catch (error) {
                toast(strings.restartFailed + (error.message ? ': ' + error.message : ''), 'error');
            }
            restart.disabled = false;
            restart.innerHTML = icon;
        }
    });

    function setStatus(id, status) {
        const row = allRows().find(item => item.dataset.open === id);
        const cell = row && row.querySelector('[data-cell="status"] .state');
        if (!cell) return;
        row.dataset.status = status;
        if (strings.statusRank) row.dataset.state = strings.statusRank[status] ?? 4;
        cell.className = 'state ' + status;
        cell.textContent = strings.status[status] || status;
        refreshInspector();
        desk.dispatchEvent(new CustomEvent('desk:changed'));
    }

    // ---------- Client-side list (dashboard, nodes) ----------
    const client = desk.dataset.list === 'client';
    let order = allRows();
    const search = desk.querySelector('[data-search]');
    const filters = [...desk.querySelectorAll('[data-filter]')];
    const modes = [...desk.querySelectorAll('[data-mode]')];
    const sorts = [...desk.querySelectorAll('[data-sort]')];
    const empty = desk.querySelector('[data-empty]');
    const showAll = desk.querySelector('[data-show-all]');
    const viewport = desk.querySelector('.list-viewport');

    const isProblem = row => row.dataset.status !== 'online' || Number(row.dataset.cpu) >= 80;

    function apply() {
        if (!client) return;
        const query = (search?.value || '').trim().toLowerCase();
        const issues = params.get('mode') === 'issues';
        const field = params.get('sort');
        const descending = params.get('dir') === 'desc';
        const sorted = order.filter(row => row.isConnected);
        if (field) {
            sorted.sort((a, b) => (descending ? -1 : 1) * (field === 'name'
                ? a.dataset.name.localeCompare(b.dataset.name, document.documentElement.lang, { numeric: true })
                : Number(a.dataset[field]) - Number(b.dataset[field])));
        }
        sorted.forEach(row => {
            row.hidden = !row.dataset.text.toLowerCase().includes(query)
                || (issues && !isProblem(row))
                || filters.some(filter => filter.value && !(row.dataset[filter.dataset.filter] || '').split(' ').includes(filter.value));
        });
        // Re-appending moves DOM nodes (and focus), so only do it when the order changes.
        if (sorted.some((row, i) => tbody.rows[i] !== row)) sorted.forEach(row => tbody.appendChild(row));
        const shown = sorted.filter(row => !row.hidden).length;
        if (empty) empty.hidden = shown !== 0 || !sorted.length;
        sorts.forEach(button => {
            const active = button.dataset.sort === field;
            if (active) button.parentElement.setAttribute('aria-sort', descending ? 'descending' : 'ascending');
            else button.parentElement.removeAttribute('aria-sort');
            const icon = button.querySelector('i');
            if (icon) icon.className = 'ti ti-' + (active ? (descending ? 'chevron-down' : 'chevron-up') : 'arrows-sort');
        });
        modes.forEach(button => button.setAttribute('aria-pressed', String(issues === (button.dataset.mode === 'issues'))));
        if (showAll) {
            const expanded = params.has('all');
            viewport.classList.toggle('expanded', expanded);
            showAll.hidden = shown <= 6;
            showAll.setAttribute('aria-expanded', String(expanded));
            showAll.querySelector('span').textContent = expanded ? strings.collapseList : strings.showAll.replace('{count}', shown);
            showAll.querySelector('i').className = 'ti ti-chevron-' + (expanded ? 'up' : 'down');
        }
        const reordering = !!field || shown !== sorted.length;
        desk.dispatchEvent(new CustomEvent('desk:filtered', { detail: { reordering, shown, total: sorted.length } }));
    }

    function reset(mode) {
        if (search) search.value = '';
        filters.forEach(filter => { filter.value = ''; });
        ['q', 'status', 'groups', 'sort', 'dir'].forEach(key => params.delete(key));
        setParam('mode', mode);
        apply();
    }

    if (client) {
        if (search) {
            search.value = params.get('q') || '';
            search.addEventListener('input', () => { setParam('q', search.value); apply(); });
        }
        filters.forEach(filter => {
            filter.value = params.get(filter.dataset.filter) || '';
            filter.addEventListener('change', () => { setParam(filter.dataset.filter, filter.value); apply(); });
        });
        modes.forEach(button => button.addEventListener('click', () => {
            setParam('mode', button.dataset.mode === 'issues' ? 'issues' : '');
            apply();
        }));
        sorts.forEach(button => button.addEventListener('click', () => {
            const field = button.dataset.sort;
            const descending = params.get('sort') === field ? params.get('dir') !== 'desc' : !['name', 'state'].includes(field);
            params.set('sort', field);
            setParam('dir', descending ? 'desc' : 'asc');
            apply();
            desk.dispatchEvent(new CustomEvent('desk:sorted', { detail: { field } }));
        }));
        desk.querySelectorAll('[data-reset]').forEach(button => button.addEventListener('click', () => reset('')));
        desk.querySelectorAll('[data-issues]').forEach(button => button.addEventListener('click', () => {
            reset('issues');
            viewport.scrollIntoView({ block: 'nearest' });
        }));
        if (showAll) showAll.addEventListener('click', () => {
            setParam('all', params.has('all') ? '' : '1');
            apply();
            desk.dispatchEvent(new CustomEvent('desk:expanded'));
        });
    }

    if (search) search.addEventListener('keydown', event => {
        if (event.key === 'ArrowDown') {
            event.preventDefault();
            visibleRows()[0]?.focus();
        } else if (event.key === 'Escape') {
            search.value = '';
            search.dispatchEvent(new Event('input'));
            search.blur();
        }
    });

    window.CelerityDesk = {
        params, setParam, apply, reset, show, allRows, visibleRows, refreshInspector, setStatus, loadNode, toast, strings,
        resetOrder: rows => { order = rows; },
        getOrder: () => order.filter(row => row.isConnected),
    };

    apply();
    if (params.has('open')) show(allRows().find(row => row.dataset.open === params.get('open')));
    if (/Mac|iPhone|iPad/.test(navigator.platform)) document.querySelectorAll('.find kbd').forEach(kbd => { kbd.textContent = '⌘ K'; });
})();
