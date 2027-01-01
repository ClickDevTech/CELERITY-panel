// Users page: server-side filters, enable/disable, selection and bulk delete.
(() => {
    const desk = window.CelerityDesk;
    const strings = desk.strings;
    const root = document.querySelector('.desk');
    const search = root.querySelector('[data-search]');
    const status = document.getElementById('filterEnabled');
    const group = document.getElementById('filterGroup');

    // ---------- Filters (applied by the server over the whole set) ----------
    const initial = search.value.trim();
    let timer;

    function navigate() {
        const current = new URLSearchParams(location.search);
        const params = new URLSearchParams();
        ['sortBy', 'sortOrder'].forEach(key => { if (current.get(key)) params.set(key, current.get(key)); });
        const query = search.value.trim();
        if (query) params.set('search', query);
        if (status.value === 'expired') params.set('expired', '1');
        else if (status.value) params.set('enabled', status.value);
        if (group.value) params.set('group', group.value);
        location.href = '/panel/users?' + params;
    }

    search.addEventListener('input', () => {
        clearTimeout(timer);
        timer = setTimeout(() => {
            if (search.value.trim() === initial) return;
            try { sessionStorage.setItem('usersSearchFocus', '1'); } catch {}
            navigate();
        }, 350);
    });
    search.addEventListener('keydown', event => {
        if (event.key !== 'Enter') return;
        clearTimeout(timer);
        navigate();
    });
    status.addEventListener('change', navigate);
    group.addEventListener('change', navigate);

    // The page reloads while typing: give the cursor back to the field.
    try {
        if (sessionStorage.getItem('usersSearchFocus')) {
            sessionStorage.removeItem('usersSearchFocus');
            const value = search.value;
            search.focus();
            search.value = '';
            search.value = value;
        }
    } catch {}

    // ---------- Enable / disable ----------
    function setEnabled(id, enabled) {
        const toggle = root.querySelector(`tbody [data-toggle-user="${CSS.escape(id)}"]`);
        if (!toggle) return;
        toggle.setAttribute('aria-checked', String(enabled));
        toggle.title = enabled ? strings.disable : strings.enable;
        toggle.nextElementSibling.textContent = enabled ? strings.active : strings.inactive;
        desk.refreshInspector();
    }

    root.addEventListener('click', async event => {
        const toggle = event.target.closest('[data-toggle-user]');
        if (!toggle) return;
        const id = toggle.dataset.toggleUser;
        const enabled = toggle.getAttribute('aria-checked') !== 'true';
        setEnabled(id, enabled);
        try {
            const response = await fetch(`/api/users/${encodeURIComponent(id)}/${enabled ? 'enable' : 'disable'}`, { method: 'POST', credentials: 'include' });
            if (!response.ok) throw new Error();
            desk.toast(enabled ? strings.turnedOn : strings.turnedOff);
        } catch {
            setEnabled(id, !enabled);
            desk.toast(strings.error, 'error');
        }
    });

    // ---------- Selection and bulk delete (current page) ----------
    const boxes = [...root.querySelectorAll('[data-pick]')];
    const all = root.querySelector('[data-pick-all]');
    const bulk = root.querySelector('[data-bulk]');
    const format = (template, values) => Object.entries(values).reduce((text, [key, value]) => text.replaceAll(`{${key}}`, value), template);
    const selected = () => boxes.filter(box => box.checked).map(box => box.dataset.pick);

    function renderSelection() {
        const count = selected().length;
        boxes.forEach(box => box.closest('tr').classList.toggle('is-selected', box.checked));
        bulk.hidden = count === 0;
        bulk.querySelector('[data-bulk-count]').textContent = count;
        all.checked = count > 0 && count === boxes.length;
        all.indeterminate = count > 0 && count < boxes.length;
    }

    boxes.forEach(box => box.addEventListener('change', renderSelection));
    all.addEventListener('change', () => {
        boxes.forEach(box => { box.checked = all.checked; });
        renderSelection();
    });
    bulk.addEventListener('click', async () => {
        const userIds = selected();
        if (!userIds.length || !confirm(format(strings.confirmBulkDelete, { count: userIds.length }))) return;
        bulk.disabled = true;
        try {
            const response = await fetch('/api/users/bulk-delete', {
                method: 'POST',
                credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ userIds }),
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(data.error || strings.bulkDeleteError);
            const issues = (data.notFound?.length || 0) + (data.errors?.length || 0);
            localStorage.setItem('usersBulkDeleteToast', JSON.stringify({
                message: format(issues ? strings.bulkDeletePartial : strings.bulkDeleteSuccess, { count: data.deleted || 0, issues }),
                type: issues ? 'warning' : 'success',
            }));
            location.reload();
        } catch (error) {
            desk.toast(error.message || strings.bulkDeleteError, 'error');
            bulk.disabled = false;
        }
    });
    renderSelection();

    try {
        const pending = JSON.parse(localStorage.getItem('usersBulkDeleteToast') || 'null');
        if (pending?.message) desk.toast(pending.message, pending.type || 'success');
        localStorage.removeItem('usersBulkDeleteToast');
    } catch {
        localStorage.removeItem('usersBulkDeleteToast');
    }
})();
