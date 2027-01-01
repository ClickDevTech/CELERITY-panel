// Hysteria Panel - Frontend JS

// Format bytes to human readable
function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
}

// Toast notification
let toastTimer = null;
window.showToast = function showToast(message, type = 'success', duration = 3000) {
    const toast = document.getElementById('toast');
    if (!toast) return;
    toast.textContent = message;
    // Re-enter the top layer on every call, or an open modal dialog covers the toast.
    if (toast.showPopover) {
        toast.className = 'toast';
        toast.popover = 'manual';
        if (toast.matches(':popover-open')) toast.hidePopover();
        toast.showPopover();
        void toast.offsetWidth;
    }
    toast.className = 'toast show ' + type;
    // A newer toast must not be hidden by the previous one's timer.
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.className = 'toast'; }, duration);
};

// Confirm before dangerous actions
document.querySelectorAll('[data-confirm]').forEach(el => {
    el.addEventListener('click', (e) => {
        if (!confirm(el.dataset.confirm)) {
            e.preventDefault();
        }
    });
});

// Interface preferences are the only thing kept in the browser.
window.CelerityPrefs = {
    get(key) { try { return localStorage.getItem('celerity.' + key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem('celerity.' + key, value); } catch {} },
};

function isTyping(target) {
    return target && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName)
        || !!target.closest('.xterm, .CodeMirror'));
}

// Sidebar folding
document.querySelectorAll('[data-fold]').forEach(button => {
    const root = document.documentElement;
    const sync = () => button.setAttribute('aria-pressed', String(root.classList.contains('folded')));
    sync();
    button.addEventListener('click', () => {
        root.classList.toggle('folded');
        CelerityPrefs.set('folded', root.classList.contains('folded') ? '1' : '0');
        sync();
        window.dispatchEvent(new Event('resize'));
    });
});

// Row density
(() => {
    const desk = document.querySelector('.desk');
    const buttons = document.querySelectorAll('[data-density]');
    if (!desk || !buttons.length) return;
    const apply = compact => {
        desk.classList.toggle('compact', compact);
        buttons.forEach(button => button.setAttribute('aria-pressed', String(compact)));
    };
    apply(CelerityPrefs.get('compact') === '1');
    buttons.forEach(button => button.addEventListener('click', () => {
        const compact = !desk.classList.contains('compact');
        CelerityPrefs.set('compact', compact ? '1' : '0');
        apply(compact);
    }));
})();

// List rows: "/" focuses the list search, arrows move between rows, Enter opens.
document.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === '/' && !isTyping(event.target) && !document.querySelector('dialog[open]')) {
        const search = [...document.querySelectorAll('[data-search]')].find(input => input.offsetParent);
        if (search) {
            event.preventDefault();
            search.focus();
        }
        return;
    }
    const row = event.target.closest && event.target.closest('tr[data-open]');
    if (!row || event.target !== row) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        const rows = [...row.parentElement.querySelectorAll('tr[data-open]')].filter(item => item.offsetParent);
        const next = rows[rows.indexOf(row) + (event.key === 'ArrowDown' ? 1 : -1)];
        if (next) next.focus();
        event.preventDefault();
    } else if (event.key === 'Enter') {
        event.preventDefault();
        row.click();
    }
});

// Quick search over sections, nodes and users
(() => {
    const dialog = document.getElementById('finder');
    if (!dialog) return;
    const config = JSON.parse(document.getElementById('finderConfig').textContent);
    const input = dialog.querySelector('input');
    const list = dialog.querySelector('[role=listbox]');
    let items = [];
    let active = 0;
    let request = 0;
    let timer = null;
    let opener = null;

    const select = index => {
        active = items.length ? (index + items.length) % items.length : 0;
        [...list.querySelectorAll('a')].forEach((link, i) => {
            link.setAttribute('aria-selected', String(i === active));
            if (i === active) {
                input.setAttribute('aria-activedescendant', link.id);
                link.scrollIntoView({ block: 'nearest' });
            }
        });
    };

    const show = (found, message) => {
        items = found;
        list.textContent = '';
        items.forEach((item, i) => {
            const link = document.createElement('a');
            link.id = 'finder-item-' + i;
            link.href = item.url;
            link.setAttribute('role', 'option');
            const label = document.createElement('span');
            label.textContent = item.label;
            const kind = document.createElement('small');
            kind.textContent = config.kinds[item.kind] + (item.hint ? ' · ' + item.hint : '');
            link.append(label, kind);
            link.addEventListener('mousemove', () => { if (active !== i) select(i); });
            list.append(link);
        });
        if (message || !items.length) {
            const note = document.createElement('p');
            note.textContent = message || config.empty;
            list.append(note);
        }
        select(0);
    };

    const search = () => {
        const query = input.value.trim();
        const needle = query.toLowerCase();
        const sections = config.sections
            .filter(section => section.label.toLowerCase().includes(needle))
            .map(section => ({ ...section, kind: 'section' }));
        const current = ++request;
        clearTimeout(timer);
        if (!query) return show(sections);
        // Drop stale items at once, or Enter before the answer would open one of them.
        show(sections, sections.length ? '' : '…');
        timer = setTimeout(async () => {
            try {
                const response = await fetch('/panel/quick-search?q=' + encodeURIComponent(query));
                if (!response.ok) throw new Error(String(response.status));
                const data = await response.json();
                if (current === request) show([...data.items, ...sections]);
            } catch {
                if (current === request) show(sections, config.failed);
            }
        }, 150);
    };

    const open = () => {
        if (dialog.open) return;
        opener = document.activeElement;
        input.value = '';
        search();
        dialog.showModal();
        input.focus();
    };

    document.querySelectorAll('[data-find]').forEach(button => button.addEventListener('click', open));
    input.addEventListener('input', search);
    input.addEventListener('keydown', event => {
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            event.preventDefault();
            select(active + (event.key === 'ArrowDown' ? 1 : -1));
        } else if (event.key === 'Enter' && items[active]) {
            event.preventDefault();
            window.location.assign(items[active].url);
        }
    });
    dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
    dialog.addEventListener('close', () => { clearTimeout(timer); request++; if (opener) opener.focus(); });
    document.addEventListener('keydown', event => {
        if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.code === 'KeyK'
            && (event.target === input || !isTyping(event.target))) {
            event.preventDefault();
            dialog.open ? dialog.close() : open();
        }
    });
})();
