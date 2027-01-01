// Dashboard: live node metrics, 24h sparkline, panel server state, server log.
(() => {
    const desk = window.CelerityDesk;
    const strings = desk.strings;
    const $ = selector => document.querySelector(selector);

    // ---------- Node metrics ----------
    const loadNode = desk.loadNode;
    function countProblems() {
        const label = $('#problemCount');
        const count = desk.allRows().filter(row => row.dataset.status !== 'online' || Number(row.dataset.cpu) >= 80).length;
        label.textContent = label.dataset.template.replace('{count}', count);
    }
    document.querySelector('.desk').addEventListener('desk:changed', countProblems);

    // Two SSH round trips per node: only rows that are actually scrolled into view.
    const observer = new IntersectionObserver(entries => {
        entries.filter(entry => entry.isIntersecting).forEach(entry => {
            observer.unobserve(entry.target);
            loadNode(entry.target);
        });
    }, { rootMargin: '120px' });
    desk.allRows().forEach(row => observer.observe(row));
    document.querySelector('.desk').addEventListener('desk:sorted', event => {
        if (['cpu', 'ram', 'rate'].includes(event.detail.field)) {
            Promise.all(desk.allRows().map(loadNode)).then(desk.apply);
        }
    });

    // ---------- Online users over 24 hours ----------
    fetch('/panel/stats/api/online?period=24h').then(response => response.json()).then(data => {
        const values = data.datasets?.online || [];
        if (values.length < 2) return;
        const max = Math.max(...values, 1);
        const min = Math.min(...values);
        const span = max - min || 1;
        const points = values.map((value, i) => `${(i * 96 / (values.length - 1)).toFixed(1)},${(31 - (value - min) / span * 28).toFixed(1)}`);
        const chart = $('#onlineTrend');
        chart.querySelector('polyline').setAttribute('points', points.join(' '));
        chart.removeAttribute('hidden');
    }).catch(() => {});

    // ---------- Panel server ----------
    async function loadSystem() {
        const put = (name, value) => { $(`[data-sys="${name}"]`).textContent = value; };
        const bar = (name, value) => {
            put(name, value + '%');
            $(`[data-bar="${name}"]`).style.width = Math.min(value, 100) + '%';
            $(`[data-bar="${name}"]`).closest('div').classList.toggle('warning', value > (name === 'disk' ? 90 : 80));
        };
        try {
            const data = await (await fetch('/panel/system-stats')).json();
            if (!data.success) throw new Error(data.error);
            bar('cpu', data.cpu.percent || 0);
            bar('ram', data.mem.percent || 0);
            if (data.disk && data.disk.total > 0) {
                bar('disk', data.disk.percent || 0);
                put('diskFree', (data.disk.free / 1073741824).toFixed(1) + ' GB');
            }
            put('rps', (data.requests?.rps || 0) + '/s');
            put('rpm', data.requests?.rpm || 0);
            put('connections', data.connections || 0);
            put('redis', `${data.cache?.keys || 0} (${data.cache?.usedMemoryMB || 0} MB)`);
            put('process', Math.round(data.process.rss / 1048576) + ' MB');
            put('uptime', `${Math.floor(data.uptime / 3600)}h ${Math.floor(data.uptime % 3600 / 60)}m`);
        } catch {
            ['cpu', 'ram', 'disk', 'rps'].forEach(name => put(name, '—'));
        }
    }
    $('[data-system-refresh]').addEventListener('click', loadSystem);
    loadSystem();

    // ---------- Actions ----------
    const backup = () => window.CelerityBackupActions;
    $('[data-refresh]').addEventListener('click', () => location.reload());
    $('[data-backup]').addEventListener('click', () => backup().downloadBackup({ i18n: strings.backup, showToast: window.showToast }));
    $('[data-restore]').addEventListener('click', () => $('#restoreInput').click());
    $('#restoreInput').addEventListener('change', event => backup().restoreBackupFromFile(event.target, { i18n: strings.backup, showToast: window.showToast }));

    // The filtered summary exactly as it is on screen.
    $('[data-export]').addEventListener('click', () => {
        const header = [...document.querySelectorAll('.listing thead th')].slice(0, 6).map(cell => cell.textContent.trim());
        header.splice(1, 0, 'IP');
        const text = cell => cell.innerText.replace(/\s+/g, ' ').trim();
        const lines = desk.visibleRows().map(row => {
            const cells = [...row.cells].slice(0, 6).map(text);
            cells[0] = row.dataset.name;
            cells.splice(1, 0, row.dataset.ip);
            return cells.join('\t');
        });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(new Blob([[header.join('\t'), ...lines].join('\n')], { type: 'text/tab-separated-values;charset=utf-8' }));
        link.download = 'celerity-nodes.tsv';
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });

    // ---------- Server log ----------
    const journal = $('#journal');
    const viewport = journal.querySelector('.log-viewport');
    const list = journal.querySelector('[data-log-records]');
    const empty = journal.querySelector('[data-log-empty]');
    const search = journal.querySelector('[data-log-search]');
    const level = journal.querySelector('[data-log-level]');
    const count = journal.querySelector('[data-log-count]');
    const pause = journal.querySelector('[data-pause]');
    const follow = journal.querySelector('[data-follow]');
    const expand = journal.querySelector('[data-expand]');
    const status = journal.querySelector('[data-log-status]');
    const LIMIT = 500;

    let live = [];            // newest first
    let pending = [];         // received while paused
    let found = null;         // search results, newest first
    let paused = false;
    let cleared = false;
    const seen = new Set();
    const key = entry => entry.timestamp + ' ' + entry.message;

    const normalize = entry => ({
        timestamp: entry.timestamp || '',
        time: (String(entry.timestamp).match(/\d\d:\d\d:\d\d/) || [''])[0],
        level: entry.level || 'info',
        message: String(entry.message),
    });
    const parseLine = line => {
        const match = line.match(/^(.*?)(\d\d:\d\d:\d\d)\S*\s+\[(\w+)\]:?\s?([\s\S]*)$/);
        return match
            ? { time: match[2], level: match[3].toLowerCase(), message: match[4], title: match[1] + match[2] }
            : { time: '', level: 'info', message: line };
    };

    function record(entry) {
        const row = document.createElement('div');
        const severity = entry.level === 'warning' ? 'warn' : entry.level;
        row.className = 'record ' + severity;
        row.dataset.severity = severity === 'debug' ? 'info' : severity;
        const time = document.createElement('time');
        time.textContent = entry.time;
        time.title = entry.title || entry.timestamp || '';
        const label = document.createElement('b');
        label.textContent = severity;
        const message = document.createElement('span');
        message.textContent = entry.message;
        row.append(time, label, message);
        row.hidden = !!level.value && row.dataset.severity !== level.value;
        return row;
    }

    function updateEmpty() {
        const shown = [...list.children].some(row => !row.hidden);
        empty.hidden = shown;
        if (!shown) {
            empty.textContent = list.children.length || found ? strings.journalNoMatches
                : cleared ? strings.journalCleared : strings.journalEmpty;
        }
    }

    function draw() {
        list.replaceChildren(...(found || live).map(record));
        updateEmpty();
        if (follow.getAttribute('aria-pressed') === 'true') viewport.scrollTop = 0;
    }

    function add(entries) {
        live = entries.concat(live).slice(0, LIMIT);
        if (found) return;
        list.prepend(...entries.map(record));
        while (list.children.length > LIMIT) list.lastElementChild.remove();
        updateEmpty();
        if (follow.getAttribute('aria-pressed') === 'true') viewport.scrollTop = 0;
    }

    function receive(entries) {
        entries.forEach(entry => seen.add(key(entry)));
        if (seen.size > 4 * LIMIT) [...seen].slice(0, seen.size - 2 * LIMIT).forEach(item => seen.delete(item));
        if (paused) pending = entries.concat(pending).slice(0, LIMIT);
        else add(entries);
    }

    let socket;
    function connect() {
        socket = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}/ws/logs`);
        socket.onopen = () => { status.textContent = strings.logsConnected; };
        socket.onmessage = event => {
            const message = JSON.parse(event.data);
            if (message.type === 'history') {
                // After a reconnect only the entries missed in between are added.
                receive((message.logs || []).map(normalize).filter(entry => !seen.has(key(entry))).reverse());
            } else if (message.type === 'log') {
                receive([normalize(message)]);
            }
        };
        socket.onclose = () => {
            status.textContent = strings.logsDisconnected;
            setTimeout(connect, 3000);
        };
    }
    connect();

    let debounce;
    let request = 0;
    search.addEventListener('input', () => {
        clearTimeout(debounce);
        const query = search.value.trim();
        const current = ++request;
        desk.setParam('log', query);
        if (!query) {
            found = null;
            count.textContent = '';
            draw();
            return;
        }
        debounce = setTimeout(async () => {
            count.textContent = '…';
            try {
                const response = await fetch(`/panel/logs/search?q=${encodeURIComponent(query)}&limit=200`);
                const data = await response.json();
                if (!response.ok || data.error) throw new Error(data.error);
                if (current !== request) return;
                found = data.matches.map(parseLine);
                count.textContent = data.matches.length < data.total ? `${data.matches.length}/${data.total}` : data.total;
                draw();
            } catch {
                if (current !== request) return;
                count.textContent = '';
                desk.toast(strings.searchError, 'error');
            }
        }, 300);
    });
    level.addEventListener('change', () => {
        desk.setParam('level', level.value);
        draw();
    });

    const setFollow = value => {
        follow.setAttribute('aria-pressed', String(value));
        if (value) viewport.scrollTop = 0;
    };
    follow.addEventListener('click', () => setFollow(follow.getAttribute('aria-pressed') !== 'true'));
    viewport.addEventListener('scroll', () => { if (viewport.scrollTop > 4) setFollow(false); });
    pause.addEventListener('click', () => {
        paused = !paused;
        pause.setAttribute('aria-pressed', String(paused));
        pause.title = paused ? strings.resume : strings.pause;
        pause.setAttribute('aria-label', pause.title);
        pause.querySelector('i').className = 'ti ti-player-' + (paused ? 'play' : 'pause');
        if (!paused) add(pending.splice(0));
    });
    // Clears the screen only; the server log is untouched.
    journal.querySelector('[data-clear]').addEventListener('click', () => {
        live = [];
        pending = [];
        if (found) found = [];
        cleared = true;
        draw();
    });
    const setExpanded = full => {
        journal.classList.toggle('expanded', full);
        expand.setAttribute('aria-pressed', String(full));
        expand.title = full ? strings.collapse : strings.expand;
        expand.setAttribute('aria-label', expand.title);
        expand.querySelector('i').className = 'ti ti-arrows-' + (full ? 'minimize' : 'maximize');
        desk.setParam('journal', full ? '1' : '');
    };
    expand.addEventListener('click', () => {
        setExpanded(!journal.classList.contains('expanded'));
        journal.scrollIntoView({ block: 'nearest' });
    });
    $('[data-journal]').addEventListener('click', () => {
        journal.scrollIntoView({ block: 'start' });
        search.focus({ preventScroll: true });
    });

    level.value = desk.params.get('level') || '';
    search.value = desk.params.get('log') || '';
    if (search.value) search.dispatchEvent(new Event('input'));
    if (desk.params.get('journal') === '1') {
        setExpanded(true);
        journal.scrollIntoView({ block: 'start' });
    }
})();
