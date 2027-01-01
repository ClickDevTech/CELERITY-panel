/**
 * Public subscription page that a client opens in a browser.
 * Self-contained HTML: styles, icons and script are inline. The only external
 * asset is the Tabler icon font, loaded when the operator configured buttons
 * (their icons are chosen by `ti-*` class name).
 */

const { escapeHtml, formatPageNoteHtml } = require('./textSanitize');
const { formatTraffic } = require('./formatTraffic');
const { getDateLocale, normalizeLanguage } = require('../middleware/i18n');

const TEXTS = {
    ru: {
        pageTitle: 'Подключение',
        active: 'Подписка активна',
        traffic: 'Трафик',
        of: 'из',
        noLimit: 'без лимита',
        validUntil: 'Действует до',
        daysLeft: 'Осталось',
        unlimited: 'Бессрочно',
        connectHint: 'Скопируйте ссылку и добавьте её в приложение как подписку.',
        copyLink: 'Скопировать ссылку',
        linkLabel: 'Ссылка подписки',
        showQr: 'QR-код',
        qrHint: 'Отсканируйте камерой из приложения на телефоне',
        apps: 'Приложения',
        locations: 'Локации',
        locationsHint: 'Ключ одной локации, если подписка не нужна',
        search: 'Найти локацию',
        nothingFound: 'Ничего не найдено',
        copy: 'Копировать',
        copied: 'Скопировано',
        copyFailed: 'Не удалось скопировать. Выделите ссылку вручную',
        support: 'Поддержка',
        gb: 'ГБ',
        tb: 'ТБ',
        mb: 'МБ',
    },
    en: {
        pageTitle: 'Connection',
        active: 'Subscription active',
        traffic: 'Traffic',
        of: 'of',
        noLimit: 'no limit',
        validUntil: 'Valid until',
        daysLeft: 'Left',
        unlimited: 'No expiry',
        connectHint: 'Copy the link and add it to your app as a subscription.',
        copyLink: 'Copy link',
        linkLabel: 'Subscription link',
        showQr: 'QR code',
        qrHint: 'Scan it from the app on your phone',
        apps: 'Apps',
        locations: 'Locations',
        locationsHint: 'A single location key, if you do not need the subscription',
        search: 'Find a location',
        nothingFound: 'Nothing found',
        copy: 'Copy',
        copied: 'Copied',
        copyFailed: 'Copy failed. Select the link manually',
        support: 'Support',
        gb: 'GB',
        tb: 'TB',
        mb: 'MB',
    },
    'zh-CN': {
        pageTitle: '连接配置',
        active: '订阅有效',
        traffic: '流量',
        of: '/',
        noLimit: '不限量',
        validUntil: '有效期至',
        daysLeft: '剩余',
        unlimited: '长期有效',
        connectHint: '复制链接，并在客户端中作为订阅添加。',
        copyLink: '复制链接',
        linkLabel: '订阅链接',
        showQr: '二维码',
        qrHint: '用手机上的客户端扫码',
        apps: '应用',
        locations: '节点地区',
        locationsHint: '如果不需要订阅，可单独复制某个地区的配置',
        search: '搜索地区',
        nothingFound: '未找到',
        copy: '复制',
        copied: '已复制',
        copyFailed: '复制失败，请手动选择链接',
        support: '联系支持',
        gb: 'GB',
        tb: 'TB',
        mb: 'MB',
    },
};

const LANGUAGES = [['ru', 'RU'], ['en', 'EN'], ['zh-CN', '中文']];

// Show the filter only when the list no longer fits on one phone screen.
const SEARCH_FROM = 8;
const DAY_MS = 24 * 60 * 60 * 1000;

const ICONS = {
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
    qr: '<path d="M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h3v3h-3zM20 14h1v1M14 20h1v1M19 19h2v2h-2z"/>',
    chevron: '<path d="m6 9 6 6 6-6"/>',
    alert: '<path d="M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
};

// The same mark as views/partials/brand-mark.ejs.
const BRAND_MARK = '<svg class="mark" viewBox="0 0 512 512" aria-hidden="true"><rect width="512" height="512" rx="115" fill="#6366f1"/><path d="M302.7 64 L143 288 H238.8 L209.3 448 L369 224 H273.2 Z" fill="#fff"/></svg>';

function icon(name) {
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;
}

function getText(lang) {
    const code = normalizeLanguage(lang) || 'ru';
    return { ...TEXTS.ru, ...(code !== 'ru' ? TEXTS.en : {}), ...(TEXTS[code] || {}), code };
}

/** Substitute {url} placeholders in an operator button; reject script URLs. */
function resolveButtonUrl(rawUrl, subUrl) {
    const resolved = String(rawUrl || '')
        .trim()
        .replace(/\{url_encoded\}/g, encodeURIComponent(subUrl))
        .replace(/\{url_b64\}/g, Buffer.from(subUrl).toString('base64'))
        .replace(/\{url\}/g, subUrl);
    return !resolved || /^javascript:/i.test(resolved) ? null : resolved;
}

function renderButtons(buttons, subUrl, text) {
    const items = (buttons || []).filter(b => b.label && b.url).map(b => {
        const href = resolveButtonUrl(b.url, subUrl);
        if (!href) return '';
        const iconClass = (b.icon || '').trim().replace(/[^a-zA-Z0-9-]/g, '') || 'ti-external-link';
        return `<a class="app" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer"><i class="ti ${iconClass}" aria-hidden="true"></i><span>${escapeHtml(b.label)}</span></a>`;
    }).join('');
    return items ? `<section class="card"><h2>${text.apps}</h2><div class="apps">${items}</div></section>` : '';
}

function renderStatus({ usedBytes, limitBytes, expireAt }, text) {
    const units = { GB: text.gb, TB: text.tb, MB: text.mb };
    const used = formatTraffic(usedBytes, { decimals: 1, units });
    const percent = limitBytes > 0 ? Math.min(100, Math.round(usedBytes / limitBytes * 100)) : 0;
    const limit = limitBytes > 0
        ? `${text.of} ${formatTraffic(limitBytes, { decimals: 0, units })}`
        : `· ${text.noLimit}`;

    let expiry = `<strong>${text.unlimited}</strong>`;
    let expiresSoon = false;
    if (expireAt) {
        const locale = getDateLocale(text.code);
        const days = Math.max(0, Math.ceil((new Date(expireAt) - Date.now()) / DAY_MS));
        const daysLabel = new Intl.NumberFormat(locale, { style: 'unit', unit: 'day', unitDisplay: 'long' }).format(days);
        expiresSoon = days <= 3;
        expiry = `<strong>${new Date(expireAt).toLocaleDateString(locale)}</strong><small class="${expiresSoon ? 'warn' : ''}">${text.daysLeft}: ${daysLabel}</small>`;
    }

    return `<section class="card">
        <p class="state${expiresSoon || percent >= 90 ? ' warn' : ''}"><i></i>${text.active}</p>
        <div class="facts">
            <div><span>${text.traffic}</span><strong>${used}</strong><small>${limit}</small></div>
            <div><span>${text.validUntil}</span>${expiry}</div>
        </div>
        ${limitBytes > 0 ? `<div class="bar${percent >= 90 ? ' warn' : ''}" role="progressbar" aria-label="${text.traffic}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${percent}"><i style="width:${percent}%"></i></div>` : ''}
    </section>`;
}

function renderConnect(subUrl, qrDataUrl, text) {
    return `<section class="card">
        <h2>${text.linkLabel}</h2>
        <p class="hint">${text.connectHint}</p>
        <button type="button" class="primary" data-copy-link>${icon('copy')}<span>${text.copyLink}</span></button>
        <input class="link" type="text" value="${escapeHtml(subUrl)}" readonly aria-label="${text.linkLabel}" id="subUrl">
        ${qrDataUrl ? `<details class="qr">
            <summary>${icon('qr')}<span>${text.showQr}</span></summary>
            <img src="${qrDataUrl}" alt="QR" width="208" height="208">
            <p class="hint">${text.qrHint}</p>
        </details>` : ''}
    </section>`;
}

/**
 * @param {Map<string, {flag: string, configs: {name: string, uri: string}[]}>} locations
 * @returns {{ html: string, uris: string[] }} `data-key` indexes into `uris`.
 */
function renderLocations(locations, text) {
    const uris = [];
    const copyButton = (cfg, label) => {
        const key = uris.push(cfg.uri) - 1;
        return `<button type="button" class="copy" data-key="${key}" aria-label="${text.copy}: ${escapeHtml(label)}">${icon('copy')}<span>${text.copy}</span></button>`;
    };

    const rows = [...locations.entries()].map(([name, loc]) => {
        const title = `<span class="flag">${escapeHtml(loc.flag)}</span><span class="name">${escapeHtml(name)}</span>`;
        const search = escapeHtml(name.toLowerCase());
        if (loc.configs.length === 1) {
            const [cfg] = loc.configs;
            return `<li data-name="${search}"><div class="row">${title}<span class="proto">${escapeHtml(cfg.name)}</span>${copyButton(cfg, name)}</div></li>`;
        }
        return `<li data-name="${search}"><details>
            <summary class="row">${title}<span class="proto">× ${loc.configs.length}</span>${icon('chevron')}</summary>
            ${loc.configs.map(cfg => `<div class="row sub"><span class="name">${escapeHtml(cfg.name)}</span>${copyButton(cfg, `${name} ${cfg.name}`)}</div>`).join('')}
        </details></li>`;
    }).join('');

    const html = `<section class="card">
        <h2>${text.locations} <span class="count">${locations.size}</span></h2>
        <p class="hint">${text.locationsHint}</p>
        ${locations.size > SEARCH_FROM ? `<input class="search" type="search" placeholder="${text.search}" aria-label="${text.search}">` : ''}
        <ul class="locations">${rows}</ul>
        <p class="hint empty" hidden>${text.nothingFound}</p>
    </section>`;
    return { html, uris };
}

function renderNotice({ announce, lines }) {
    const rows = (lines || []).filter(l => l && l !== announce);
    return `<section class="card notice">
        ${icon('alert')}
        <p>${escapeHtml(announce || '')}</p>
        ${rows.length ? `<ul>${rows.map(l => `<li>${escapeHtml(l)}</li>`).join('')}</ul>` : ''}
    </section>`;
}

const STYLES = `
/* Windows has no glyphs for country flags; the panel ships a font for them. */
@font-face { font-family: 'Twemoji Country Flags'; unicode-range: U+1F1E6-1F1FF, U+1F3F4, U+E0062-E0063, U+E0065, U+E0067, U+E006C, U+E006E, U+E0073-E0074, U+E0077, U+E007F;
    src: url('/vendor/fonts/TwemojiCountryFlags.woff2') format('woff2'); font-display: swap; }
:root { color-scheme: dark; --bg: #0e0e12; --surface: #1b1b21; --raised: #25252d; --hover: #2b2b33; --line: #ffffff12;
    --text: #f5f5f7; --soft: #c1c1cc; --muted: #a0a0ad; --accent: #5b5ce0; --accent-light: #9a9cff; --ok: #4ade80; --warn: #fbbf24; }
* { margin: 0; padding: 0; box-sizing: border-box; }
[hidden] { display: none !important; }
body { font: 15px/1.5 -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Roboto, sans-serif; background: var(--bg); color: var(--text);
    padding: 16px 14px calc(32px + env(safe-area-inset-bottom)); -webkit-font-smoothing: antialiased; }
main { max-width: 540px; margin: 0 auto; display: flex; flex-direction: column; gap: 12px; }
svg { width: 18px; height: 18px; flex: none; }
a, button, input, summary { -webkit-tap-highlight-color: transparent; }
:focus-visible { outline: 2px solid var(--accent-light); outline-offset: 2px; }
header { display: flex; align-items: center; gap: 10px; padding: 2px 2px 4px; }
header .logo { height: 34px; width: auto; max-width: 96px; object-fit: contain; border-radius: 8px; }
header svg.mark { width: 32px; height: 32px; }
h1 { flex: 1; min-width: 0; font-size: 20px; font-weight: 650; overflow-wrap: anywhere; }
nav { display: flex; gap: 2px; }
nav a { min-width: 34px; padding: 6px 7px; border-radius: 8px; color: var(--muted); font-size: 12px; text-align: center; text-decoration: none; }
nav a[aria-current] { background: var(--raised); color: var(--text); }
.note { color: var(--soft); padding: 0 2px; overflow-wrap: anywhere; }
.card { background: var(--surface); border: 1px solid var(--line); border-radius: 15px; padding: 16px; }
h2 { font-size: 16px; font-weight: 650; }
.count { color: var(--muted); font-weight: 400; }
.hint { color: var(--muted); font-size: 13px; margin: 2px 0 12px; }
.state { display: flex; align-items: center; gap: 8px; font-weight: 600; margin-bottom: 12px; }
.state i { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); }
.state.warn i { background: var(--warn); }
.facts { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
.facts div { display: flex; flex-direction: column; min-width: 0; }
.facts span, .facts small { color: var(--muted); font-size: 12.5px; }
.facts strong { font-size: 20px; font-weight: 650; font-variant-numeric: tabular-nums; }
.facts small.warn { color: var(--warn); }
.bar { height: 6px; margin-top: 12px; border-radius: 3px; background: var(--raised); overflow: hidden; }
.bar i { display: block; height: 100%; background: var(--accent-light); }
.bar.warn i { background: var(--warn); }
button, .app, summary { font: inherit; color: inherit; cursor: pointer; }
.primary { display: flex; align-items: center; justify-content: center; gap: 8px; width: 100%; min-height: 50px; border: 0; border-radius: 10px;
    background: var(--accent); color: #fff; font-weight: 600; }
.primary:hover { background: #6869ea; }
.link, .search { width: 100%; min-height: 40px; padding: 8px 12px; border-radius: 10px; border: 1px solid var(--line); background: var(--bg); color: var(--soft); font: inherit; }
.link { margin-top: 8px; font: 12px/1.4 ui-monospace, 'SF Mono', Menlo, Consolas, monospace; }
.search { margin-bottom: 8px; font-size: 16px; }
.qr { margin-top: 8px; text-align: center; }
.qr summary { display: flex; align-items: center; justify-content: center; gap: 8px; min-height: 44px; border-radius: 10px; background: var(--raised); list-style: none; }
.qr img { display: block; margin: 14px auto 8px; border-radius: 12px; background: #fff; padding: 8px; }
.qr .hint { margin: 0; }
summary::-webkit-details-marker { display: none; }
.apps { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 10px; }
.app { display: flex; align-items: center; gap: 10px; min-height: 48px; padding: 10px 12px; border-radius: 10px; background: var(--raised); text-decoration: none; overflow-wrap: anywhere; }
.app:hover { background: var(--hover); }
.app i { font-size: 20px; color: var(--accent-light); }
.locations { list-style: none; }
.locations li + li { border-top: 1px solid var(--line); }
.row { display: flex; align-items: center; gap: 10px; min-height: 52px; }
.row .name { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.flag { width: 24px; font: 20px/1 'Twemoji Country Flags', sans-serif; text-align: center; flex: none; position: relative; top: 0.06em; }
.proto { color: var(--muted); font-size: 12px; white-space: nowrap; }
summary.row { list-style: none; }
summary.row svg { color: var(--muted); }
details[open] > summary.row svg { transform: rotate(180deg); }
.row.sub { min-height: 46px; padding-left: 34px; color: var(--soft); font-size: 13.5px; }
.copy { display: inline-flex; align-items: center; gap: 6px; min-height: 36px; padding: 0 12px; border: 0; border-radius: 9px; background: var(--raised); font-size: 13px; }
.copy:hover { background: var(--hover); }
.copy.done, .primary.done { background: #1f7a46; }
.notice { text-align: center; }
.notice > svg { width: 34px; height: 34px; color: var(--warn); margin-bottom: 8px; }
.notice p { font-size: 16px; font-weight: 600; }
.notice ul { list-style: none; margin-top: 12px; color: var(--soft); }
.support { align-self: center; color: var(--muted); padding: 8px 14px; font-size: 13.5px; }
.toast { position: fixed; left: 50%; bottom: calc(18px + env(safe-area-inset-bottom)); transform: translateX(-50%); width: max-content; max-width: calc(100% - 28px);
    padding: 10px 16px; border-radius: 10px; background: var(--raised); border: 1px solid var(--line); box-shadow: 0 12px 32px #0008; font-size: 13.5px; text-align: center; }
.toast:empty { display: none; }
@media (max-width: 400px) {
    .apps { grid-template-columns: 1fr; }
    .proto { display: none; }
    .copy span { display: none; }
    .copy { width: 40px; justify-content: center; padding: 0; }
}`;

function renderScript(uris, text) {
    // `<` is escaped so a node name or URI can never close the script element.
    const data = JSON.stringify({ uris, copied: text.copied, failed: text.copyFailed }).replace(/</g, '\\u003c');
    return `<script>
(() => {
    const data = ${data};
    const toast = document.querySelector('.toast');
    const input = document.getElementById('subUrl');
    let timer;

    const say = message => {
        toast.textContent = message;
        clearTimeout(timer);
        timer = setTimeout(() => { toast.textContent = ''; }, 2200);
    };
    const legacyCopy = value => {
        const area = document.createElement('textarea');
        area.value = value;
        area.style.cssText = 'position:fixed;left:-9999px';
        document.body.appendChild(area);
        area.select();
        let ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        area.remove();
        return ok;
    };
    const copy = async (value, button) => {
        let ok = false;
        try { await navigator.clipboard.writeText(value); ok = true; } catch (e) { ok = legacyCopy(value); }
        say(ok ? data.copied : data.failed);
        if (!ok) return;
        button.classList.add('done');
        setTimeout(() => button.classList.remove('done'), 1600);
    };

    document.addEventListener('click', event => {
        const key = event.target.closest('[data-key]');
        if (key) return copy(data.uris[key.dataset.key], key);
        const link = event.target.closest('[data-copy-link]');
        if (link) return copy(input.value, link);
    });
    if (input) input.addEventListener('focus', () => input.select());

    // A desktop visitor scans the code with a phone, so show it right away.
    const qr = document.querySelector('.qr');
    if (qr && matchMedia('(min-width: 700px)').matches) qr.open = true;

    const search = document.querySelector('.search');
    if (search) search.addEventListener('input', () => {
        const query = search.value.trim().toLowerCase();
        let shown = 0;
        document.querySelectorAll('.locations li').forEach(item => {
            item.hidden = !item.dataset.name.includes(query);
            if (!item.hidden) shown += 1;
        });
        document.querySelector('.empty').hidden = shown > 0;
    });
})();
</script>`;
}

/**
 * @param {Object} page
 * @param {string} page.lang
 * @param {Object} page.settings     `settings.subscription` (may be empty).
 * @param {string} page.subUrl       Subscription URL shown and encoded in QR.
 * @param {string|null} page.qrDataUrl
 * @param {number} page.usedBytes
 * @param {number} page.limitBytes   0 = unlimited.
 * @param {Date|null} page.expireAt
 * @param {Map} page.locations
 * @param {{announce: string, lines: string[], title: string}|null} page.softBlock
 *        Blocked subscription: a notice replaces status, link and locations.
 * @returns {string}
 */
function renderSubscriptionPage(page) {
    const { settings: sub = {}, subUrl, softBlock } = page;
    const text = getText(page.lang);
    const title = escapeHtml((softBlock && softBlock.title) || sub.pageTitle || text.pageTitle);
    const logo = sub.logoUrl ? escapeHtml(sub.logoUrl) : '';
    const locations = softBlock ? null : renderLocations(page.locations, text);
    const buttons = renderButtons(sub.buttons, subUrl, text);
    const support = /^(https?|tg|mailto):/i.test(sub.supportUrl || '')
        ? `<a class="support" href="${escapeHtml(sub.supportUrl)}" target="_blank" rel="noopener noreferrer">${text.support}</a>`
        : '';

    return `<!DOCTYPE html>
<html lang="${text.code}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#0e0e12">
    ${logo ? `<link rel="icon" href="${logo}">` : ''}
    <title>${title}</title>
    <style>${STYLES}</style>
    ${buttons ? '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@tabler/icons-webfont@3.19.0/dist/tabler-icons.min.css">' : ''}
</head>
<body>
    <main>
        <header>
            ${logo ? `<img class="logo" src="${logo}" alt="" onerror="this.hidden=true">` : BRAND_MARK}
            <h1>${title}</h1>
            <nav>${LANGUAGES.map(([code, label]) => `<a href="?lang=${code}" lang="${code}"${code === text.code ? ' aria-current="true"' : ''}>${label}</a>`).join('')}</nav>
        </header>
        ${!softBlock && sub.pageNote ? `<p class="note">${formatPageNoteHtml(sub.pageNote)}</p>` : ''}
        ${softBlock
        ? `${renderNotice(softBlock)}${buttons}`
        : `${renderStatus(page, text)}${buttons}${renderConnect(subUrl, page.qrDataUrl, text)}${locations.html}`}
        ${support}
    </main>
    <div class="toast" role="status" aria-live="polite"></div>
    ${renderScript(locations ? locations.uris : [], text)}
</body>
</html>`;
}

module.exports = { renderSubscriptionPage };
