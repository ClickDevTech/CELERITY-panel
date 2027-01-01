// Regression checks for the panel workbench: list filters and pagination, quick
// search, the network map address, and markup actions that need a handler.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const Module = require('module');
const ejs = require('ejs');

const root = path.join(__dirname, '..');
const read = file => fs.readFileSync(path.join(root, file), 'utf8');
const ru = JSON.parse(read('src/locales/ru.json'));
const { escapeRegex } = require('../src/utils/helpers');

// Stands in for every project dependency of a route module that a case does not use.
const anything = new Proxy(function () { return anything; }, {
    get: (_, key) => (key === 'then' ? undefined : anything),
});

function loadRouter(file, stubs) {
    const full = path.join(root, file);
    const originalLoad = Module._load;
    Module._load = function (request, parent, isMain) {
        if (parent?.filename === full && request.startsWith('.')) return stubs[request] || anything;
        return originalLoad.call(this, request, parent, isMain);
    };
    try {
        return require(full);
    } finally {
        Module._load = originalLoad;
    }
}

const handler = (router, method, route) => {
    const layer = router.stack.find(item => item.route?.path === route && item.route.methods[method]);
    assert(layer, `${method.toUpperCase()} ${route} is registered`);
    return layer.route.stack[layer.route.stack.length - 1].handle;
};

const chain = value => {
    const query = {};
    for (const name of ['sort', 'skip', 'limit', 'select', 'populate']) {
        query[name] = arg => { query['_' + name] = arg; return query; };
    }
    query.lean = async () => value;
    return query;
};

async function testUserList() {
    const calls = {};
    let rendered;
    const HyUser = {
        find: filter => { calls.filter = filter; calls.query = chain([]); return calls.query; },
        aggregate: async pipeline => { calls.pipeline = pipeline; return []; },
        populate: async docs => docs,
        countDocuments: async () => 1204,
    };
    const router = loadRouter('src/routes/panel/users.js', {
        '../../models/hyUserModel': HyUser,
        './helpers': { render: (res, view, data) => { rendered = data; } },
        '../../utils/helpers': { escapeRegex, getActiveGroups: async () => [] },
    });
    const list = handler(router, 'get', '/users');
    const run = async query => {
        delete calls.pipeline;
        await list({ query }, { locals: { locales: ru }, status: () => ({ send: message => assert.fail(message) }) });
    };

    await run({ search: ' a.b ', expired: '1', sortBy: 'traffic', sortOrder: 'asc', page: '3' });
    const [match, , sort, skip, limit] = calls.pipeline;
    assert.deepStrictEqual(match.$match.isProbe, { $ne: true }, 'probe accounts stay hidden');
    assert(match.$match.expireAt.$lt instanceof Date, 'expired filter runs in the database');
    assert.strictEqual(match.$match.$or.length, 3, 'search covers id, name and comment');
    assert(match.$match.$or[0].userId.test('xa.by') && !match.$match.$or[0].userId.test('aXb'), 'search text is literal');
    assert.deepStrictEqual(sort.$sort, { sortKey: 1, _id: 1 });
    assert.strictEqual(skip.$skip, 100);
    assert.strictEqual(limit.$limit, 50);
    assert.strictEqual(rendered.pagination.pages, 25);

    await run({ sortBy: 'constructor', page: '-4' });
    assert(!calls.pipeline, 'an unknown sort key is not treated as a computed one');
    assert.deepStrictEqual(calls.query._sort, { createdAt: -1, _id: 1 });
    assert.strictEqual(calls.query._skip, 0);
    assert.strictEqual(rendered.pagination.page, 1);
}

async function testPagination() {
    const t = key => key.split('.').reduce((value, part) => value?.[part], ru) || key;
    const html = await ejs.renderFile(path.join(root, 'views/users.ejs'), {
        t,
        query: { search: 'a&b', group: 'g1', sortBy: 'traffic', sortOrder: 'asc', page: '2' },
        users: [{ userId: 'u<1>', enabled: true, groups: [], traffic: {}, subscriptionToken: 'tok' }],
        groups: [],
        pagination: { page: 2, limit: 50, total: 1204, pages: 25 },
        formatTraffic: bytes => `${bytes} B`,
        dateLocale: 'ru-RU',
        baseUrl: 'https://panel.test',
        appVersion: 'test',
    });
    const next = html.match(/href="(\/panel\/users\?[^"]*page=3)"/);
    assert(next, 'next page link');
    const params = new URL(next[1].replace(/&amp;/g, '&'), 'https://panel.test').searchParams;
    assert.deepStrictEqual(
        [params.get('search'), params.get('group'), params.get('sortBy'), params.get('sortOrder')],
        ['a&b', 'g1', 'traffic', 'asc'],
        'pagination keeps filters and sorting',
    );
    assert(!html.includes('u<1>'), 'user id is escaped');
}

async function testQuickSearch() {
    const queries = [];
    const model = rows => ({ find: filter => { queries.push(filter); return chain(rows); } });
    const router = loadRouter('src/routes/panel/system.js', {
        '../../models/hyNodeModel': model([{ _id: 'n1', name: 'Amsterdam', ip: '192.0.2.1', ssh: { password: 'secret' } }]),
        '../../models/hyUserModel': model([{ userId: 'a b', username: 'marina', password: 'secret' }]),
        '../../utils/helpers': { escapeRegex },
    });
    const search = handler(router, 'get', '/quick-search');
    let body;
    const res = { json: value => { body = value; } };

    await search({ query: { q: '   ' } }, res);
    assert.deepStrictEqual(body, { items: [] });
    assert.strictEqual(queries.length, 0, 'an empty query does not touch the database');

    await search({ query: { q: '(' } }, res);
    assert.deepStrictEqual(body.items.map(item => item.url), ['/panel/nodes?open=n1', '/panel/users/a%20b']);
    assert(!JSON.stringify(body).includes('secret'), 'only link data is returned');
    assert.deepStrictEqual(queries[1].isProbe, { $ne: true });
}

function testNetworkAddress() {
    const router = loadRouter('src/routes/panel/nodes.js', {});
    const network = handler(router, 'get', '/network');
    const open = query => {
        let url;
        network({ query }, { redirect: value => { url = value; } });
        return url;
    };
    assert.strictEqual(open({}), '/panel/nodes?view=network');
    for (const map of ['chains', 'graph', 'geo']) assert.strictEqual(open({ map }), `/panel/nodes?view=network&map=${map}`);
    assert.strictEqual(open({ map: '//evil.test' }), '/panel/nodes?view=network');
}

// A control in the markup without a listener would be a dead button.
function testActionsHaveHandlers() {
    const views = [
        'views/dashboard.ejs', 'views/nodes.ejs', 'views/users.ejs',
        'views/partials/nodes/more-menu.ejs', 'views/partials/nodes/inspect.ejs',
        'views/partials/inspect-dialog.ejs', 'views/partials/finder.ejs',
    ];
    const networkSources = fs.readdirSync(path.join(root, 'public/js/network'), { recursive: true, withFileTypes: true })
        .filter(entry => entry.isFile() && entry.name.endsWith('.js') && !entry.parentPath.includes('dist'))
        .map(entry => read(path.relative(root, path.join(entry.parentPath, entry.name))));
    const scripts = ['app', 'workbench', 'dashboard', 'nodes', 'users'].map(name => read(`public/js/${name}.js`))
        .concat(networkSources).join('\n');
    const passive = new Set(['data-cell', 'data-from', 'data-message', 'data-label', 'data-id', 'data-list', 'data-list-only', 'data-network-only']);
    for (const view of views) {
        const markup = read(view);
        for (const [tag] of markup.matchAll(/<(?:button|input|select)\b(?:<%[\s\S]*?%>|[^>])*>/g)) {
            const names = [...tag.replace(/<%[\s\S]*?%>/g, '').matchAll(/\s(data-[a-z-]+)/g)]
                .map(match => match[1]).filter(name => !passive.has(name));
            if (!names.length) continue;
            const handled = names.some(name => {
                const key = name.slice(5).replace(/-(\w)/g, (_, letter) => letter.toUpperCase());
                return scripts.includes(`[${name}`) || new RegExp(`dataset\\.${key}\\b`).test(scripts);
            });
            assert(handled, `${view}: no handler for ${tag}`);
        }
    }
}

(async () => {
    await testUserList();
    await testPagination();
    await testQuickSearch();
    testNetworkAddress();
    testActionsHaveHandlers();
    console.log('panel studio tests passed');
    process.exit(0);
})().catch(error => {
    console.error(error);
    process.exit(1);
});
