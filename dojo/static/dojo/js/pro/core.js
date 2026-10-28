/*
 * DDPro core: shared, dependency-free helpers for every Pro page. Loaded on every
 * page by base.html (before shell.js); Chart.js is loaded by pro/base_pro.html.
 *
 * API (window.DDPro)
 * ------------------
 * DDPro.tokens()
 *     Resolved design tokens for the current theme, read from the CSS variables in
 *     tailwind.css: { dark, text, muted, faint, line, line2, panel, panel2, ground, elev,
 *     accent, accent2, onAccent, link, ok, warn, danger, fontSans, fontMono,
 *     sev: {critical, high, medium, low, info}, risk: {urgent, needsAction, medium, low},
 *     grade: {a, b, c, d, f}, chart: [8 series colours] }.
 *     DDPro.token('--dd-accent') reads any single CSS variable.
 *
 * DDPro.chart(canvas, config)
 *     new Chart(canvas, config) with theme-aware defaults (Inter, muted ticks, hairline grid,
 *     themed tooltip). `config` may be an object or a function (tokens) => config; a function is
 *     re-evaluated when the theme changes so series colours can come from tokens. The chart is
 *     destroyed and rebuilt on every 'dd:themechange'. Returns a handle:
 *     { chart, update(newConfig), destroy() }. `canvas` is an element or an id.
 *
 * DDPro.fetchJSON(url, { method, body, headers, signal })
 *     fetch() with credentials, Accept: application/json, and X-CSRFToken on unsafe methods.
 *     A plain-object `body` is sent as JSON. Resolves with the parsed body; rejects with an
 *     Error carrying .status and .data when the response is not 2xx.
 *
 * DDPro.drawer.open(content, { title, width, onClose })
 *     Opens the right-hand drawer (.dd-drawer). `content` is a DOM node, or a same-origin URL
 *     whose server-rendered HTML fragment is loaded into the drawer. DDPro.drawer.close().
 *
 * DDPro.fmt.number(n, { digits, compact })   "1,234" / "1.2K"; null, undefined or NaN -> "—"
 * DDPro.fmt.pct(n, digits = 0, { ratio })      42 -> "42%"; ratio: true treats n as 0..1
 * DDPro.fmt.days(n, digits = 0)                "1 day" / "12 days"
 * DDPro.fmt.relative(date)                     "3 hours ago", "in 2 days"
 *
 * DDPro.onThemeChange(fn)  fn({ theme: 'light'|'dark', pref }) on every theme change; returns unsubscribe.
 * DDPro.theme.get()        { pref: 'system'|'light'|'dark', theme: 'light'|'dark' }
 * DDPro.theme.set(pref, { persist = true })  applies, caches in localStorage and saves to the account.
 * DDPro.toast(text, severity = 'info', { timeout })   bottom-right toast; text is set with textContent.
 * DDPro.csrfToken()
 *
 * Events: document dispatches CustomEvent 'dd:themechange' with detail { theme, pref }.
 */
(function () {
    'use strict';

    var DDPro = window.DDPro = window.DDPro || {};
    if (DDPro.__core) { return; } // already loaded (base.html loads it on every page)
    DDPro.__core = true;
    var root = document.documentElement;
    var THEME_KEY = 'dd.theme';
    var EM_DASH = '—';

    /* ---------------- tokens ---------------- */

    function token(name) {
        return getComputedStyle(root).getPropertyValue(name).trim();
    }

    DDPro.token = token;

    DDPro.tokens = function () {
        var t = function (n) { return token(n); };
        var chart = [];
        for (var i = 1; i <= 8; i++) { chart.push(t('--dd-chart-' + i)); }
        return {
            dark: root.classList.contains('dojo-dark'),
            text: t('--dd-text'), muted: t('--dd-muted'), faint: t('--dd-faint'),
            line: t('--dd-line'), line2: t('--dd-line-2'),
            panel: t('--dd-panel'), panel2: t('--dd-panel-2'), ground: t('--dd-ground'), elev: t('--dd-elev'),
            accent: t('--dd-accent'), accent2: t('--dd-accent-2'), onAccent: t('--dd-on-accent'),
            link: t('--dd-link'), ok: t('--dd-ok'), warn: t('--dd-warn'), danger: t('--dd-danger'),
            fontSans: t('--font-sans') || 'Inter, system-ui, sans-serif',
            fontMono: t('--font-mono') || 'ui-monospace, monospace',
            sev: { critical: t('--dd-sev-critical'), high: t('--dd-sev-high'), medium: t('--dd-sev-medium'), low: t('--dd-sev-low'), info: t('--dd-sev-info') },
            risk: { urgent: t('--dd-risk-urgent'), needsAction: t('--dd-risk-needs-action'), medium: t('--dd-risk-medium'), low: t('--dd-risk-low') },
            grade: { a: t('--dd-grade-a'), b: t('--dd-grade-b'), c: t('--dd-grade-c'), d: t('--dd-grade-d'), f: t('--dd-grade-f') },
            chart: chart
        };
    };

    /* ---------------- theme ---------------- */

    var themeListeners = [];
    var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

    function readPref() {
        var pref = window.__ddThemePref || root.getAttribute('data-theme-pref');
        if (pref !== 'light' && pref !== 'dark') { pref = 'system'; }
        return pref;
    }

    function resolve(pref) {
        return pref === 'dark' || (pref === 'system' && !!(mq && mq.matches)) ? 'dark' : 'light';
    }

    function applyTheme(pref) {
        var theme = resolve(pref);
        var changed = root.classList.contains('dojo-dark') !== (theme === 'dark');
        root.classList.toggle('dojo-dark', theme === 'dark');
        root.style.colorScheme = theme;
        root.setAttribute('data-theme', theme);
        window.__ddThemePref = pref;
        if (changed) {
            document.dispatchEvent(new CustomEvent('dd:themechange', { detail: { theme: theme, pref: pref } }));
        }
        return theme;
    }

    DDPro.theme = {
        get: function () { var pref = readPref(); return { pref: pref, theme: resolve(pref) }; },
        set: function (pref, opts) {
            opts = opts || {};
            if (pref !== 'light' && pref !== 'dark') { pref = 'system'; }
            try { localStorage.setItem(THEME_KEY, pref); } catch (e) { /* storage unavailable */ }
            if (root.hasAttribute('data-theme-pref')) { root.setAttribute('data-theme-pref', pref); }
            applyTheme(pref);
            document.dispatchEvent(new CustomEvent('dd:themepref', { detail: { pref: pref } }));
            if (opts.persist !== false && window.DDShell && window.DDShell.savePrefs) {
                window.DDShell.savePrefs({ theme: pref });
            }
            return resolve(pref);
        }
    };

    if (mq) {
        var onSystemChange = function () { if (readPref() === 'system') { applyTheme('system'); } };
        if (mq.addEventListener) { mq.addEventListener('change', onSystemChange); } else if (mq.addListener) { mq.addListener(onSystemChange); }
    }

    document.addEventListener('dd:themechange', function (e) {
        themeListeners.slice().forEach(function (fn) {
            try { fn(e.detail); } catch (err) { if (window.console) { console.error(err); } }
        });
    });

    DDPro.onThemeChange = function (fn) {
        themeListeners.push(fn);
        return function () { themeListeners = themeListeners.filter(function (f) { return f !== fn; }); };
    };

    /* ---------------- CSRF + fetch ---------------- */

    DDPro.csrfToken = function () {
        var meta = document.querySelector('meta[name="csrf-token"]');
        if (meta && meta.content) { return meta.content; }
        var input = document.querySelector('input[name="csrfmiddlewaretoken"]');
        return input ? input.value : '';
    };

    DDPro.fetchJSON = function (url, opts) {
        opts = opts || {};
        var method = (opts.method || 'GET').toUpperCase();
        var headers = Object.assign({ 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, opts.headers || {});
        var body = opts.body;
        if (body !== undefined && body !== null && !(body instanceof FormData) && typeof body !== 'string') {
            body = JSON.stringify(body);
            headers['Content-Type'] = 'application/json';
        }
        if (['GET', 'HEAD', 'OPTIONS', 'TRACE'].indexOf(method) === -1) {
            headers['X-CSRFToken'] = DDPro.csrfToken();
        }
        return fetch(url, { method: method, headers: headers, body: body, credentials: 'same-origin', signal: opts.signal })
            .then(function (res) {
                var ct = res.headers.get('content-type') || '';
                var parse = ct.indexOf('application/json') !== -1 ? res.json() : res.text();
                return parse.then(function (data) {
                    if (!res.ok) {
                        var err = new Error((data && data.error) || ('Request failed with status ' + res.status));
                        err.status = res.status;
                        err.data = data;
                        throw err;
                    }
                    return data;
                });
            });
    };

    /* ---------------- formatting ---------------- */

    function isNum(n) { return typeof n === 'number' ? isFinite(n) : (n !== null && n !== undefined && n !== '' && isFinite(Number(n))); }
    var lang = root.getAttribute('lang') || undefined;

    DDPro.fmt = {
        number: function (n, o) {
            if (!isNum(n)) { return EM_DASH; }
            o = o || {};
            var opts = { maximumFractionDigits: o.digits !== undefined ? o.digits : 0 };
            if (o.digits !== undefined) { opts.minimumFractionDigits = o.digits; }
            if (o.compact) { opts.notation = 'compact'; opts.maximumFractionDigits = 1; delete opts.minimumFractionDigits; }
            try { return new Intl.NumberFormat(lang, opts).format(Number(n)); } catch (e) { return String(n); }
        },
        pct: function (n, digits, o) {
            if (!isNum(n)) { return EM_DASH; }
            var v = Number(n) * ((o && o.ratio) ? 100 : 1);
            return DDPro.fmt.number(v, { digits: digits || 0 }) + '%';
        },
        days: function (n, digits) {
            if (!isNum(n)) { return EM_DASH; }
            var v = Number(n);
            var s = DDPro.fmt.number(v, { digits: digits || 0 });
            return s + (Math.abs(v) === 1 && !digits ? ' day' : ' days');
        },
        relative: function (date) {
            if (!date) { return EM_DASH; }
            var d = date instanceof Date ? date : new Date(date);
            if (isNaN(d.getTime())) { return EM_DASH; }
            var diff = (d.getTime() - Date.now()) / 1000;
            var abs = Math.abs(diff);
            var units = [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60]];
            if (abs < 45) { return 'just now'; }
            for (var i = 0; i < units.length; i++) {
                if (abs >= units[i][1]) {
                    var value = Math.round(diff / units[i][1]);
                    try { return new Intl.RelativeTimeFormat(lang, { numeric: 'auto' }).format(value, units[i][0]); } catch (e) { return value + ' ' + units[i][0] + 's'; }
                }
            }
            return 'just now';
        }
    };

    /* ---------------- charts ---------------- */

    function applyChartDefaults(tk) {
        if (!window.Chart) { return; }
        var C = window.Chart;
        C.defaults.color = tk.muted;
        C.defaults.borderColor = tk.line;
        C.defaults.font.family = tk.fontSans;
        C.defaults.font.size = 12;
        C.defaults.plugins.legend.labels.usePointStyle = true;
        C.defaults.plugins.legend.labels.boxWidth = 8;
        C.defaults.plugins.legend.labels.boxHeight = 8;
        C.defaults.plugins.tooltip.backgroundColor = tk.dark ? tk.elev : tk.text;
        C.defaults.plugins.tooltip.titleColor = tk.dark ? tk.text : tk.panel;
        C.defaults.plugins.tooltip.bodyColor = tk.dark ? tk.text : tk.panel;
        C.defaults.plugins.tooltip.borderColor = tk.line;
        C.defaults.plugins.tooltip.borderWidth = tk.dark ? 1 : 0;
        C.defaults.plugins.tooltip.cornerRadius = 6;
        C.defaults.plugins.tooltip.padding = 10;
        C.defaults.plugins.tooltip.titleFont = { family: tk.fontSans, weight: '600' };
        C.defaults.maintainAspectRatio = false;
        if (C.defaults.scale) {
            C.defaults.scale.grid.color = tk.line;
            C.defaults.scale.ticks.color = tk.faint;
        }
    }

    var charts = [];

    DDPro.chart = function (canvas, config) {
        if (typeof canvas === 'string') { canvas = document.getElementById(canvas); }
        if (!canvas || !window.Chart) { return null; }
        var handle = { chart: null, config: config };
        function build() {
            var tk = DDPro.tokens();
            applyChartDefaults(tk);
            var existing = window.Chart.getChart ? window.Chart.getChart(canvas) : null;
            if (existing) { existing.destroy(); }
            var cfg = typeof handle.config === 'function' ? handle.config(tk) : handle.config;
            handle.chart = new window.Chart(canvas, cfg);
        }
        handle.update = function (newConfig) { if (newConfig) { handle.config = newConfig; } build(); return handle; };
        handle.destroy = function () {
            if (handle.chart) { handle.chart.destroy(); handle.chart = null; }
            charts = charts.filter(function (h) { return h !== handle; });
        };
        handle.rebuild = build;
        build();
        charts.push(handle);
        return handle;
    };

    DDPro.onThemeChange(function () {
        charts.forEach(function (h) {
            if (!document.body.contains(h.chart && h.chart.canvas)) { return; }
            h.rebuild();
        });
    });

    /* ---------------- toast ---------------- */

    DDPro.toast = function (text, severity, opts) {
        if (window.DDShell && window.DDShell.toast) { return window.DDShell.toast(text, severity, opts); }
        if (window.console) { console.log('[' + (severity || 'info') + '] ' + text); }
        return null;
    };

    /* ---------------- drawer ---------------- */

    var drawerEl = null;
    var drawerReturnFocus = null;
    var drawerOnClose = null;

    function ensureDrawer() {
        if (drawerEl) { return drawerEl; }
        drawerEl = document.createElement('div');
        drawerEl.className = 'dd-drawer-layer';
        drawerEl.hidden = true;
        var mask = document.createElement('div');
        mask.className = 'dd-drawer-mask';
        mask.addEventListener('click', function () { DDPro.drawer.close(); });
        var panel = document.createElement('aside');
        panel.className = 'dd-drawer';
        panel.setAttribute('role', 'dialog');
        panel.setAttribute('aria-modal', 'true');
        panel.tabIndex = -1;
        var head = document.createElement('div');
        head.className = 'dd-drawer__header';
        var title = document.createElement('h2');
        title.className = 'dd-drawer__title';
        title.id = 'dd-drawer-title';
        panel.setAttribute('aria-labelledby', title.id);
        var close = document.createElement('button');
        close.type = 'button';
        close.className = 'dd-btn dd-btn--text dd-btn--icon dd-drawer__close';
        close.setAttribute('aria-label', 'Close');
        var icon = document.createElement('i');
        icon.className = 'fa-solid fa-xmark';
        icon.setAttribute('aria-hidden', 'true');
        close.appendChild(icon);
        close.addEventListener('click', function () { DDPro.drawer.close(); });
        head.appendChild(title);
        head.appendChild(close);
        var body = document.createElement('div');
        body.className = 'dd-drawer__body';
        panel.appendChild(head);
        panel.appendChild(body);
        drawerEl.appendChild(mask);
        drawerEl.appendChild(panel);
        document.body.appendChild(drawerEl);
        drawerEl.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') { e.stopPropagation(); DDPro.drawer.close(); }
        });
        return drawerEl;
    }

    function sameOrigin(url) {
        try { return new URL(url, window.location.href).origin === window.location.origin; } catch (e) { return false; }
    }

    DDPro.drawer = {
        open: function (content, opts) {
            opts = opts || {};
            var isNode = content instanceof Node;
            if (!isNode && !(typeof content === 'string' && sameOrigin(content))) {
                return Promise.reject(new Error('DDPro.drawer.open expects a DOM node or a same-origin URL'));
            }
            var layer = ensureDrawer();
            var panel = layer.querySelector('.dd-drawer');
            var body = layer.querySelector('.dd-drawer__body');
            layer.querySelector('.dd-drawer__title').textContent = opts.title || '';
            panel.style.width = opts.width || '';
            drawerOnClose = opts.onClose || null;
            while (body.firstChild) { body.removeChild(body.firstChild); }
            drawerReturnFocus = document.activeElement;
            layer.hidden = false;
            root.classList.add('dd-drawer-is-open');
            panel.focus({ preventScroll: true });
            requestAnimationFrame(function () { layer.classList.add('is-open'); });
            if (isNode) {
                body.appendChild(content);
                return Promise.resolve(body);
            }
            var loading = document.createElement('div');
            loading.className = 'dd-skeleton dd-drawer__loading';
            body.appendChild(loading);
            return fetch(content, { credentials: 'same-origin', headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                .then(function (res) {
                    if (!res.ok) { throw new Error('Request failed with status ' + res.status); }
                    return res.text();
                })
                .then(function (html) {
                    // A same-origin, server-rendered (auto-escaped) fragment, as htmx would swap it.
                    var tpl = document.createElement('template');
                    tpl.innerHTML = html;
                    body.replaceChildren(tpl.content);
                    if (window.htmx) { window.htmx.process(body); }
                    return body;
                })
                .catch(function (err) {
                    var p = document.createElement('p');
                    p.className = 'dd-alert dd-alert--danger';
                    p.textContent = 'This panel could not be loaded. ' + err.message;
                    body.replaceChildren(p);
                    return body;
                });
        },
        close: function () {
            if (!drawerEl || drawerEl.hidden) { return; }
            drawerEl.classList.remove('is-open');
            root.classList.remove('dd-drawer-is-open');
            var layer = drawerEl;
            setTimeout(function () { layer.hidden = true; }, 220);
            if (drawerOnClose) { try { drawerOnClose(); } catch (e) { /* ignore */ } }
            if (drawerReturnFocus && drawerReturnFocus.focus) { drawerReturnFocus.focus(); }
        },
        isOpen: function () { return !!(drawerEl && !drawerEl.hidden && drawerEl.classList.contains('is-open')); }
    };

    /* ---------------- treemap layout (squarified) ---------------- */

    function worst(row, side) {
        var s = 0, max = 0, min = Infinity;
        row.forEach(function (it) { s += it.area; max = Math.max(max, it.area); min = Math.min(min, it.area); });
        return Math.max(side * side * max / (s * s), (s * s) / (side * side * min));
    }
    function layoutRow(row, r, out) {
        var s = row.reduce(function (a, it) { return a + it.area; }, 0);
        if (r.w >= r.h) {
            var colW = s / r.h, yy = r.y;
            row.forEach(function (it) { var hh = it.area / colW; out.push({ x: r.x, y: yy, w: colW, h: hh, item: it.item }); yy += hh; });
            return { x: r.x + colW, y: r.y, w: r.w - colW, h: r.h };
        }
        var rowH = s / r.w, xx = r.x;
        row.forEach(function (it) { var ww = it.area / rowH; out.push({ x: xx, y: r.y, w: ww, h: rowH, item: it.item }); xx += ww; });
        return { x: r.x, y: r.y + rowH, w: r.w, h: r.h - rowH };
    }
    function squarify(items, rect) {
        var total = items.reduce(function (a, it) { return a + it.value; }, 0);
        if (!total || rect.w <= 0 || rect.h <= 0) { return []; }
        var scale = rect.w * rect.h / total;
        var rest = items.filter(function (it) { return it.value > 0; })
            .sort(function (a, b) { return b.value - a.value; })
            .map(function (it) { return { area: it.value * scale, item: it }; });
        var out = [], row = [], r = rect;
        while (rest.length) {
            var side = Math.min(r.w, r.h);
            if (!row.length || worst(row.concat([rest[0]]), side) <= worst(row, side)) { row.push(rest.shift()); }
            else { r = layoutRow(row, r, out); row = []; }
        }
        if (row.length) { layoutRow(row, r, out); }
        return out;
    }

    // groups: [{label, value, children: [{label, value, title, href}]}] or flat items.
    function treemapLayout(width, height, items, nested) {
        var GROUP_HEAD = 22;
        if (!nested) { return { tiles: squarify(items, { x: 0, y: 0, w: width, h: height }), groups: [] }; }
        var groupItems = items.map(function (g) {
            var val = g.value !== undefined ? g.value : (g.children || []).reduce(function (a, c) { return a + (c.value || 0); }, 0);
            return Object.assign({}, g, { value: val });
        });
        var groups = squarify(groupItems, { x: 0, y: 0, w: width, h: height });
        var tiles = [];
        groups.forEach(function (g) {
            var inner = { x: g.x + 2, y: g.y + GROUP_HEAD, w: Math.max(0, g.w - 4), h: Math.max(0, g.h - GROUP_HEAD - 2) };
            squarify(g.item.children || [], inner).forEach(function (tile) { tile.group = g.item; tiles.push(tile); });
        });
        return { tiles: tiles, groups: groups };
    }

    DDPro.treemapLayout = treemapLayout;
})();

