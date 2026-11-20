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
 * DDPro.select   Pro select / listbox over native <select> elements (shell.js starts it on every page).
 *     The native select stays the source of truth: hidden, it keeps its name, required and value, and a
 *     choice fires bubbling 'input' and 'change' events on it. Programmatic writes (value, selectedIndex,
 *     option.selected, jQuery .val()), added options, disabled/required changes, form resets, htmx swaps
 *     and new selects are picked up automatically. A search box appears above 10 options (data-dd-search=
 *     "true"|"false" overrides), options render lazily above 200, optgroups and disabled options are kept,
 *     hidden options are left out (as a native select does).
 *     DDPro.select.enhance(select, { search })   enhance one select; returns its instance
 *     DDPro.select.refresh(select) / .destroy(select) / .get(select) / .enhanceAll(rootNode)
 *     data-dd-creatable (or { creatable: true }): typing a new value and pressing Enter, Tab or comma adds it.
 *     jQuery .chosen() and .select2() calls get the Pro select (placeholder and tags options honoured);
 *     Tagulous tag pickers keep select2, recognised by the quotedTags option Tagulous passes.
 *     Opt out: data-dd-native on a select or an ancestor, <html data-dd-native-selects>, or
 *     DDPro.select.auto = false before DOMContentLoaded (the shims then call the real plugins).
 *
 * DDPro.tableViews(rootEl, config)
 *     config (table_views.picker_context): { key, columns, storage, endpoint, defaultEndpoint, active, views, path }.
 *     The saved-view "Default" picker (P5 5.5) rendered by pro/shell/_table_views.html; started automatically for
 *     every [data-pro-table-views] on the page, before the page's own table script runs. rootEl's json_script
 *     config carries the endpoints, the table's registered columns and the active view. Applying a view writes its
 *     columns and density where the page's script keeps them in this browser (explorer.js or remediation.js) and
 *     navigates to the view's URL (?<its query>&tv=<id>), where the server re-runs the page's authorized query and
 *     redirects nothing it may not show; the active view's column order is applied on load. Save as New / Update
 *     post the current columns, density and query string; Reset All Preferences clears this browser's layout and
 *     the caller's own default for the table. DOM text is set with textContent.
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

    /* ---------------- select / listbox ---------------- */

    // A Pro-style select (PrimeVue Select / checkbox Listbox) layered over a native <select>, which
    // stays in the form as the source of truth: it keeps its name, value and validation, and every
    // choice is written to it and announced with bubbling 'input' and 'change' events.
    var SEARCH_MIN = 10;      // a search box above this many options
    var LAZY_MIN = 200;       // render options in chunks above this many matches
    var LAZY_CHUNK = 100;
    var listboxes = new WeakMap();
    var listboxSeq = 0;
    var openListbox = null;
    var dirty = new Set();
    var flushQueued = false;

    function el(tag, cls, attrs) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (attrs) { Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); }); }
        return node;
    }

    function icon(cls) { return el('i', cls, { 'aria-hidden': 'true' }); }

    function fire(select) {
        select.dispatchEvent(new Event('input', { bubbles: true }));
        select.dispatchEvent(new Event('change', { bubbles: true }));
    }

    function queueSync(select) {
        if (!listboxes.has(select)) { return; }
        dirty.add(select);
        if (flushQueued) { return; }
        flushQueued = true;
        Promise.resolve().then(function () {
            flushQueued = false;
            var batch = Array.from(dirty);
            dirty.clear();
            batch.forEach(function (s) { var lb = listboxes.get(s); if (lb) { lb.sync(); } });
        });
    }

    function ownerSelect(node) {
        while (node && node.nodeType === 1) {
            if (node.tagName === 'SELECT') { return node; }
            node = node.parentNode;
        }
        return null;
    }

    // Programmatic writes (select.value = x, jQuery .val(x), option.selected = true) fire no event,
    // so the setters are wrapped to resynchronise the enhanced control.
    function hookSetter(proto, prop, toSelect) {
        var d = Object.getOwnPropertyDescriptor(proto, prop);
        if (!d || !d.set || !d.configurable) { return; }
        Object.defineProperty(proto, prop, {
            configurable: true,
            enumerable: d.enumerable,
            get: d.get,
            set: function (v) { d.set.call(this, v); var s = toSelect(this); if (s) { queueSync(s); } }
        });
    }
    if (window.HTMLSelectElement && window.HTMLOptionElement) {
        hookSetter(HTMLSelectElement.prototype, 'value', function (s) { return s; });
        hookSetter(HTMLSelectElement.prototype, 'selectedIndex', function (s) { return s; });
        hookSetter(HTMLOptionElement.prototype, 'selected', function (o) { return ownerSelect(o.parentNode); });
    }

    function skipSelect(select) {
        if (!select || select.tagName !== 'SELECT' || listboxes.has(select)) { return true; }
        if (!select.isConnected || select.closest('[data-dd-native], template, .flatpickr-calendar, .dd-listbox-panel')) { return true; }
        // select2 (Tagulous tag pickers) and chosen own these; a script-hidden select is managed by its page.
        if (select.classList.contains('select2-hidden-accessible') || select.hidden || select.style.display === 'none') { return true; }
        if (!select.multiple && select.size > 1) { return true; }
        var next = select.nextElementSibling;
        return !!(next && next.classList && next.classList.contains('chosen-container'));
    }

    function labelText(select) {
        var aria = select.getAttribute('aria-label') || select.getAttribute('data-placeholder') || select.title;
        if (aria) { return aria; }
        var lab = select.labels && select.labels[0];
        return lab ? lab.textContent.trim() : (select.name || '').replace(/[_-]+/g, ' ');
    }

    function Listbox(select, opts) {
        opts = opts || {};
        this.select = select;
        this.multiple = select.multiple;
        this.id = 'dd-listbox-' + (++listboxSeq);
        this.creatable = opts.creatable !== undefined ? !!opts.creatable : select.hasAttribute('data-dd-creatable');
        var searchAttr = select.getAttribute('data-dd-search');
        this.searchMode = opts.search !== undefined ? opts.search : (searchAttr === 'true' ? true : (searchAttr === 'false' ? false : 'auto'));
        this.query = '';
        this.active = -1;
        this.view = [];
        this.rows = [];
        this.rendered = 0;
        this.typed = '';
        this.typedAt = 0;
        this.saved = { tabindex: select.getAttribute('tabindex'), ariaHidden: select.getAttribute('aria-hidden') };
        this.build();
        this.sync();
    }

    Listbox.prototype.build = function () {
        var self = this;
        var select = this.select;
        var cs = getComputedStyle(select);
        var width = select.offsetWidth;
        var wrap = this.wrap = el('div', 'dd-listbox' + (this.multiple ? ' dd-listbox--multiple' : ''));
        var inlineWidth = select.style.width;
        if (inlineWidth && inlineWidth !== 'auto') {
            wrap.style.width = inlineWidth;
        } else if (!inlineWidth && (/(^|\s)(form-control|dd-select|filter-form-control)(\s|$)/.test(select.className) || cs.display === 'block')) {
            wrap.classList.add('dd-listbox--block');
        } else if (width) {
            // PrimeVue's inline Select sizes to its value; the native width is the floor.
            wrap.style.minWidth = width + 'px';
        }
        if (/(^|\s)(dd-select--sm|input-sm|form-control-sm)(\s|$)/.test(select.className)) { wrap.classList.add('dd-listbox--sm'); }
        ['minWidth', 'maxWidth'].forEach(function (k) { if (select.style[k]) { wrap.style[k] = select.style[k]; } });

        var trigger = this.trigger = el('div', 'dd-listbox__trigger', {
            role: 'combobox', tabindex: '0', 'aria-haspopup': 'listbox', 'aria-expanded': 'false', 'aria-controls': this.id + '-list'
        });
        var labels = select.labels ? Array.prototype.slice.call(select.labels) : [];
        if (labels.length) {
            trigger.setAttribute('aria-labelledby', labels.map(function (l) {
                if (!l.id) { l.id = self.id + '-label-' + Math.random().toString(36).slice(2, 7); }
                return l.id;
            }).join(' '));
        } else {
            trigger.setAttribute('aria-label', labelText(select));
        }
        if (select.title) { trigger.title = select.title; }
        this.valueEl = el('span', 'dd-listbox__value');
        this.clearEl = icon('fa-regular fa-circle-xmark dd-listbox__clear');
        this.clearEl.hidden = true;
        var dd = el('span', 'dd-listbox__dropdown', { 'aria-hidden': 'true' });
        dd.appendChild(icon('fa-solid fa-chevron-down'));
        trigger.appendChild(this.valueEl);
        trigger.appendChild(this.clearEl);
        trigger.appendChild(dd);
        wrap.appendChild(trigger);
        this.errorEl = el('span', 'dd-listbox__error', { id: this.id + '-error', role: 'alert' });
        this.errorEl.hidden = true;
        wrap.appendChild(this.errorEl);

        select.parentNode.insertBefore(wrap, select.nextSibling);
        select.classList.add('dd-listbox-native');
        select.setAttribute('tabindex', '-1');
        select.setAttribute('aria-hidden', 'true');

        trigger.addEventListener('click', function (e) {
            if (self.disabled) { return; }
            if (e.target === self.clearEl) { e.stopPropagation(); self.clear(); return; }
            var chip = e.target.closest('.dd-listbox__chip-remove');
            if (chip) {
                e.stopPropagation();
                var opt = select.options[Number(chip.getAttribute('data-index'))];
                if (opt && !opt.disabled) { opt.selected = false; fire(select); self.sync(); }
                return;
            }
            if (self.isOpen()) { self.close(true); } else { self.open(); }
        });
        trigger.addEventListener('keydown', function (e) { self.onKey(e, false); });
        this.onSelectFocus = function () { if (!self.disabled) { trigger.focus(); } };
        select.addEventListener('focus', this.onSelectFocus);
    };

    Listbox.prototype.isOpen = function () { return openListbox === this; };

    Listbox.prototype.sync = function () {
        var select = this.select;
        if (!select.isConnected) { this.destroy(); return; }
        if (select.multiple !== this.multiple) { var s = select; this.destroy(); enhance(s); return; }
        this.disabled = select.disabled || !!select.closest('fieldset:disabled');
        this.wrap.classList.toggle('is-disabled', this.disabled);
        this.trigger.setAttribute('tabindex', this.disabled ? '-1' : '0');
        this.trigger.setAttribute('aria-disabled', this.disabled ? 'true' : 'false');
        if (select.required) { this.trigger.setAttribute('aria-required', 'true'); } else { this.trigger.removeAttribute('aria-required'); }
        var value = this.valueEl;
        value.replaceChildren();
        var placeholder = select.getAttribute('data-placeholder') || select.getAttribute('placeholder') || '';
        if (this.multiple) {
            var chosen = Array.prototype.filter.call(select.options, function (o) { return o.selected; });
            value.classList.toggle('is-placeholder', !chosen.length);
            if (!chosen.length) { value.textContent = placeholder || ' '; }
            chosen.forEach(function (o) {
                var chip = el('span', 'dd-listbox__chip');
                var label = el('span', 'dd-listbox__chip-label');
                label.textContent = o.text;
                chip.appendChild(label);
                if (!o.disabled) {
                    var x = icon('fa-regular fa-circle-xmark dd-listbox__chip-remove');
                    x.setAttribute('data-index', String(o.index));
                    chip.appendChild(x);
                }
                value.appendChild(chip);
            });
            this.clearEl.hidden = true;
        } else {
            var opt = select.selectedIndex >= 0 ? select.options[select.selectedIndex] : null;
            var empty = !opt || opt.value === '';
            value.textContent = opt ? (opt.text || placeholder || ' ') : (placeholder || ' ');
            value.classList.toggle('is-placeholder', empty);
            var hasBlank = Array.prototype.some.call(select.options, function (o) { return o.value === '' && !o.disabled; });
            this.clearEl.hidden = empty || select.required || !hasBlank || this.disabled;
        }
        if (!select.validity || select.validity.valid) { this.setError(''); }
        if (this.isOpen()) { this.render(true); }
    };

    Listbox.prototype.setError = function (message) {
        this.wrap.classList.toggle('is-invalid', !!message);
        this.errorEl.textContent = message || '';
        this.errorEl.hidden = !message;
        if (message) {
            this.trigger.setAttribute('aria-invalid', 'true');
            this.trigger.setAttribute('aria-describedby', this.errorEl.id);
        } else {
            this.trigger.removeAttribute('aria-invalid');
            this.trigger.removeAttribute('aria-describedby');
        }
    };

    Listbox.prototype.clear = function () {
        var select = this.select;
        var blank = Array.prototype.find.call(select.options, function (o) { return o.value === '' && !o.disabled; });
        if (!blank || blank.selected) { return; }
        blank.selected = true;
        fire(select);
        this.sync();
        this.trigger.focus();
    };

    Listbox.prototype.wantsSearch = function () {
        if (this.creatable) { return true; }
        if (this.searchMode !== 'auto') { return !!this.searchMode; }
        return this.select.options.length > SEARCH_MIN;
    };

    Listbox.prototype.buildPanel = function () {
        var self = this;
        var panel = this.panel = el('div', 'dd-listbox-panel' + (this.multiple ? ' dd-listbox-panel--multiple' : ''));
        panel.hidden = true;
        if (this.wantsSearch()) {
            var header = el('div', 'dd-listbox-panel__header');
            if (this.multiple) {
                this.allEl = el('span', 'dd-listbox__checkbox', { role: 'checkbox', 'aria-checked': 'false', 'aria-label': 'Select all' });
                this.allEl.appendChild(icon('fa-solid fa-check'));
                this.allEl.addEventListener('mousedown', function (e) { e.preventDefault(); });
                this.allEl.addEventListener('click', function () { self.toggleAll(); });
                header.appendChild(this.allEl);
            }
            var box = el('label', 'dd-listbox-panel__search');
            var hint = this.creatable ? (this.select.getAttribute('data-dd-create-placeholder') || 'Search or add') : 'Search';
            this.searchEl = el('input', '', {
                type: 'text', role: 'searchbox', autocomplete: 'off', 'aria-controls': this.id + '-list',
                'aria-label': hint, placeholder: hint
            });
            box.appendChild(this.searchEl);
            box.appendChild(icon('fa-solid fa-magnifying-glass'));
            header.appendChild(box);
            panel.appendChild(header);
            this.searchEl.addEventListener('input', function () { self.query = self.searchEl.value; self.render(false); });
            this.searchEl.addEventListener('keydown', function (e) { self.onKey(e, true); });
        }
        var scroller = this.scroller = el('div', 'dd-listbox-panel__scroller');
        this.listEl = el('ul', 'dd-listbox__list', { role: 'listbox', id: this.id + '-list', tabindex: '-1' });
        if (this.multiple) { this.listEl.setAttribute('aria-multiselectable', 'true'); }
        if (this.trigger.getAttribute('aria-labelledby')) { this.listEl.setAttribute('aria-labelledby', this.trigger.getAttribute('aria-labelledby')); }
        scroller.appendChild(this.listEl);
        panel.appendChild(scroller);
        panel.addEventListener('mousedown', function (e) { if (e.target !== self.searchEl) { e.preventDefault(); } });
        this.listEl.addEventListener('click', function (e) {
            var li = e.target.closest('.dd-listbox__option');
            if (li) { self.choose(Number(li.getAttribute('data-view'))); }
        });
        this.listEl.addEventListener('mousemove', function (e) {
            var li = e.target.closest('.dd-listbox__option');
            if (li) { var i = Number(li.getAttribute('data-view')); if (i !== self.active) { self.setActive(i, false); } }
        });
        scroller.addEventListener('scroll', function () {
            if (self.rendered < self.rows.length && scroller.scrollTop + scroller.clientHeight >= scroller.scrollHeight - 72) {
                self.renderMore(self.rendered + LAZY_CHUNK);
            }
        });
    };

    Listbox.prototype.model = function () {
        var q = this.query.trim().toLowerCase();
        var rows = [];
        var view = [];
        var lastGroup = null;
        Array.prototype.forEach.call(this.select.options, function (o) {
            var text = o.text;
            if (o.hidden) { return; } // as in a native select: a hidden option is not offered
            if (q && text.toLowerCase().indexOf(q) === -1) { return; }
            var group = o.parentNode && o.parentNode.tagName === 'OPTGROUP' ? o.parentNode : null;
            if (group !== lastGroup) {
                lastGroup = group;
                if (group) { rows.push({ group: group.label }); }
            }
            var disabled = o.disabled || !!(group && group.disabled);
            rows.push({ option: o, view: view.length, disabled: disabled });
            view.push({ option: o, row: rows.length - 1, disabled: disabled });
        });
        this.rows = rows;
        this.view = view;
    };

    Listbox.prototype.render = function (keepActive) {
        var prevOption = keepActive && this.view[this.active] ? this.view[this.active].option : null;
        this.model();
        this.listEl.replaceChildren();
        this.rendered = 0;
        if (!this.view.length) {
            var empty = el('li', 'dd-listbox__empty', { role: 'option', 'aria-disabled': 'true' });
            empty.textContent = 'No results found';
            this.listEl.appendChild(empty);
            this.setActive(-1, false);
            this.syncAll();
            return;
        }
        this.renderMore(this.rows.length > LAZY_MIN ? LAZY_CHUNK : this.rows.length);
        var idx = -1;
        if (prevOption) { idx = this.view.findIndex(function (v) { return v.option === prevOption; }); }
        if (idx === -1 && !this.query) { idx = this.view.findIndex(function (v) { return v.option.selected && !v.disabled; }); }
        if (idx === -1) { idx = this.nextEnabled(-1, 1); }
        this.setActive(idx, true);
        this.syncAll();
    };

    Listbox.prototype.renderMore = function (upto) {
        var self = this;
        var end = Math.min(upto, this.rows.length);
        var frag = document.createDocumentFragment();
        for (var r = this.rendered; r < end; r++) {
            var row = this.rows[r];
            if (row.group !== undefined) {
                var g = el('li', 'dd-listbox__group', { role: 'presentation' });
                g.textContent = row.group;
                frag.appendChild(g);
                continue;
            }
            var o = row.option;
            var li = el('li', 'dd-listbox__option', {
                role: 'option', id: self.id + '-opt-' + o.index, 'data-view': String(row.view),
                'aria-selected': o.selected ? 'true' : 'false'
            });
            if (row.disabled) { li.classList.add('is-disabled'); li.setAttribute('aria-disabled', 'true'); }
            if (o.selected) { li.classList.add('is-selected'); }
            if (self.multiple) {
                var box = el('span', 'dd-listbox__checkbox', { 'aria-hidden': 'true' });
                box.appendChild(icon('fa-solid fa-check'));
                li.appendChild(box);
            }
            var label = el('span', 'dd-listbox__option-label');
            label.textContent = o.text;
            if (o.text.length > 40) { li.title = o.text; }
            li.appendChild(label);
            frag.appendChild(li);
        }
        this.listEl.appendChild(frag);
        this.rendered = end;
    };

    Listbox.prototype.rowEl = function (viewIndex) {
        var v = this.view[viewIndex];
        if (!v) { return null; }
        if (v.row >= this.rendered) { this.renderMore(v.row + LAZY_CHUNK); }
        return this.listEl.querySelector('[data-view="' + viewIndex + '"]');
    };

    Listbox.prototype.nextEnabled = function (from, step) {
        for (var i = from + step; i >= 0 && i < this.view.length; i += step) {
            if (!this.view[i].disabled) { return i; }
        }
        return from;
    };

    Listbox.prototype.focusEl = function () { return this.searchEl && this.panel && !this.panel.hidden ? this.searchEl : this.trigger; };

    Listbox.prototype.setActive = function (i, scroll) {
        var prev = this.listEl.querySelector('.dd-listbox__option.is-focused');
        if (prev) { prev.classList.remove('is-focused'); }
        this.active = i;
        var li = i >= 0 ? this.rowEl(i) : null;
        [this.trigger, this.searchEl].forEach(function (n) { if (n) { n.removeAttribute('aria-activedescendant'); } });
        if (!li) { return; }
        li.classList.add('is-focused');
        this.focusEl().setAttribute('aria-activedescendant', li.id);
        if (scroll) {
            var sc = this.scroller;
            if (li.offsetTop < sc.scrollTop) { sc.scrollTop = li.offsetTop - 4; } else if (li.offsetTop + li.offsetHeight > sc.scrollTop + sc.clientHeight) {
                sc.scrollTop = li.offsetTop + li.offsetHeight - sc.clientHeight + 4;
            }
        }
    };

    Listbox.prototype.syncAll = function () {
        if (!this.allEl) { return; }
        var enabled = this.view.filter(function (v) { return !v.disabled; });
        var on = enabled.filter(function (v) { return v.option.selected; }).length;
        var all = enabled.length > 0 && on === enabled.length;
        this.allEl.classList.toggle('is-checked', all);
        this.allEl.classList.toggle('is-mixed', on > 0 && !all);
        this.allEl.setAttribute('aria-checked', all ? 'true' : (on ? 'mixed' : 'false'));
        this.allEl.replaceChildren(icon(on > 0 && !all ? 'fa-solid fa-minus' : 'fa-solid fa-check'));
    };

    Listbox.prototype.toggleAll = function () {
        var enabled = this.view.filter(function (v) { return !v.disabled; });
        var target = !enabled.every(function (v) { return v.option.selected; });
        enabled.forEach(function (v) { v.option.selected = target; });
        fire(this.select);
        this.sync();
    };

    Listbox.prototype.choose = function (i) {
        var v = this.view[i];
        if (!v || v.disabled) { return; }
        var select = this.select;
        if (this.multiple) {
            v.option.selected = !v.option.selected;
            fire(select);
            this.sync();
            this.setActive(i, false);
            return;
        }
        var changed = !v.option.selected;
        select.selectedIndex = v.option.index;
        this.close(true);
        if (changed) { fire(select); }
        this.sync();
    };

    // Creatable lists (tags): a typed value with no exact match becomes a new, selected option.
    Listbox.prototype.create = function () {
        var text = (this.searchEl ? this.searchEl.value : '').trim().replace(/,+$/, '').trim();
        if (!text) { return false; }
        var select = this.select;
        var existing = Array.prototype.find.call(select.options, function (o) { return o.text.toLowerCase() === text.toLowerCase(); });
        if (existing) { existing.selected = true; } else { select.add(new Option(text, text, true, true)); }
        fire(select);
        this.searchEl.value = '';
        this.query = '';
        this.sync();
        if (!this.multiple) { this.close(true); }
        return true;
    };

    Listbox.prototype.typeahead = function (ch) {
        var now = Date.now();
        this.typed = now - this.typedAt > 500 ? ch : this.typed + ch;
        this.typedAt = now;
        var q = this.typed.toLowerCase();
        var n = this.view.length;
        var start = this.typed.length === 1 ? this.active + 1 : Math.max(this.active, 0);
        for (var k = 0; k < n; k++) {
            var i = (start + k) % n;
            var v = this.view[i];
            if (!v.disabled && v.option.text.trim().toLowerCase().indexOf(q) === 0) { this.setActive(i, true); return; }
        }
    };

    Listbox.prototype.onKey = function (e, inSearch) {
        if (this.disabled || e.isComposing) { return; }
        var key = e.key;
        var open = this.isOpen();
        var printable = key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey;
        if (!open) {
            if (key === 'ArrowDown' || key === 'ArrowUp' || key === 'Enter' || key === ' ' || key === 'Home' || key === 'End') {
                e.preventDefault();
                this.open();
                if (key === 'Home') { this.setActive(this.nextEnabled(-1, 1), true); }
                if (key === 'End') { this.setActive(this.nextEnabled(this.view.length, -1), true); }
            } else if (printable) {
                e.preventDefault();
                this.open();
                if (this.searchEl) { this.searchEl.value = key; this.query = key; this.render(false); } else { this.typeahead(key); }
            }
            return;
        }
        switch (key) {
            case 'ArrowDown': e.preventDefault(); this.setActive(this.nextEnabled(this.active, 1), true); return;
            case 'ArrowUp':
                e.preventDefault();
                if (e.altKey) { if (!this.multiple && this.active >= 0) { this.choose(this.active); } else { this.close(true); } return; }
                this.setActive(this.nextEnabled(this.active, -1), true);
                return;
            case 'PageDown': e.preventDefault(); this.setActive(this.nextEnabled(Math.min(this.active + 9, this.view.length - 2), 1), true); return;
            case 'PageUp': e.preventDefault(); this.setActive(this.nextEnabled(Math.max(this.active - 9, 1), -1), true); return;
            case 'Home': if (inSearch) { return; } e.preventDefault(); this.setActive(this.nextEnabled(-1, 1), true); return;
            case 'End': if (inSearch) { return; } e.preventDefault(); this.setActive(this.nextEnabled(this.view.length, -1), true); return;
            case 'Enter':
                e.preventDefault();
                if (inSearch && this.creatable && (this.active < 0 || this.view[this.active].option.text.toLowerCase() !== this.query.trim().toLowerCase()) && this.create()) { return; }
                if (this.active >= 0) { this.choose(this.active); }
                return;
            case 'Escape': e.preventDefault(); e.stopPropagation(); this.close(true); return;
            case 'Tab':
                // Tab never traps and is never prevented: the popup closes and, from the search field (which
                // lives in the popup, outside the page's tab order), focus returns to the trigger during this
                // keydown, so the browser's own Tab / Shift+Tab continues from the trigger in true tab order.
                // A value typed into a creatable list is committed first.
                if (inSearch && this.creatable) { this.create(); }
                this.close(inSearch);
                return;
            case ' ':
                if (inSearch) { return; }
                e.preventDefault();
                if (this.active >= 0) { this.choose(this.active); }
                return;
        }
        if (key === ',' && inSearch && this.creatable) { e.preventDefault(); this.create(); return; }
        if (printable && !inSearch) { e.preventDefault(); this.typeahead(key); }
    };

    function panelHost(trigger) {
        // An open <dialog> or [popover] renders in the top layer (and a popover light-dismisses on outside
        // clicks), and a Bootstrap modal traps focus, so the panel lives inside them; elsewhere in <body>.
        return trigger.closest('dialog[open], [popover], .modal') || document.body;
    }

    Listbox.prototype.position = function () {
        var panel = this.panel;
        var r = this.trigger.getBoundingClientRect();
        var vw = document.documentElement.clientWidth;
        var vh = window.innerHeight;
        panel.style.minWidth = r.width + 'px';
        panel.style.left = '0px';
        panel.style.top = '0px';
        // Fixed positioning resolves against a transformed ancestor, so measure the actual origin.
        var origin = panel.getBoundingClientRect();
        var w = panel.offsetWidth;
        var h = panel.offsetHeight;
        var left = Math.max(8, Math.min(r.left, vw - w - 8));
        var below = vh - r.bottom;
        var top = (below < h + 8 && r.top > below) ? r.top - h - 2 : r.bottom + 2;
        panel.style.left = (left - origin.left) + 'px';
        panel.style.top = (top - origin.top) + 'px';
    };

    Listbox.prototype.open = function () {
        if (this.disabled || this.isOpen()) { return; }
        if (openListbox) { openListbox.close(false); }
        if (!this.panel || (!!this.searchEl !== this.wantsSearch())) {
            if (this.panel) { this.panel.remove(); }
            this.searchEl = null;
            this.allEl = null;
            this.buildPanel();
        }
        var host = panelHost(this.trigger);
        if (this.panel.parentNode !== host) { host.appendChild(this.panel); }
        openListbox = this;
        this.query = '';
        if (this.searchEl) { this.searchEl.value = ''; }
        this.panel.hidden = false;
        this.render(false);
        this.position();
        this.wrap.classList.add('is-open');
        this.trigger.setAttribute('aria-expanded', 'true');
        if (this.searchEl) { this.searchEl.focus({ preventScroll: true }); this.setActive(this.active, true); }
    };

    Listbox.prototype.close = function (returnFocus) {
        if (!this.isOpen()) { return; }
        openListbox = null;
        this.panel.hidden = true;
        this.wrap.classList.remove('is-open');
        this.trigger.setAttribute('aria-expanded', 'false');
        this.trigger.removeAttribute('aria-activedescendant');
        if (returnFocus) { this.trigger.focus({ preventScroll: true }); }
    };

    Listbox.prototype.destroy = function () {
        if (this.isOpen()) { this.close(false); }
        if (this.panel) { this.panel.remove(); }
        this.wrap.remove();
        var s = this.select;
        s.classList.remove('dd-listbox-native');
        if (this.saved.tabindex === null) { s.removeAttribute('tabindex'); } else { s.setAttribute('tabindex', this.saved.tabindex); }
        if (this.saved.ariaHidden === null) { s.removeAttribute('aria-hidden'); } else { s.setAttribute('aria-hidden', this.saved.ariaHidden); }
        s.removeEventListener('focus', this.onSelectFocus);
        listboxes.delete(s);
    };

    function enhance(select, opts) {
        var existing = listboxes.get(select);
        if (existing && opts) {
            if (opts.creatable !== undefined) { existing.creatable = !!opts.creatable; }
            if (opts.search !== undefined) { existing.searchMode = opts.search; }
            existing.sync();
            return existing;
        }
        if (skipSelect(select)) { return existing || null; }
        var lb = new Listbox(select, opts);
        listboxes.set(select, lb);
        return lb;
    }

    function enhanceAll(rootNode) {
        if (DDPro.select.auto === false || !rootNode) { return; }
        if (rootNode.tagName === 'SELECT') { enhance(rootNode); return; }
        if (rootNode.querySelectorAll) { rootNode.querySelectorAll('select').forEach(function (s) { enhance(s); }); }
    }

    document.addEventListener('mousedown', function (e) {
        if (openListbox && !openListbox.wrap.contains(e.target) && !openListbox.panel.contains(e.target)) { openListbox.close(false); }
    }, true);
    document.addEventListener('focusin', function (e) {
        if (openListbox && !openListbox.wrap.contains(e.target) && !openListbox.panel.contains(e.target)) { openListbox.close(false); }
    });
    window.addEventListener('resize', function () { if (openListbox) { openListbox.position(); } });
    window.addEventListener('scroll', function (e) {
        if (!openListbox || openListbox.panel.contains(e.target)) { return; }
        var r = openListbox.trigger.getBoundingClientRect();
        if (r.bottom < 0 || r.top > window.innerHeight) { openListbox.close(false); } else { openListbox.position(); }
    }, true);

    // Constraint validation: the hidden select cannot show the browser's bubble, so the first invalid
    // one in a submit attempt takes focus on its trigger and shows the message under it.
    var invalidFocused = false;
    document.addEventListener('invalid', function (e) {
        var lb = listboxes.get(e.target);
        if (!lb) { return; }
        e.preventDefault();
        lb.setError(e.target.validationMessage);
        if (!invalidFocused) {
            invalidFocused = true;
            lb.trigger.focus();
            setTimeout(function () { invalidFocused = false; }, 0);
        }
    }, true);
    document.addEventListener('change', function (e) { if (listboxes.has(e.target)) { queueSync(e.target); } }, true);
    document.addEventListener('reset', function (e) {
        setTimeout(function () { e.target.querySelectorAll && e.target.querySelectorAll('select').forEach(queueSync); }, 0);
    }, true);

    function observe() {
        if (!window.MutationObserver) { return; }
        new MutationObserver(function (records) {
            records.forEach(function (rec) {
                var t = rec.target;
                if (t.nodeType === 1 && t.closest('.dd-listbox, .dd-listbox-panel')) { return; }
                var owner = ownerSelect(t);
                if (owner) {
                    if (rec.attributeName === 'data-dd-native' || rec.attributeName === 'hidden') {
                        var lb = listboxes.get(owner);
                        if (lb && (owner.hasAttribute('data-dd-native') || owner.hidden)) { lb.destroy(); return; }
                        if (!lb) { enhanceAll(owner); }
                        return;
                    }
                    queueSync(owner);
                    if (rec.type !== 'childList' || owner !== t) { return; }
                }
                rec.addedNodes.forEach(function (n) { if (n.nodeType === 1) { enhanceAll(n); } });
                rec.removedNodes.forEach(function (n) {
                    if (n.nodeType !== 1) { return; }
                    var gone = n.tagName === 'SELECT' ? [n] : (n.querySelectorAll ? Array.from(n.querySelectorAll('select')) : []);
                    gone.forEach(function (s) { var lb = listboxes.get(s); if (lb && !s.isConnected) { lb.destroy(); } });
                });
            });
        }).observe(document.documentElement, {
            childList: true, subtree: true, attributes: true,
            attributeFilter: ['disabled', 'required', 'multiple', 'hidden', 'label', 'data-dd-native']
        });
    }

    // chosen and select2 are replaced by the Pro select: their jQuery plugins become thin shims that
    // enhance the select (and honour its placeholder) instead. Tagulous tag pickers still use select2,
    // recognised by the quotedTags option Tagulous always passes, and so does any select2 already set up.
    function shimPlugin($, name) {
        var current;
        function wrap(real) {
            if (!real || real.__ddShim) { return real; }
            var shim = function (arg) {
                var first = this[0];
                var owned = first && first.classList && first.classList.contains('select2-hidden-accessible');
                if (DDPro.select.auto === false || (name === 'select2' && (owned || (arg && typeof arg === 'object' && arg.quotedTags)))) {
                    return real.apply(this, arguments);
                }
                if (typeof arg === 'string') {
                    if (arg === 'destroy') { this.each(function () { DDPro.select.destroy(this); }); }
                    return this;
                }
                var o = arg || {};
                var placeholder = o.placeholder_text_multiple || o.placeholder_text_single || o.placeholder;
                this.each(function () {
                    if (this.tagName !== 'SELECT') { return; }
                    if (typeof placeholder === 'string' && placeholder && !this.hasAttribute('data-placeholder')) { this.setAttribute('data-placeholder', placeholder); }
                    enhance(this, { creatable: !!o.tags });
                });
                return this;
            };
            Object.setPrototypeOf(shim, real); // statics such as select2.amd and select2.defaults stay reachable
            shim.__ddShim = true;
            return shim;
        }
        current = wrap($.fn[name]);
        Object.defineProperty($.fn, name, {
            configurable: true,
            get: function () { return current; },
            set: function (v) { current = wrap(v); }
        });
    }

    function installShims() {
        var $ = window.jQuery;
        if (!$ || !$.fn || $.fn.__ddSelectShims) { return; }
        $.fn.__ddSelectShims = true;
        shimPlugin($, 'chosen');
        shimPlugin($, 'select2');
        $(document).on('chosen:updated', 'select', function () { DDPro.select.refresh(this); });
    }

    DDPro.select = {
        auto: DDPro.select && DDPro.select.auto === false ? false : true,
        enhance: enhance,
        enhanceAll: enhanceAll,
        get: function (select) { return listboxes.get(select) || null; },
        refresh: function (select) { var lb = listboxes.get(select); if (lb) { lb.sync(); } },
        destroy: function (select) { var lb = listboxes.get(select); if (lb) { lb.destroy(); } },
        installShims: installShims,
        start: function () {
            if (DDPro.select.__started) { return; }
            DDPro.select.__started = true;
            if (DDPro.select.auto === false || root.hasAttribute('data-dd-native-selects')) { DDPro.select.auto = false; return; }
            enhanceAll(document.body);
            observe();
            document.addEventListener('htmx:afterSwap', function (e) { enhanceAll(e.detail && e.detail.target || e.target); });
        }
    };
    // Installed now, before the pages' jQuery ready handlers call .chosen() / .select2().
    installShims();

    /* ---------------- saved table views (P5 5.5) ---------------- */

    function tvStore(kind, table) {
        // Mirrors where explorer.js and remediation.js keep a table's columns and density.
        if (kind === 'remediation') {
            return {
                tableEl: function () { return document.querySelector('[data-rem-table-key="' + table + '"]'); },
                densityEl: function () { return document.querySelector('[data-rem-density]'); },
                write: function (all, visible, density) {
                    try {
                        window.localStorage.setItem('dd.rem.columns.' + table, visible.join(','));
                        window.localStorage.setItem('dd.rem.density', density === 'compact' ? 'compact' : 'comfortable');
                    } catch (e) { /* optional */ }
                },
                clear: function () {
                    try { window.localStorage.removeItem('dd.rem.columns.' + table); window.localStorage.removeItem('dd.rem.density'); } catch (e) { /* optional */ }
                }
            };
        }
        return {
            tableEl: function () { return document.querySelector('[data-pro-table="' + table + '"]'); },
            densityEl: function () { return document.querySelector('[data-pro-density="' + table + '"]'); },
            write: function (all, visible, density) {
                var hidden = all.filter(function (k) { return visible.indexOf(k) === -1; });
                try {
                    window.localStorage.setItem('dd.pro.explorer.cols.' + table, JSON.stringify(hidden));
                    window.localStorage.setItem('dd.pro.explorer.density.' + table, JSON.stringify(density === 'compact'));
                } catch (e) { /* optional */ }
            },
            clear: function () {
                try {
                    window.localStorage.removeItem('dd.pro.explorer.cols.' + table);
                    window.localStorage.removeItem('dd.pro.explorer.density.' + table);
                } catch (e) { /* optional */ }
            }
        };
    }

    function tvReorder(tableEl, order) {
        // Permute each row's [data-col] cells among the slots they already occupy, so other cells stay put.
        if (!tableEl || !order || !order.length) { return; }
        var rank = function (key) { var i = order.indexOf(key); return i === -1 ? order.length : i; };
        tableEl.querySelectorAll('tr').forEach(function (tr) {
            var cells = Array.prototype.filter.call(tr.children, function (c) { return c.hasAttribute('data-col'); });
            if (cells.length < 2) { return; }
            var slots = cells.map(function (c) { return Array.prototype.indexOf.call(tr.children, c); });
            var sorted = cells.map(function (c, i) { return { c: c, i: i }; }).sort(function (a, b) {
                return (rank(a.c.getAttribute('data-col')) - rank(b.c.getAttribute('data-col'))) || (a.i - b.i);
            }).map(function (x) { return x.c; });
            cells.forEach(function (c) { tr.removeChild(c); });
            sorted.forEach(function (c, i) { tr.insertBefore(c, tr.children[slots[i]] || null); });
        });
    }

    function tvQuery() {
        var params = new URLSearchParams(window.location.search);
        params.delete('page');
        params.delete('tv');
        return params.toString();
    }

    DDPro.tableViews = function (rootEl, opts) {
        if (!rootEl || rootEl.__ddTableViews) { return; }
        rootEl.__ddTableViews = true;
        var cfg = opts || {};
        var key = cfg.key;
        var all = cfg.columns || [];
        var store = tvStore(cfg.storage && cfg.storage.kind, cfg.storage && cfg.storage.table);
        var marker = 'dd.pro.tv.applied.' + key;
        var menu = rootEl.querySelector('[data-pro-tv-menu]');
        var dialog = rootEl.querySelector('[data-pro-tv-dialog]');
        var editing = null; // view id being updated, or null for a new view

        function readMarker() { try { return window.localStorage.getItem(marker); } catch (e) { return null; } }
        function writeMarker(v) { try { if (v === null) { window.localStorage.removeItem(marker); } else { window.localStorage.setItem(marker, v); } } catch (e) { /* optional */ } }
        function apply(id, view) {
            store.write(all, view.columns, view.density);
            writeMarker(id + ':' + view.updated);
        }

        // On load: a view applied by URL writes its layout once (later Columns/density tweaks then stick), and its
        // column order is applied every time.
        if (cfg.active) {
            if (readMarker() !== cfg.active.id + ':' + cfg.active.updated) { apply(cfg.active.id, cfg.active); }
            var reorder = function () { tvReorder(store.tableEl(), cfg.active.columns); };
            if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', reorder); } else { reorder(); }
        } else if (cfg.builtIn && readMarker() !== null) {
            store.clear();
            writeMarker(null);
        }

        if (menu) {
            menu.addEventListener('toggle', function (e) {
                if (e.newState !== 'open') { return; }
                var invoker = rootEl.querySelector('[popovertarget="' + menu.id + '"]');
                if (!invoker) { return; }
                var r = invoker.getBoundingClientRect();
                menu.style.position = 'fixed';
                menu.style.inset = 'auto';
                menu.style.margin = '0';
                menu.style.top = Math.round(r.bottom + 6) + 'px';
                var width = menu.offsetWidth || 320;
                menu.style.left = Math.round(Math.min(Math.max(8, r.left), window.innerWidth - width - 8)) + 'px';
                menu.style.maxHeight = Math.max(160, window.innerHeight - r.bottom - 16) + 'px';
                menu.style.overflowY = 'auto';
            });
        }

        function fail(err) { DDPro.toast((err && err.message) || 'Request failed', 'error'); }
        function go(href) { window.location.assign(href); }
        function viewHref(id, query) { return cfg.path + '?' + (query ? query + '&' : '') + 'tv=' + id; }

        function currentColumns() {
            var tableEl = store.tableEl();
            var order = [];
            if (tableEl) {
                tableEl.querySelectorAll('thead th[data-col]').forEach(function (th) {
                    var k = th.getAttribute('data-col');
                    if (all.indexOf(k) !== -1) { order.push({ key: k, label: th.textContent.trim() || k, on: !th.hidden }); }
                });
            }
            all.forEach(function (k) {
                if (!order.some(function (o) { return o.key === k; })) { order.push({ key: k, label: k, on: false }); }
            });
            return order;
        }
        function currentDensity() {
            var d = store.densityEl();
            return d && d.getAttribute('aria-pressed') === 'true' ? 'compact' : 'comfortable';
        }

        function columnRow(list, col) {
            var li = document.createElement('li');
            li.className = 'flex items-center gap-2';
            li.setAttribute('data-key', col.key);
            var label = document.createElement('label');
            label.className = 'flex flex-1 items-center gap-2 m-0 font-normal text-sm';
            var cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.className = 'dd-checkbox';
            cb.checked = col.on;
            var text = document.createElement('span');
            text.textContent = col.label;
            label.appendChild(cb);
            label.appendChild(text);
            li.appendChild(label);
            [['up', 'fa-arrow-up'], ['down', 'fa-arrow-down']].forEach(function (pair) {
                var b = document.createElement('button');
                b.type = 'button';
                b.className = 'dd-btn dd-btn--text dd-btn--icon dd-btn--sm';
                var name = list.getAttribute('data-' + pair[0]) + ': ' + col.label;
                b.setAttribute('aria-label', name);
                b.title = name;
                var i = document.createElement('i');
                i.className = 'fa-solid ' + pair[1];
                i.setAttribute('aria-hidden', 'true');
                b.appendChild(i);
                b.addEventListener('click', function () {
                    var sibling = pair[0] === 'up' ? li.previousElementSibling : li.nextElementSibling;
                    if (!sibling) { return; }
                    if (pair[0] === 'up') { list.insertBefore(li, sibling); } else { list.insertBefore(sibling, li); }
                    b.focus();
                });
                li.appendChild(b);
            });
            list.appendChild(li);
        }

        function openDialog(viewId, name) {
            if (!dialog) { return; }
            editing = viewId;
            var title = dialog.querySelector('[data-pro-tv-title]');
            title.textContent = title.getAttribute(viewId ? 'data-update' : 'data-new');
            dialog.querySelector('[data-pro-tv-field="name"]').value = name || '';
            var shared = dialog.querySelector('[data-pro-tv-field="shared"]');
            if (shared) { shared.checked = false; shared.closest('label').hidden = !!viewId; }
            var visibleBox = dialog.querySelector('[data-pro-tv-visible]');
            if (visibleBox) {  // RBAC mode: Only Me, Specific Groups or Everyone, and Transfer when editing
                var sharing = (viewId && cfg.views[String(viewId)] && cfg.views[String(viewId)].sharing) || { visible: 'me', groups: [] };
                var chosen = (sharing.groups || []).map(function (g) { return String(g.id); });
                visibleBox.querySelectorAll('input[name="visible"]').forEach(function (r) { r.checked = r.value === sharing.visible; });
                visibleBox.querySelectorAll('input[name="group"]').forEach(function (c) { c.checked = chosen.indexOf(c.value) !== -1; });
            }
            var transfer = dialog.querySelector('[data-pro-tv-transfer]');
            if (transfer) {
                transfer.hidden = !viewId;
                var owner = transfer.querySelector('[data-pro-tv-field="owner_group"]');
                owner.value = '';
                if (DDPro.select && DDPro.select.refresh) { DDPro.select.refresh(owner); }
            }
            var density = dialog.querySelector('[data-pro-tv-field="density"]');
            density.value = currentDensity();
            if (DDPro.select && DDPro.select.refresh) { DDPro.select.refresh(density); }
            var list = dialog.querySelector('[data-pro-tv-columns]');
            list.replaceChildren();
            currentColumns().forEach(function (col) { columnRow(list, col); });
            var error = dialog.querySelector('[data-pro-tv-error]');
            error.hidden = true;
            error.textContent = '';
            if (menu && menu.hidePopover) { try { menu.hidePopover(); } catch (e) { /* closed */ } }
            dialog.showModal();
            dialog.querySelector('[data-pro-tv-field="name"]').focus();
        }

        function submitDialog() {
            var error = dialog.querySelector('[data-pro-tv-error]');
            var columns = [];
            dialog.querySelectorAll('[data-pro-tv-columns] li').forEach(function (li) {
                if (li.querySelector('input[type=checkbox]').checked) { columns.push(li.getAttribute('data-key')); }
            });
            var state = { columns: columns, density: dialog.querySelector('[data-pro-tv-field="density"]').value, query: tvQuery() };
            var body = { name: dialog.querySelector('[data-pro-tv-field="name"]').value, state: state };
            var shared = dialog.querySelector('[data-pro-tv-field="shared"]');
            if (!editing && shared) { body.shared = shared.checked; }
            var visibleBox = dialog.querySelector('[data-pro-tv-visible]');
            if (visibleBox) {
                body.visible = (visibleBox.querySelector('input[name="visible"]:checked') || { value: 'me' }).value;
                if (body.visible === 'groups') {
                    body.groups = Array.prototype.map.call(visibleBox.querySelectorAll('input[name="group"]:checked'), function (c) { return Number(c.value); });
                }
            }
            var ownerGroup = editing && dialog.querySelector('[data-pro-tv-field="owner_group"]');
            if (ownerGroup && ownerGroup.value) { body.owner_group = Number(ownerGroup.value); }
            var url = editing ? cfg.endpoint + '/' + editing : cfg.endpoint;
            DDPro.fetchJSON(url, { method: 'POST', body: body }).then(function (view) {
                apply(view.id, view);
                dialog.close();
                go(viewHref(view.id, view.query));
            }).catch(function (err) {
                error.textContent = (err && err.message) || 'Request failed';
                error.hidden = false;
            });
        }

        if (dialog) {
            dialog.querySelector('form').addEventListener('submit', function (e) { e.preventDefault(); submitDialog(); });
            dialog.querySelectorAll('[data-pro-tv-close]').forEach(function (b) { b.addEventListener('click', function () { dialog.close(); }); });
        }

        rootEl.addEventListener('click', function (e) {
            var t = e.target.closest('[data-pro-tv-apply], [data-pro-tv-builtin], [data-pro-tv-default], [data-pro-tv-delete], [data-pro-tv-save], [data-pro-tv-update], [data-pro-tv-reset]');
            if (!t || !rootEl.contains(t)) { return; }
            if (t.hasAttribute('data-pro-tv-apply')) {
                var id = t.getAttribute('data-pro-tv-apply');
                var view = cfg.views && cfg.views[id];
                if (view) { apply(id, view); }
                return; // the link navigates
            }
            if (t.hasAttribute('data-pro-tv-builtin')) {
                store.clear();
                writeMarker(null);
                return;
            }
            e.preventDefault();
            if (t.hasAttribute('data-pro-tv-default')) {
                var on = t.getAttribute('aria-pressed') !== 'true';
                DDPro.fetchJSON(cfg.defaultEndpoint, { method: 'POST', body: { view: on ? Number(t.getAttribute('data-pro-tv-default')) : null } })
                    .then(function () { window.location.reload(); }).catch(fail);
            } else if (t.hasAttribute('data-pro-tv-delete')) {
                if (!window.confirm(t.getAttribute('aria-label') + '?')) { return; }
                DDPro.fetchJSON(cfg.endpoint + '/' + t.getAttribute('data-pro-tv-delete'), { method: 'POST', body: { op: 'delete' } })
                    .then(function () { go(cfg.path + '?tv=default'); }).catch(fail);
            } else if (t.hasAttribute('data-pro-tv-save')) {
                openDialog(null, '');
            } else if (t.hasAttribute('data-pro-tv-update')) {
                openDialog(t.getAttribute('data-pro-tv-update'), t.getAttribute('data-pro-tv-name'));
            } else if (t.hasAttribute('data-pro-tv-reset')) {
                store.clear();
                writeMarker(null);
                DDPro.fetchJSON(cfg.defaultEndpoint, { method: 'POST', body: { view: null } })
                    .catch(function () { /* restricted users have no own default to clear */ })
                    .then(function () { go(cfg.path + '?tv=default'); });
            }
        });
    };

    function startTableViews() {
        document.querySelectorAll('[data-pro-table-views]').forEach(function (rootEl) {
            var data = document.getElementById('pro-tv-config-' + rootEl.getAttribute('data-pro-table-views'));
            if (!data) { return; }
            try { DDPro.tableViews(rootEl, JSON.parse(data.textContent)); } catch (e) { /* malformed config: picker stays inert */ }
        });
    }
    // core.js runs at the end of <body>, before the pages' table scripts: start now so an applied view's layout is in
    // place when they read it, and again on DOMContentLoaded for anything rendered later.
    startTableViews();
    document.addEventListener('DOMContentLoaded', startTableViews);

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

