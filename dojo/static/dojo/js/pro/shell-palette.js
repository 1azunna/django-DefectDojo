/*
 * Command palette (Cmd/Ctrl+K or the rail's Search field), like Pro's.
 *
 * Search mode   GET pro_shell_search (authorized findings, assets, organizations,
 *               engagements, tests, locations) plus matching pages; type tabs filter by
 *               kind (cfg.searchTypes: Locations only while that feature is on).
 * Navigate mode client-side fuzzy match over the permission-filtered nav index
 *               (#dd-nav-index, embedded with json_script); tabs are the rail sections.
 * Empty query   "Recent": the last 8 destinations opened from the palette (localStorage,
 *               per user).
 * Keys          Up/Down move, Enter opens, Cmd/Ctrl+Enter opens in a new tab, Alt+Enter
 *               (or the row's "..." button) opens row actions, Tab switches mode, Left/Right
 *               change type at the start/end of the input, Esc closes.
 * All text from the server is inserted with textContent.
 */
(function () {
    'use strict';

    var dialog = document.getElementById('dd-palette');
    if (!dialog || !window.DDShell || !window.DDPro) { return; }

    var shell = window.DDShell;
    var cfg = shell.config || {};
    var i18n = dialog.querySelector('[data-dd-palette-i18n]').dataset;
    var form = dialog.querySelector('form');
    var input = dialog.querySelector('.dd-palette__input');
    var tabsEl = dialog.querySelector('[data-dd-palette-tabs]');
    var list = dialog.querySelector('#dd-palette-list');
    var caption = dialog.querySelector('[data-dd-palette-caption]');
    var empty = dialog.querySelector('[data-dd-palette-empty]');
    var seeAll = dialog.querySelector('#simple_search_submit');
    var seeAllLabel = dialog.querySelector('[data-dd-see-all-label]');
    var actionsMenu = dialog.querySelector('[data-dd-palette-actions]');
    var modeDesc = dialog.querySelector('[data-dd-mode-desc]');

    var RECENT_MAX = 8;
    var ALL_ROWS = 6;
    var recentKey = 'dd.palette.recent:' + (cfg.userId || 'anon');
    var TYPE_ICONS = {
        finding: 'fa-solid fa-bug', asset: 'fa-solid fa-boxes-stacked', organization: 'fa-solid fa-bag-shopping',
        engagement: 'fa-solid fa-inbox', test: 'fa-solid fa-vial-virus', location: 'fa-solid fa-location-dot',
        page: 'fa-solid fa-compass'
    };
    var SEARCH_TABS = ['all'].concat(cfg.searchTypes || ['finding', 'asset', 'organization', 'engagement', 'test']);

    var state = { mode: 'search', tab: 'all', rows: [], active: -1, query: '', controller: null, timer: null, returnFocus: null };

    /* ---------------- helpers ---------------- */

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = text; }
        return node;
    }

    function icon(cls) {
        var i = el('i', cls + ' fa-fw');
        i.setAttribute('aria-hidden', 'true');
        return i;
    }

    // Label with the matched substring in bold, built from text nodes only.
    function highlight(text, q) {
        var frag = document.createDocumentFragment();
        text = text || '';
        var idx = q ? text.toLowerCase().indexOf(q.toLowerCase()) : -1;
        if (idx === -1) { frag.appendChild(document.createTextNode(text)); return frag; }
        frag.appendChild(document.createTextNode(text.slice(0, idx)));
        frag.appendChild(el('b', null, text.slice(idx, idx + q.length)));
        frag.appendChild(document.createTextNode(text.slice(idx + q.length)));
        return frag;
    }

    // Only same-site paths are ever navigated to (never javascript: or another host).
    function isLocalPath(href) { return typeof href === 'string' && href.charAt(0) === '/' && href.charAt(1) !== '/' && href.charAt(1) !== '\\'; }

    function readRecent() {
        try {
            return JSON.parse(localStorage.getItem(recentKey) || '[]').filter(function (r) {
                return r && isLocalPath(r.h) && typeof r.l === 'string' && typeof r.i === 'string' && /^[a-z0-9 -]+$/.test(r.i);
            });
        } catch (e) { return []; }
    }

    function pushRecent(row) {
        try {
            var items = readRecent().filter(function (r) { return r.h !== row.href; });
            items.unshift({ h: row.href, l: row.title, i: row.icon, s: row.subtitle || '', k: row.navKey || null });
            localStorage.setItem(recentKey, JSON.stringify(items.slice(0, RECENT_MAX)));
        } catch (e) { /* storage unavailable */ }
    }

    function sectionTabs() {
        var seen = {};
        var tabs = [['all', i18n.tabAll]];
        shell.navIndex.forEach(function (e) {
            if (!seen[e.s]) { seen[e.s] = true; tabs.push([e.s, e.p[0]]); }
        });
        return tabs;
    }

    function currentTabs() {
        if (state.mode === 'navigate') { return sectionTabs(); }
        return SEARCH_TABS.map(function (t) { return [t, i18n['tab' + t.charAt(0).toUpperCase() + t.slice(1)]]; });
    }

    /* ---------------- navigate-mode matching ---------------- */

    function scoreEntry(entry, q) {
        if (!q) { return 0; }
        var ql = q.toLowerCase();
        var label = entry.l.toLowerCase();
        var hay = (entry.p.join(' ') + ' ' + (entry.w || []).join(' ')).toLowerCase();
        if (label === ql) { return 100; }
        if (label.indexOf(ql) === 0) { return 90; }
        if ((' ' + label).indexOf(' ' + ql) !== -1) { return 80; }
        if (label.indexOf(ql) !== -1) { return 70; }
        if (hay.indexOf(ql) !== -1) { return 50; }
        var all = label + ' ' + hay;
        var pos = 0;
        for (var i = 0; i < ql.length; i++) {
            if (ql[i] === ' ') { continue; }
            pos = all.indexOf(ql[i], pos);
            if (pos === -1) { return 0; }
            pos++;
        }
        return 20;
    }

    function pageRows(q, tab, max) {
        var scored = [];
        shell.navIndex.forEach(function (e) {
            if (!e.h) { return; }
            if (tab !== 'all' && e.s !== tab) { return; }
            var s = q ? scoreEntry(e, q) : 1;
            if (s > 0) { scored.push([s, e]); }
        });
        scored.sort(function (a, b) { return b[0] - a[0]; });
        return scored.slice(0, max).map(function (pair) {
            var e = pair[1];
            return {
                kind: 'page', navKey: e.k, href: e.h, title: e.l, icon: e.i,
                subtitle: e.p.join(' › '), tag: e.t, q: q
            };
        });
    }

    /* ---------------- rendering ---------------- */

    function renderTabs() {
        tabsEl.replaceChildren();
        currentTabs().forEach(function (pair) {
            var b = el('button', 'dd-palette__tab' + (pair[0] === state.tab ? ' is-active' : ''), pair[1]);
            b.type = 'button';
            b.setAttribute('role', 'tab');
            b.setAttribute('aria-selected', pair[0] === state.tab ? 'true' : 'false');
            b.setAttribute('data-tab', pair[0]);
            b.tabIndex = -1;
            tabsEl.appendChild(b);
        });
    }

    function renderRows(rows, captionText, emptyText) {
        state.rows = rows;
        state.active = rows.length ? 0 : -1;
        list.replaceChildren();
        caption.textContent = rows.length ? captionText : '';
        caption.hidden = !rows.length;
        empty.hidden = !!rows.length || !emptyText;
        empty.textContent = emptyText || '';
        var lastGroup = null;
        rows.forEach(function (row, i) {
            if (row.group && row.group !== lastGroup && i > 0) {
                list.appendChild(el('li', 'dd-palette__group', row.group)).setAttribute('role', 'presentation');
            }
            lastGroup = row.group || lastGroup;
            var li = el('li', 'dd-palette__row');
            li.id = 'dd-palette-row-' + i;
            li.setAttribute('role', 'option');
            li.setAttribute('data-index', String(i));
            li.appendChild(icon(row.icon || TYPE_ICONS.page));
            var main = el('span', 'dd-palette__row-main');
            var title = el('span', 'dd-palette__row-title');
            title.appendChild(highlight(row.title, row.q));
            main.appendChild(title);
            if (row.severity) {
                main.appendChild(el('span', 'dd-tag dd-tag--' + row.severity.toLowerCase() + ' dd-tag--sm', row.severity));
            }
            if (row.tag) {
                main.appendChild(el('span', 'dd-tag dd-tag--' + row.tag + ' dd-tag--sm', row.tag.toUpperCase()));
            }
            li.appendChild(main);
            if (row.subtitle) { li.appendChild(el('span', 'dd-palette__row-sub', row.subtitle)); }
            if (row.updated) { li.appendChild(el('span', 'dd-palette__row-date', window.DDPro.fmt.relative(row.updated))); }
            var more = el('button', 'dd-palette__row-more');
            more.type = 'button';
            more.tabIndex = -1;
            more.setAttribute('aria-label', i18n.actions || 'Actions');
            more.appendChild(icon('fa-solid fa-ellipsis'));
            li.appendChild(more);
            li.appendChild(icon('fa-solid fa-arrow-turn-down fa-rotate-90 dd-palette__row-enter'));
            list.appendChild(li);
        });
        paintActive();
    }

    function paintActive() {
        list.querySelectorAll('.dd-palette__row').forEach(function (li) {
            var on = Number(li.getAttribute('data-index')) === state.active;
            li.classList.toggle('is-active', on);
            li.setAttribute('aria-selected', on ? 'true' : 'false');
            if (on) { li.scrollIntoView({ block: 'nearest' }); }
        });
        input.setAttribute('aria-activedescendant', state.active >= 0 ? 'dd-palette-row-' + state.active : '');
    }

    // The full (legacy) search page searches more fields than quick search, so it stays one
    // keystroke away whenever there is a query: "See All N Results", or "Search all fields".
    function setSeeAll(count) {
        if (state.mode === 'search' && state.query.length >= 2) {
            seeAll.hidden = false;
            seeAllLabel.textContent = count ? i18n.seeAll.replace('%(n)s', window.DDPro.fmt.number(count)) : i18n.searchAll;
        } else {
            seeAll.hidden = true;
        }
    }

    function renderRecent() {
        var recent = readRecent().map(function (r) {
            return { kind: 'recent', href: r.h, title: r.l, icon: r.i, subtitle: r.s, navKey: r.k };
        });
        setSeeAll(0);
        renderRows(recent, i18n.recent, i18n.noRecent);
    }

    /* ---------------- search ---------------- */

    function runSearch() {
        var q = state.query;
        if (state.controller) { state.controller.abort(); state.controller = null; }
        if (!q) { renderRecent(); return; }
        if (state.mode === 'navigate') {
            var pages = pageRows(q, state.tab, 30);
            setSeeAll(0);
            renderRows(pages, i18n.pages, i18n.noResults + ' “' + q + '”');
            return;
        }
        var localPages = state.tab === 'all' ? pageRows(q, 'all', 3).map(function (r) { r.group = i18n.pages; return r; }) : [];
        if (q.length < 2) {
            setSeeAll(0);
            renderRows(localPages, i18n.pages, i18n.typeMore);
            return;
        }
        caption.textContent = i18n.searching;
        caption.hidden = false;
        setSeeAll(0);
        var controller = window.AbortController ? new AbortController() : null;
        state.controller = controller;
        var perType = state.tab === 'all' ? 4 : 12;
        var url = cfg.searchUrl + '?q=' + encodeURIComponent(q) + '&limit=12&per_type=' + perType + (state.tab === 'all' ? '' : '&type=' + encodeURIComponent(state.tab));
        window.DDPro.fetchJSON(url, { signal: controller ? controller.signal : undefined })
            .then(function (data) {
                if (q !== state.query) { return; }
                var rows = (data.results || []).filter(function (r) { return isLocalPath(r.url); }).slice(0, state.tab === 'all' ? ALL_ROWS : 12).map(function (r) {
                    return {
                        kind: 'result', type: r.type, href: r.url, title: r.title, icon: TYPE_ICONS[r.type],
                        subtitle: r.subtitle, severity: r.severity, updated: r.updated, q: q, group: i18n.results
                    };
                });
                setSeeAll(data.count);
                renderRows(rows.concat(localPages), rows.length ? i18n.results : i18n.pages,
                    i18n.noResults + ' “' + q + '”');
            })
            .catch(function (err) {
                if (err && err.name === 'AbortError') { return; }
                setSeeAll(0);
                renderRows(localPages, i18n.pages, (err && (err.status === 429 || err.status === 503) && err.message) || i18n.error);
            });
    }

    function schedule() {
        clearTimeout(state.timer);
        state.timer = setTimeout(runSearch, state.mode === 'search' ? 180 : 0);
    }

    /* ---------------- open / close / mode ---------------- */

    function setMode(mode) {
        state.mode = mode;
        state.tab = 'all';
        dialog.querySelectorAll('.dd-palette__mode').forEach(function (b) {
            var on = b.getAttribute('data-mode') === mode;
            b.classList.toggle('is-active', on);
            b.setAttribute('aria-checked', on ? 'true' : 'false');
        });
        modeDesc.textContent = mode === 'search' ? modeDesc.getAttribute('data-desc-search') : modeDesc.getAttribute('data-desc-navigate');
        renderTabs();
        runSearch();
    }

    function setTab(tab) {
        state.tab = tab;
        renderTabs();
        runSearch();
    }

    function open(mode) {
        if (dialog.open) { input.focus(); return; }
        state.returnFocus = document.activeElement;
        closeActions();
        state.query = input.value.trim();
        if (typeof dialog.showModal === 'function') { dialog.showModal(); } else { dialog.setAttribute('open', ''); }
        document.documentElement.classList.add('dd-palette-is-open');
        setMode(mode || state.mode);
        input.focus();
        input.select();
    }

    function close() {
        closeActions();
        if (dialog.open) { dialog.close(); }
        document.documentElement.classList.remove('dd-palette-is-open');
        if (state.returnFocus && state.returnFocus.focus) { state.returnFocus.focus(); }
    }

    dialog.addEventListener('close', function () { document.documentElement.classList.remove('dd-palette-is-open'); });
    dialog.addEventListener('click', function (e) { if (e.target === dialog) { close(); } });

    /* ---------------- actions ---------------- */

    function go(row, newTab) {
        if (!row || !isLocalPath(row.href)) { return; }
        pushRecent(row);
        if (newTab) { window.open(row.href, '_blank', 'noopener'); return; }
        close();
        window.location.assign(row.href);
    }

    function closeActions() {
        actionsMenu.hidden = true;
        actionsMenu.replaceChildren();
    }

    function openActions(index) {
        var row = state.rows[index];
        if (!row) { return; }
        var li = list.querySelector('[data-index="' + index + '"]');
        var d = actionsMenu.dataset;
        var items = [
            ['open', d.labelOpen, 'fa-solid fa-arrow-right'],
            ['newtab', d.labelNewtab, 'fa-solid fa-arrow-up-right-from-square'],
            ['copy', d.labelCopy, 'fa-solid fa-link']
        ];
        if (row.navKey && shell.navEntry(row.navKey)) {
            var pinned = shell.isPinned(row.navKey);
            items.push(['pin', pinned ? d.labelUnpin : d.labelPin, 'fa-solid fa-thumbtack']);
        }
        actionsMenu.replaceChildren();
        items.forEach(function (it) {
            var b = el('button', 'dd-menu__item');
            b.type = 'button';
            b.setAttribute('role', 'menuitem');
            b.setAttribute('data-action', it[0]);
            b.appendChild(icon(it[2]));
            b.appendChild(document.createTextNode(' ' + it[1]));
            actionsMenu.appendChild(b);
        });
        actionsMenu.setAttribute('data-index', String(index));
        actionsMenu.hidden = false;
        var panel = form.getBoundingClientRect();
        var r = li.getBoundingClientRect();
        actionsMenu.style.top = (r.bottom - panel.top + 4) + 'px';
        actionsMenu.querySelector('button').focus();
    }

    actionsMenu.addEventListener('click', function (e) {
        var b = e.target.closest('[data-action]');
        if (!b) { return; }
        var row = state.rows[Number(actionsMenu.getAttribute('data-index'))];
        var action = b.getAttribute('data-action');
        closeActions();
        input.focus();
        if (action === 'open') { go(row, false); }
        if (action === 'newtab') { go(row, true); }
        if (action === 'copy') {
            var url = new URL(row.href, window.location.href).href;
            if (navigator.clipboard) {
                navigator.clipboard.writeText(url).then(function () { shell.toast(actionsMenu.dataset.labelCopied, 'success'); });
            }
        }
        if (action === 'pin') { shell.togglePin(row.navKey); }
    });

    actionsMenu.addEventListener('keydown', function (e) {
        var items = Array.prototype.slice.call(actionsMenu.querySelectorAll('button'));
        var i = items.indexOf(document.activeElement);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            e.preventDefault();
            items[(i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length].focus();
        } else if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            closeActions();
            input.focus();
        }
    });

    /* ---------------- events ---------------- */

    input.addEventListener('input', function () {
        state.query = input.value.trim();
        closeActions();
        schedule();
    });

    input.addEventListener('keydown', function (e) {
        if (e.isComposing || e.keyCode === 229) { return; }
        var mod = shell.isMac ? e.metaKey : e.ctrlKey;
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
            if (!state.rows.length) { return; }
            e.preventDefault();
            state.active = (state.active + (e.key === 'ArrowDown' ? 1 : -1) + state.rows.length) % state.rows.length;
            paintActive();
        } else if (e.key === 'Enter') {
            if (e.altKey && state.active >= 0) { e.preventDefault(); openActions(state.active); return; }
            if (state.active >= 0 && state.rows[state.active]) { e.preventDefault(); go(state.rows[state.active], mod); return; }
            if (state.mode === 'navigate' || state.query.length < 2) { e.preventDefault(); }
            // Otherwise the form submits to the full simple search page.
        } else if (e.key === 'Tab' && !e.shiftKey) {
            e.preventDefault();
            setMode(state.mode === 'search' ? 'navigate' : 'search');
        } else if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && !e.altKey && !mod && input.selectionStart === input.selectionEnd) {
            var atStart = input.selectionStart === 0;
            var atEnd = input.selectionEnd === input.value.length;
            if ((e.key === 'ArrowLeft' && atStart) || (e.key === 'ArrowRight' && atEnd)) {
                var tabs = currentTabs().map(function (p) { return p[0]; });
                var i = tabs.indexOf(state.tab);
                e.preventDefault();
                setTab(tabs[(i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length]);
            }
        } else if (e.key === 'Escape') {
            e.preventDefault();
            if (!actionsMenu.hidden) { closeActions(); } else { close(); }
        }
    });

    dialog.addEventListener('cancel', function (e) {
        // Esc: close the row actions first, then the palette.
        if (!actionsMenu.hidden) { e.preventDefault(); closeActions(); input.focus(); return; }
        e.preventDefault();
        close();
    });

    list.addEventListener('mousemove', function (e) {
        var li = e.target.closest('.dd-palette__row');
        if (li && Number(li.getAttribute('data-index')) !== state.active) {
            state.active = Number(li.getAttribute('data-index'));
            paintActive();
        }
    });

    list.addEventListener('click', function (e) {
        var li = e.target.closest('.dd-palette__row');
        if (!li) { return; }
        var index = Number(li.getAttribute('data-index'));
        if (e.target.closest('.dd-palette__row-more')) { openActions(index); return; }
        go(state.rows[index], e.metaKey || e.ctrlKey);
    });

    list.addEventListener('auxclick', function (e) {
        var li = e.target.closest('.dd-palette__row');
        if (li && e.button === 1) { go(state.rows[Number(li.getAttribute('data-index'))], true); }
    });

    tabsEl.addEventListener('click', function (e) {
        var b = e.target.closest('[data-tab]');
        if (b) { setTab(b.getAttribute('data-tab')); input.focus(); }
    });

    dialog.querySelectorAll('.dd-palette__mode').forEach(function (b) {
        b.addEventListener('click', function () { setMode(b.getAttribute('data-mode')); input.focus(); });
    });

    dialog.querySelector('[data-dd-palette-close]').addEventListener('click', close);

    form.addEventListener('submit', function (e) {
        if (input.value.trim().length < 1) { e.preventDefault(); }
    });

    document.addEventListener('click', function (e) {
        var trigger = e.target.closest('[data-dd-palette-open]');
        if (trigger) { e.preventDefault(); open('search'); }
    });

    document.addEventListener('keydown', function (e) {
        if (e.isComposing || e.keyCode === 229) { return; }
        var mod = shell.isMac ? e.metaKey : e.ctrlKey;
        if (mod && !e.altKey && !e.shiftKey && (e.key === 'k' || e.key === 'K')) {
            if (dialog.open) { e.preventDefault(); close(); return; }
            if (shell.isEditableTarget(e)) { return; }
            e.preventDefault();
            open('search');
        }
    });

    window.DDPalette = { open: open, close: close };
})();
