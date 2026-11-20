/*
 * Customizable page layouts (P5 5.5 part 2): the "Page Layout" button on an object page.
 *
 * The page marks each top-level card with data-pro-card="<key>". With the built-in Default the page is left exactly
 * as the server rendered it. With a saved layout the cards move into a 12-column grid (order, width, minimum
 * height); hidden cards stay in the DOM inside a hidden stash, so the page's own scripts still find them. A card's
 * height is a minimum: its content is never cut off, so menus and collapsible sections inside it keep working.
 * The active layout is this browser's choice (localStorage "pageLayout:<page>" = {activeLayoutId}, as in Pro),
 * else the server-resolved default; a stored id the viewer can no longer use is ignored. All text is set with
 * textContent.
 */
(function () {
    'use strict';
    var DD = window.DDPro;

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }
    function icon(cls) {
        var i = el('i', cls);
        i.setAttribute('aria-hidden', 'true');
        return i;
    }
    function fmt(template, name) { return String(template).replace('%(name)s', name); }
    function overlaps(a, b) { return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h; }
    function clone(o) { return JSON.parse(JSON.stringify(o)); }

    function start(root) {
        if (root.__ddPageLayout) { return; }
        root.__ddPageLayout = true;
        var page = root.getAttribute('data-pro-page-layout');
        var data = document.getElementById('pro-pl-config-' + page);
        if (!data || !DD) { return; }
        var cfg;
        try { cfg = JSON.parse(data.textContent); } catch (e) { return; }
        var M = cfg.messages || {};
        var COLS = cfg.columns || 12;
        var MAX_ROWS = cfg.maxRows || 24;
        var menu = root.querySelector('[data-pro-pl-menu]');
        var button = root.querySelector('[data-pro-pl-button]');
        var editbar = root.querySelector('[data-pro-pl-editbar]');
        var dialogs = {};
        ['new', 'copy', 'manage', 'share', 'transfer', 'confirm', 'add', 'config'].forEach(function (k) {
            dialogs[k] = root.querySelector('[data-pro-pl-' + k + '-dialog]');
        });

        /* ---------------- the page's cards ---------------- */

        // A wrapper around an OSS include that rendered nothing (or only a hidden toolbar) is not on this record.
        function hasContent(node) {
            return Array.prototype.some.call(node.children, function (c) {
                return !c.hidden && !c.classList.contains('hidden') && c.tagName !== 'SCRIPT';
            });
        }
        var cards = {};
        document.querySelectorAll('[data-pro-card]').forEach(function (node) {
            var key = node.getAttribute('data-pro-card');
            if (cfg.cards[key] && !cards[key] && hasContent(node)) { cards[key] = node; }
        });

        /* ---------------- which layout is active ---------------- */

        function readChoice() {
            try {
                var raw = window.localStorage.getItem(cfg.storageKey);
                var parsed = raw ? JSON.parse(raw) : null;
                return parsed && Object.prototype.hasOwnProperty.call(parsed, 'activeLayoutId') ? parsed.activeLayoutId : undefined;
            } catch (e) { return undefined; }
        }
        function writeChoice(id) {
            try { window.localStorage.setItem(cfg.storageKey, JSON.stringify({ activeLayoutId: id })); } catch (e) { /* optional */ }
        }
        function editFlagKey() { return cfg.storageKey + ':edit'; }
        function takeEditFlag() {
            try {
                var v = window.sessionStorage.getItem(editFlagKey());
                window.sessionStorage.removeItem(editFlagKey());
                return v;
            } catch (e) { return null; }
        }
        function setEditFlag(id) { try { window.sessionStorage.setItem(editFlagKey(), String(id)); } catch (e) { /* optional */ } }

        var editFlag = takeEditFlag();
        var choice = readChoice();
        var activeId = null;
        if (choice === cfg.builtIn) {
            activeId = null;
        } else if (choice !== undefined && choice !== null && cfg.layouts[String(choice)]) {
            activeId = String(choice);
        } else if (cfg.defaultId && cfg.layouts[String(cfg.defaultId)]) {
            activeId = String(cfg.defaultId);
        }
        var active = activeId ? cfg.layouts[activeId] : null;

        root.querySelectorAll('[data-pro-pl-pick]').forEach(function (b) {
            var id = b.getAttribute('data-pro-pl-pick');
            b.setAttribute('aria-checked', (id === 'built_in' ? activeId === null : id === activeId) ? 'true' : 'false');
        });

        /* ---------------- grid ---------------- */

        var host = null, grid = null, stash = null, toolbar = null;
        var state = null;      // {widgets, layout, hidden} being shown
        var saved = '';        // JSON of the stored state, to tell whether Done Editing has anything to save
        var editing = false;
        var tiles = {};        // widget id -> tile element

        function build() {
            var first = null;
            Object.keys(cards).forEach(function (key) {
                var node = cards[key];
                if (!first || (first.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_PRECEDING)) { first = node; }
            });
            host = el('div', 'dd-pl-host');
            host.setAttribute('data-pro-pl-host', page);
            toolbar = el('div', 'dd-pl-toolbar');
            grid = el('div', 'dd-pl-grid' + (cfg.gridClass ? ' ' + cfg.gridClass : ''));
            grid.setAttribute('data-pro-pl-grid', page);
            stash = el('div', 'dd-pl-stash');
            stash.hidden = true;
            host.appendChild(toolbar);
            host.appendChild(grid);
            host.appendChild(stash);
            // The grid goes where the cards' closest common ancestor holds the first card, so on a page with columns
            // (col-md-8 / col-md-4) it spans the whole row; on a single stack that is just before the first card.
            var keys = Object.keys(cards);
            var common = first ? first.parentNode : null;
            while (common && !keys.every(function (key) { return common.contains(cards[key]); })) { common = common.parentNode; }
            var anchor = first;
            while (anchor && common && anchor.parentNode !== common) { anchor = anchor.parentNode; }
            if (anchor && common) {
                if (common.classList.contains('row')) { host.classList.add('dd-pl-host--row'); }
                common.insertBefore(host, anchor);
            } else { (document.getElementById('test') || document.body).appendChild(host); }
            toolbar.appendChild(root);  // the button stays reachable whichever cards the layout hides
        }

        function cardOf(widget) { return widget.config && widget.config.card; }
        function labelOf(widget) { var c = cfg.cards[cardOf(widget)]; return (c && c.label) || cardOf(widget); }

        function place(tile, pos) {
            tile.style.setProperty('--dd-col', (pos.x + 1) + ' / span ' + pos.w);
            tile.style.setProperty('--dd-row', (pos.y + 1) + ' / span ' + pos.h);
            tile.style.setProperty('--dd-h', String(pos.h));
        }

        function compact(widgets) {
            // Float every placed card up into the gaps left by cards this record does not have (view mode only).
            var placed = [];
            widgets.slice().sort(function (a, b) { return state.layout[a.id].y - state.layout[b.id].y || state.layout[a.id].x - state.layout[b.id].x; })
                .forEach(function (w) {
                    var p = Object.assign({}, state.layout[w.id]);
                    while (p.y > 0 && !placed.some(function (q) { return overlaps({ x: p.x, y: p.y - 1, w: p.w, h: p.h }, q); })) { p.y--; }
                    while (placed.some(function (q) { return overlaps(p, q); })) { p.y++; }
                    placed.push(p);
                    w.__view = p;
                });
        }

        function tileButton(cls, label, onClick) {
            var b = el('button', 'dd-btn dd-btn--text dd-btn--icon dd-btn--sm');
            b.type = 'button';
            b.title = label;
            b.setAttribute('aria-label', label);
            b.appendChild(icon(cls));
            b.addEventListener('click', onClick);
            return b;
        }

        function makeTile(widget) {
            var key = cardOf(widget);
            var spec = cfg.cards[key] || {};
            var tile = el('section', 'dd-pl-tile');
            tile.setAttribute('data-pro-pl-tile', widget.id);
            tile.setAttribute('aria-label', widget.title || labelOf(widget));
            var bar = el('header', 'dd-pl-tile__bar');
            bar.appendChild(icon((spec.icon || 'fa-solid fa-square') + ' dd-pl-tile__icon'));
            bar.appendChild(el('span', 'dd-pl-tile__name', widget.title || labelOf(widget)));
            bar.title = M.moveHint || '';
            bar.appendChild(tileButton('fa-solid fa-gear', M.configure, function () { openConfigure(widget); }));
            var trash = tileButton('fa-solid fa-trash', M.removeWidget, function () { confirmRemove(widget); });
            trash.classList.add('dd-pl-tile__remove');
            bar.appendChild(trash);
            tile.appendChild(bar);
            if (widget.title) { tile.appendChild(el('div', 'dd-pl-tile__title', widget.title)); }
            var body = el('div', 'dd-pl-tile__body');
            if (cards[key]) {
                body.appendChild(cards[key]);
            } else {
                body.appendChild(el('p', 'dd-pl-tile__absent', M.notShown));
                tile.classList.add('is-absent');
            }
            tile.appendChild(body);
            var resizer = el('span', 'dd-pl-resize');
            resizer.setAttribute('aria-hidden', 'true');
            tile.appendChild(resizer);
            bindDrag(tile, widget, bar, resizer);
            return tile;
        }

        function render() {
            // Park every card, then rebuild the tiles from state.
            Object.keys(cards).forEach(function (key) { stash.appendChild(cards[key]); });
            grid.replaceChildren();
            tiles = {};
            host.classList.toggle('is-editing', editing);
            var shown = state.widgets.filter(function (w) { return editing || cards[cardOf(w)]; });
            if (!editing) { compact(shown); }
            shown.forEach(function (w) {
                var tile = makeTile(w);
                place(tile, editing ? state.layout[w.id] : w.__view);
                tiles[w.id] = tile;
            });
            shown.slice().sort(function (a, b) {
                var pa = editing ? state.layout[a.id] : a.__view, pb = editing ? state.layout[b.id] : b.__view;
                return pa.y - pb.y || pa.x - pb.x;
            }).forEach(function (w) { grid.appendChild(tiles[w.id]); });
            if (!shown.length) {
                var empty = el('div', 'dd-pl-empty');
                empty.appendChild(icon('fa-solid fa-table-cells-large'));
                empty.appendChild(el('p', null, editing ? M.emptyEditing : M.empty));
                grid.appendChild(empty);
            }
        }

        function settle(moved) {
            // Push cards that collide with the moved one down, then float everything up (as the dashboard editor).
            var others = state.widgets.filter(function (w) { return w !== moved; });
            var placed = moved ? [state.layout[moved.id]] : [];
            others.sort(function (a, b) { return state.layout[a.id].y - state.layout[b.id].y || state.layout[a.id].x - state.layout[b.id].x; });
            others.forEach(function (w) {
                var p = state.layout[w.id];
                p.y = 0;
                while (placed.some(function (q) { return overlaps(p, q); })) { p.y++; }
                placed.push(p);
            });
            if (moved) {
                var mp = state.layout[moved.id];
                var rest = others.map(function (w) { return state.layout[w.id]; });
                while (mp.y > 0 && !rest.some(function (q) { return overlaps({ x: mp.x, y: mp.y - 1, w: mp.w, h: mp.h }, q); })) { mp.y--; }
            }
            state.widgets.forEach(function (w) { if (tiles[w.id]) { place(tiles[w.id], state.layout[w.id]); } });
            state.widgets.slice().sort(function (a, b) { return state.layout[a.id].y - state.layout[b.id].y || state.layout[a.id].x - state.layout[b.id].x; })
                .forEach(function (w) { if (tiles[w.id]) { grid.appendChild(tiles[w.id]); } });
        }

        function cell() {
            var rect = grid.getBoundingClientRect();
            var gap = parseFloat(window.getComputedStyle(grid).columnGap) || 12;
            return { col: (rect.width + gap) / COLS, row: (cfg.rowPx || 40) + gap };
        }

        function bindDrag(tile, widget, bar, resizer) {
            function begin(evt, mode) {
                if (!editing || evt.button > 0 || window.matchMedia('(max-width: 767.98px)').matches) { return; }
                if (mode === 'move' && evt.target.closest('button')) { return; }
                evt.preventDefault();
                var origin = { x: evt.clientX, y: evt.clientY, pos: Object.assign({}, state.layout[widget.id]) };
                var size = cell();
                tile.classList.add('is-dragging');
                function move(e) {
                    var dx = Math.round((e.clientX - origin.x) / size.col);
                    var dy = Math.round((e.clientY - origin.y) / size.row);
                    var p = state.layout[widget.id];
                    if (mode === 'move') {
                        p.x = Math.max(0, Math.min(COLS - p.w, origin.pos.x + dx));
                        p.y = Math.max(0, origin.pos.y + dy);
                    } else {
                        p.w = Math.max(1, Math.min(COLS - p.x, origin.pos.w + dx));
                        p.h = Math.max(1, Math.min(MAX_ROWS, origin.pos.h + dy));
                    }
                    place(tile, p);
                }
                function end() {
                    document.removeEventListener('pointermove', move);
                    document.removeEventListener('pointerup', end);
                    document.removeEventListener('pointercancel', end);
                    tile.classList.remove('is-dragging');
                    settle(widget);
                }
                document.addEventListener('pointermove', move);
                document.addEventListener('pointerup', end);
                document.addEventListener('pointercancel', end);
            }
            bar.addEventListener('pointerdown', function (e) { begin(e, 'move'); });
            resizer.addEventListener('pointerdown', function (e) { begin(e, 'resize'); });
            bar.tabIndex = 0;
            bar.addEventListener('keydown', function (e) {
                var moves = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
                if (!editing || !e.altKey || !moves[e.key]) { return; }
                e.preventDefault();
                var p = state.layout[widget.id];
                if (e.shiftKey) {
                    p.w = Math.max(1, Math.min(COLS - p.x, p.w + moves[e.key][0]));
                    p.h = Math.max(1, Math.min(MAX_ROWS, p.h + moves[e.key][1]));
                } else {
                    p.x = Math.max(0, Math.min(COLS - p.w, p.x + moves[e.key][0]));
                    p.y = Math.max(0, p.y + moves[e.key][1]);
                }
                settle(widget);
                bar.focus();
            });
        }

        function serialize() {
            var widgets = state.widgets.slice().sort(function (a, b) {
                return state.layout[a.id].y - state.layout[b.id].y || state.layout[a.id].x - state.layout[b.id].x;
            }).map(function (w) { return { id: w.id, type: 'card', config: { card: cardOf(w) }, title: w.title || null, icon: null }; });
            var layout = {};
            widgets.forEach(function (w) {
                var p = state.layout[w.id];
                layout[w.id] = { x: p.x, y: p.y, w: p.w, h: p.h, min_w: 1, min_h: 1, max_w: COLS, max_h: MAX_ROWS };
            });
            return { widgets: widgets, layout: layout, hidden: state.hidden.slice() };
        }

        /* ---------------- edit mode ---------------- */

        function setEditing(on) {
            editing = on;
            if (editbar) { editbar.hidden = !on; }
            var editItem = root.querySelector('[data-pro-pl-edit]');
            if (editItem) { editItem.hidden = on; }
            button.setAttribute('aria-label', button.getAttribute(on ? 'data-label-editing' : 'data-label'));
            button.title = button.getAttribute('aria-label');
            button.classList.toggle('is-editing', on);
            render();
        }

        function done() {
            var body = serialize();
            if (JSON.stringify(body) === saved) { setEditing(false); return; }
            DD.fetchJSON(cfg.endpoint + '/' + activeId, { method: 'POST', body: body }).then(function (item) {
                state = { widgets: item.widgets, layout: item.layout, hidden: item.hidden };
                saved = JSON.stringify(serialize());
                cfg.layouts[activeId] = Object.assign(cfg.layouts[activeId] || {}, state);
                setEditing(false);
                DD.toast(M.saved, 'success');
            }).catch(fail);
        }

        function confirmRemove(widget) {
            ask(M.removeTitle, fmt(M.removeText, widget.title || labelOf(widget)), M.remove, function () {
                state.widgets = state.widgets.filter(function (w) { return w !== widget; });
                delete state.layout[widget.id];
                if (state.hidden.indexOf(cardOf(widget)) === -1) { state.hidden.push(cardOf(widget)); }
                render();
                settle(null);
            });
        }

        function openAdd() {
            var list = dialogs.add.querySelector('[data-pro-pl-add-list]');
            list.replaceChildren();
            var available = state.hidden.filter(function (key) { return cfg.cards[key]; });
            dialogs.add.querySelector('[data-pro-pl-add-empty]').hidden = available.length > 0;
            available.forEach(function (key) {
                var spec = cfg.cards[key];
                var row = el('button', 'dd-pl-add__item');
                row.type = 'button';
                row.appendChild(icon(spec.icon + ' dd-pl-add__icon'));
                var text = el('span', 'dd-pl-add__text');
                text.appendChild(el('span', 'dd-pl-add__label', spec.label));
                if (!cards[key]) { text.appendChild(el('span', 'dd-pl-add__note', M.notOnPage)); }
                row.appendChild(text);
                row.addEventListener('click', function () {
                    var bottom = state.widgets.reduce(function (m, w) { var p = state.layout[w.id]; return Math.max(m, p.y + p.h); }, 0);
                    var id = 'card-' + key;
                    while (state.layout[id]) { id += '-x'; }
                    var widget = { id: id, type: 'card', config: { card: key }, title: null, icon: null };
                    state.widgets.push(widget);
                    state.layout[id] = { x: 0, y: bottom, w: COLS, h: spec.h || 2, min_w: 1, min_h: 1, max_w: COLS, max_h: MAX_ROWS };
                    state.hidden = state.hidden.filter(function (k) { return k !== key; });
                    dialogs.add.close();
                    render();
                    if (tiles[id]) { tiles[id].scrollIntoView({ block: 'nearest' }); }
                });
                list.appendChild(row);
            });
            dialogs.add.showModal();
        }

        function openConfigure(widget) {
            var d = dialogs.config;
            var input = d.querySelector('[data-pro-pl-field="title"]');
            input.value = widget.title || '';
            input.placeholder = labelOf(widget);
            d.querySelector('[data-pro-pl-config-help]').textContent = fmt(M.titleHelp, labelOf(widget));
            d.__widget = widget;
            d.showModal();
            input.focus();
        }

        /* ---------------- dialogs ---------------- */

        var confirmAction = null;
        function ask(title, text, okLabel, onOk) {
            var d = dialogs.confirm;
            d.querySelector('[data-pro-pl-confirm-title]').textContent = title;
            d.querySelector('[data-pro-pl-confirm-text]').textContent = text;
            d.querySelector('[data-pro-pl-confirm-ok]').textContent = okLabel;
            confirmAction = onOk;
            d.showModal();
        }

        function fail(err) { DD.toast((err && err.message) || M.failed, 'error'); }
        function showError(dialog, err) {
            var box = dialog.querySelector('[data-pro-pl-error]');
            if (!box) { fail(err); return; }
            box.textContent = (err && err.message) || M.failed;
            box.hidden = false;
        }
        function clearError(dialog) {
            var box = dialog.querySelector('[data-pro-pl-error]');
            if (box) { box.hidden = true; box.textContent = ''; }
        }
        function closeMenus() {
            root.querySelectorAll('[popover]').forEach(function (p) { try { p.hidePopover(); } catch (e) { /* closed */ } });
        }
        function reload() { window.location.reload(); }
        function openAndEdit(item) {
            writeChoice(item.id);
            setEditFlag(item.id);
            reload();
        }

        Object.keys(dialogs).forEach(function (k) {
            var d = dialogs[k];
            if (!d) { return; }
            d.querySelectorAll('[data-pro-pl-close]').forEach(function (b) { b.addEventListener('click', function () { d.close(); }); });
        });

        dialogs['new'].querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            var d = dialogs['new'];
            clearError(d);
            var name = d.querySelector('[data-pro-pl-field="name"]').value.trim();
            if (!name) { showError(d, { message: M.nameRequired }); return; }
            var startFrom = (d.querySelector('input[name="start"]:checked') || {}).value || 'default';
            DD.fetchJSON(cfg.endpoint, { method: 'POST', body: { name: name, start: startFrom } })
                .then(openAndEdit).catch(function (err) { showError(d, err); });
        });

        var copySource = null;  // null: the built-in Default; else a layout id the viewer may use but not change
        dialogs.copy.querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            var d = dialogs.copy;
            clearError(d);
            var name = d.querySelector('[data-pro-pl-field="name"]').value.trim();
            if (!name) { showError(d, { message: M.nameRequired }); return; }
            var request = copySource === null
                ? DD.fetchJSON(cfg.endpoint, { method: 'POST', body: { name: name, start: 'default' } })
                : DD.fetchJSON(cfg.endpoint + '/' + copySource + '/clone', { method: 'POST', body: { name: name } });
            request.then(openAndEdit).catch(function (err) { showError(d, err); });
        });

        dialogs.confirm.querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            dialogs.confirm.close();
            var action = confirmAction;
            confirmAction = null;
            if (action) { action(); }
        });

        dialogs.config.querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            var d = dialogs.config;
            var widget = d.__widget;
            if (widget) {
                widget.title = d.querySelector('[data-pro-pl-field="title"]').value.replace(/\s+/g, ' ').trim() || null;
                render();
            }
            d.close();
        });

        var shareTarget = null;
        dialogs.share.querySelector('form').addEventListener('submit', function (e) {
            e.preventDefault();
            var d = dialogs.share;
            clearError(d);
            var visible = (d.querySelector('input[name="visible"]:checked') || {}).value;
            var groupBox = d.querySelector('[data-pro-pl-groups]');
            if (!visible || (visible === 'groups' && !groupBox)) { d.close(); return; }
            var body = { shared: visible === 'everyone' };
            if (groupBox) {  // RBAC mode: Only Me, Specific Groups or Everyone
                body = { visible: visible };
                if (visible === 'groups') {
                    body.groups = Array.prototype.map.call(groupBox.querySelectorAll('input[name="group"]:checked'), function (c) { return Number(c.value); });
                }
            }
            DD.fetchJSON(cfg.endpoint + '/' + shareTarget, { method: 'POST', body: body })
                .then(reload).catch(function (err) { showError(d, err); });
        });

        var transferTarget = null;
        var transferForm = dialogs.transfer.querySelector('[data-pro-pl-transfer-form]');
        if (transferForm) {
            transferForm.addEventListener('submit', function (e) {
                e.preventDefault();
                clearError(dialogs.transfer);
                var group = transferForm.querySelector('[name="owner_group"]');
                if (!group || !group.value) { dialogs.transfer.close(); return; }
                DD.fetchJSON(cfg.endpoint + '/' + transferTarget, { method: 'POST', body: { owner_group: Number(group.value) } })
                    .then(reload).catch(function (err) { showError(dialogs.transfer, err); });
            });
        }

        function rowAction(act, t) {
            var id = t.getAttribute('data-id');
            closeMenus();
            if (act === 'default' || act === 'clear-default') {
                DD.fetchJSON(cfg.defaultEndpoint, { method: 'POST', body: { layout: act === 'default' ? Number(id) : null } }).then(reload).catch(fail);
            } else if (act === 'instance-default' || act === 'clear-instance-default') {
                DD.fetchJSON(cfg.instanceDefaultEndpoint, { method: 'POST', body: { layout: act === 'instance-default' ? Number(id) : null } }).then(reload).catch(fail);
            } else if (act === 'clone') {
                var name = fmt(M.copyOf, t.getAttribute('data-name'));
                var request = id === 'built_in'
                    ? DD.fetchJSON(cfg.endpoint, { method: 'POST', body: { name: name, start: 'default' } })
                    : DD.fetchJSON(cfg.endpoint + '/' + id + '/clone', { method: 'POST', body: { name: name } });
                request.then(reload).catch(fail);
            } else if (act === 'rename') {
                var row = dialogs.manage.querySelector('[data-pro-pl-row="' + id + '"]');
                var form = row && row.querySelector('[data-pro-pl-rename]');
                if (!form) { return; }
                row.querySelector('[data-pro-pl-row-name]').hidden = true;
                form.hidden = false;
                form.querySelector('input').focus();
            } else if (act === 'share') {
                shareTarget = id;
                clearError(dialogs.share);
                var current = t.getAttribute('data-visible') || (t.getAttribute('data-shared') === 'true' ? 'everyone' : 'me');
                dialogs.share.querySelectorAll('input[name="visible"]').forEach(function (r) { r.checked = r.value === current; });
                var chosen = (t.getAttribute('data-groups') || '').split(',');
                dialogs.share.querySelectorAll('input[name="group"]').forEach(function (c) { c.checked = chosen.indexOf(c.value) !== -1; });
                dialogs.share.showModal();
            } else if (act === 'transfer') {
                transferTarget = id;
                clearError(dialogs.transfer);
                dialogs.transfer.showModal();
            } else if (act === 'delete') {
                ask(M.deleteTitle, fmt(M.deleteText, t.getAttribute('data-name')), M['delete'], function () {
                    DD.fetchJSON(cfg.endpoint + '/' + id, { method: 'POST', body: { op: 'delete' } }).then(function () {
                        if (id === activeId) { writeChoice(cfg.builtIn); }
                        reload();
                    }).catch(fail);
                });
            }
        }

        dialogs.manage.addEventListener('click', function (e) {
            var t = e.target.closest('[data-pro-pl-act]');
            if (t && !t.disabled) { rowAction(t.getAttribute('data-pro-pl-act'), t); return; }
            var cancel = e.target.closest('[data-pro-pl-rename-cancel]');
            if (cancel) {
                var form = cancel.closest('[data-pro-pl-rename]');
                form.hidden = true;
                form.parentNode.querySelector('[data-pro-pl-row-name]').hidden = false;
            }
        });
        dialogs.manage.querySelectorAll('[data-pro-pl-rename]').forEach(function (form) {
            form.addEventListener('submit', function (e) {
                e.preventDefault();
                var name = form.querySelector('input').value.trim();
                if (!name) { DD.toast(M.nameRequired, 'error'); return; }
                DD.fetchJSON(cfg.endpoint + '/' + form.getAttribute('data-pro-pl-rename'), { method: 'POST', body: { name: name } })
                    .then(reload).catch(fail);
            });
        });

        // Popovers (the picker and each row's menu) open below their button.
        root.querySelectorAll('[popover]').forEach(function (pop) {
            pop.addEventListener('toggle', function (e) {
                if (e.newState !== 'open') { return; }
                var invoker = root.querySelector('[popovertarget="' + pop.id + '"]');
                if (!invoker) { return; }
                var r = invoker.getBoundingClientRect();
                pop.style.position = 'fixed';
                pop.style.inset = 'auto';
                pop.style.margin = '0';
                pop.style.top = Math.round(r.bottom + 6) + 'px';
                var width = pop.offsetWidth || 288;
                var left = pop === menu ? r.right - width : r.left;
                pop.style.left = Math.round(Math.min(Math.max(8, left), window.innerWidth - width - 8)) + 'px';
                pop.style.maxHeight = Math.max(160, window.innerHeight - r.bottom - 16) + 'px';
            });
        });

        /* ---------------- the picker menu ---------------- */

        menu.addEventListener('click', function (e) {
            var t = e.target.closest('button');
            if (!t || t.disabled) { return; }
            if (t.hasAttribute('data-pro-pl-pick')) {
                var id = t.getAttribute('data-pro-pl-pick');
                closeMenus();
                if ((id === 'built_in' && activeId === null) || id === activeId) { return; }
                writeChoice(id === 'built_in' ? cfg.builtIn : Number(id));
                reload();
            } else if (t.hasAttribute('data-pro-pl-new')) {
                closeMenus();
                clearError(dialogs['new']);
                dialogs['new'].querySelector('[data-pro-pl-field="name"]').value = '';
                dialogs['new'].showModal();
                dialogs['new'].querySelector('[data-pro-pl-field="name"]').focus();
            } else if (t.hasAttribute('data-pro-pl-manage')) {
                closeMenus();
                dialogs.manage.showModal();
            } else if (t.hasAttribute('data-pro-pl-edit')) {
                closeMenus();
                if (active && active.can_manage) { setEditing(true); return; }
                copySource = active ? activeId : null;
                dialogs.copy.querySelector('[data-pro-pl-copy-name]').textContent = active ? active.name : M['default'];
                clearError(dialogs.copy);
                dialogs.copy.showModal();
            }
        });

        if (editbar) {
            editbar.querySelector('[data-pro-pl-add]').addEventListener('click', openAdd);
            editbar.querySelector('[data-pro-pl-done]').addEventListener('click', done);
        }

        /* ---------------- apply ---------------- */

        if (!active) { return; }  // the built-in Default: the page stays exactly as rendered
        state = { widgets: clone(active.widgets || []), layout: clone(active.layout || {}), hidden: clone(active.hidden || []) };
        saved = JSON.stringify(serialize());
        build();
        render();
        if (editFlag === activeId && active.can_manage) { setEditing(true); }
    }

    document.querySelectorAll('[data-pro-page-layout]').forEach(start);
})();
