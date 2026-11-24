/*
 * Location Map page (pro/attack_surface/location_map.html), P8 8.3.
 *
 *  - The hierarchy canvas (hierarchy.js): hand-rolled SVG, a top-down tidy tree, cards in <foreignObject> with the
 *    dd-hier-* classes, edges as paths, pan by dragging and zoom buttons. All text is set with textContent.
 *  - Nodes come from three GET endpoints: the map (regions, their first groups and a summary of the rest), Load (the
 *    next page of a region's groups or a group's locations) and a node's findings by severity.
 *  - Each region (location type) has its own colour and a dashed boundary; regions stack top to bottom and a node's
 *    children wrap into rows, so a wide asset stays readable (the hierarchy page draws one wide tree instead).
 */
(function () {
    'use strict';

    var configEl = document.getElementById('lm-config');
    if (!configEl) { return; }
    var config = JSON.parse(configEl.textContent);
    var t = config.i18n;
    var SVG = 'http://www.w3.org/2000/svg';
    var XHTML = 'http://www.w3.org/1999/xhtml';
    var NODE_W = 220, NODE_H = 92, GAP_X = 24, GAP_Y = 44, PAD = 14, GUTTER = 28;
    var ICONS = { url: 'fa-link', code: 'fa-code', dependency: 'fa-cubes', image: 'fa-layer-group', certificate: 'fa-certificate' };

    var nodes = {};      // id -> node
    var order = [];      // ids in the order they arrived (siblings keep the server's order)
    var edges = {};      // "source>target" -> edge
    var current = null;
    var view = { x: 40, y: 40, k: 1 };
    var show = {};

    var svg = document.querySelector('[data-lm-svg]');
    var empty = document.querySelector('[data-lm-empty]');
    var canvas = document.querySelector('[data-lm-canvas]');
    var workspace = document.querySelector('[data-lm-workspace]');
    var railHead = document.querySelector('[data-lm-rail-head]');
    var hint = document.querySelector('[data-lm-action-hint]');
    var panelOverview = document.querySelector('[data-lm-overview]');
    var panelNode = document.querySelector('[data-lm-node]');
    var stacked = window.matchMedia('(max-width: 1100px)');

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }
    function svgEl(tag, attrs) {
        var node = document.createElementNS(SVG, tag);
        Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
        return node;
    }
    function icon(classes) {
        var i = el('i', classes);
        i.setAttribute('aria-hidden', 'true');
        return i;
    }
    function num(n) { return DDPro.fmt.number(n || 0); }
    function query(params) {
        var search = new URLSearchParams();
        Object.keys(params).forEach(function (key) {
            if (params[key] !== undefined && params[key] !== null) { search.set(key, params[key]); }
        });
        return '?' + search.toString();
    }
    function fail(message, error) {
        var detail = error && error.data && error.data.detail ? error.data.detail : '';
        DDPro.toast(detail ? message + ' ' + detail : message, 'error');
    }
    function colour(type) { return 'var(--dd-lmap-' + type + ')'; }

    // The workspace reaches down to the bottom of the viewport, never below 320px (as on the hierarchy page).
    function sizeWorkspace() {
        if (stacked.matches) { workspace.style.height = ''; return; }
        var top = workspace.getBoundingClientRect().top + window.scrollY;
        workspace.style.height = Math.max(320, Math.round(window.innerHeight - top - 56)) + 'px';
    }
    window.addEventListener('resize', function () { sizeWorkspace(); draw(); fit(); });
    window.addEventListener('load', function () { sizeWorkspace(); fit(); });

    document.querySelectorAll('[data-lm-show]').forEach(function (box) {
        show[box.getAttribute('data-lm-show')] = box.checked;
        box.addEventListener('change', function () { show[box.getAttribute('data-lm-show')] = box.checked; draw(); });
    });

    // ----------------------------------------------------------------------------------------------
    // Graph model
    // ----------------------------------------------------------------------------------------------

    function removeNode(id) {
        delete nodes[id];
        order = order.filter(function (other) { return other !== id; });
        Object.keys(edges).forEach(function (key) {
            if (edges[key].source_id === id || edges[key].target_id === id) { delete edges[key]; }
        });
    }

    function merge(list, newEdges) {
        (list || []).forEach(function (node) {
            if (!nodes[node.id]) { order.push(node.id); }
            nodes[node.id] = node;
        });
        (newEdges || []).forEach(function (edge) { edges[edge.source_id + '>' + edge.target_id] = edge; });
    }

    function children(id, kind) {
        return order.filter(function (other) {
            return nodes[other].parent_id === id && (!kind || nodes[other].node_kind === kind);
        });
    }

    function loadMap() {
        DDPro.fetchJSON(config.urls.load)
            .then(function (data) {
                nodes = {}; order = []; edges = {};
                merge(data.nodes, data.edges);
                draw();
                fit();
            })
            .catch(function (error) { fail(t.loadFailed, error); });
    }

    // Load: the next page under a region (its groups) or a group (its locations). The page's summary node replaces
    // the old one, so what is not drawn is always summed up once.
    function loadMore(id) {
        var node = nodes[id];
        var isRegion = node.node_kind === 'type';
        var kind = isRegion ? 'group' : 'location';
        var params = { type: node.location_type, offset: children(id, kind).length, limit: config.per_level };
        if (!isRegion) { params.group = node.name; }
        DDPro.fetchJSON(config.urls.expand + query(params))
            .then(function (data) {
                children(id, 'more').forEach(removeNode);
                merge(data.nodes, data.edges);
                node.has_more_children = data.has_more;
                draw();
                fit();
            })
            .catch(function (error) { fail(t.expandFailed, error); });
    }

    // ----------------------------------------------------------------------------------------------
    // Layout: regions stacked top to bottom; under each node its children wrap into rows (as many columns as the
    // canvas holds at a readable scale), indented by a gutter that carries the edges. Siblings keep the server's
    // order (most active findings first).
    // ----------------------------------------------------------------------------------------------

    function columns() {
        var width = svg.getBoundingClientRect().width || 800;
        return Math.max(1, Math.min(6, Math.floor((width / 0.6 - GUTTER) / (NODE_W + GAP_X))));
    }

    function layout() {
        var cols = columns(), size = {}, pos = {}, boxes = {};
        function rows(kids) {
            var out = [];
            for (var i = 0; i < kids.length; i += cols) { out.push(kids.slice(i, i + cols)); }
            return out;
        }
        function measure(id) {
            var kids = children(id), w = NODE_W, h = NODE_H;
            rows(kids).forEach(function (row) {
                var rw = 0, rh = 0;
                row.forEach(function (kid, n) { measure(kid); rw += size[kid].w + (n ? GAP_X : 0); rh = Math.max(rh, size[kid].h); });
                w = Math.max(w, GUTTER + rw);
                h += GAP_Y + rh;
            });
            size[id] = { w: w, h: h };
        }
        function place(id, x, y) {
            pos[id] = { x: x, y: y };
            var top = y + NODE_H;
            rows(children(id)).forEach(function (row) {
                var left = x + GUTTER, rh = 0;
                top += GAP_Y;
                row.forEach(function (kid) { place(kid, left, top); left += size[kid].w + GAP_X; rh = Math.max(rh, size[kid].h); });
                top += rh;
            });
        }
        var roots = order.filter(function (id) { return !nodes[id].parent_id || !nodes[nodes[id].parent_id]; });
        var cursor = 0;
        roots.forEach(function (root) {
            measure(root);
            place(root, 0, cursor);
            boxes[root] = { x: 0, y: cursor, w: size[root].w, h: size[root].h };
            cursor += size[root].h + GAP_Y + PAD * 2;
        });
        return { pos: pos, roots: roots, boxes: boxes };
    }

    // ----------------------------------------------------------------------------------------------
    // Drawing
    // ----------------------------------------------------------------------------------------------

    var stage = null;

    function applyView() {
        if (stage) { stage.setAttribute('transform', 'translate(' + view.x + ',' + view.y + ') scale(' + view.k + ')'); }
    }

    function line(text) { return el('div', 'dd-hier-card__meta', text); }

    function card(node, x, y) {
        var group = svgEl('g', { 'class': 'dd-hier-node' + (node.id === current ? ' is-selected' : ''),
            transform: 'translate(' + x + ',' + y + ')', 'data-node-id': node.id });
        var fo = svgEl('foreignObject', { x: 0, y: 0, width: NODE_W, height: NODE_H });
        var box = document.createElementNS(XHTML, 'div');
        box.className = 'dd-hier-card dd-lmap-card' + (node.id === current ? ' is-selected' : '')
            + (node.node_kind === 'more' ? ' dd-lmap-card--more' : '');
        box.style.setProperty('--dd-lmap-color', colour(node.location_type));
        box.setAttribute('role', 'button');
        box.setAttribute('tabindex', '0');
        box.setAttribute('aria-pressed', String(node.id === current));
        var kicker = el('div', 'dd-hier-card__org');
        kicker.appendChild(icon('fa-solid ' + (ICONS[node.location_type] || 'fa-location-dot')));
        var kind = { type: t.region, group: t.group, location: t.location, more: t.more }[node.node_kind];
        kicker.appendChild(document.createTextNode(' ' + (node.node_kind === 'type' ? kind : node.location_type_label + ' · ' + kind)));
        box.appendChild(kicker);
        var name = el('div', 'dd-hier-card__name', node.name);
        name.title = node.name;
        box.appendChild(name);
        var counts = el('div', 'dd-hier-card__counts');
        if (show.locations && node.node_kind !== 'location') {
            var locations = el('span', '');
            locations.appendChild(icon('fa-solid fa-location-dot'));
            locations.appendChild(document.createTextNode(' ' + num(node.locations_count) + ' ' + t.locations));
            counts.appendChild(locations);
        }
        if (show.findings) {
            var findings = el('span', node.severity ? 'dd-lmap-sev dd-lmap-sev--' + node.severity.toLowerCase() : '');
            findings.appendChild(icon('fa-solid fa-bug'));
            findings.appendChild(document.createTextNode(' ' + num(node.findings_count) + ' ' + t.findings));
            counts.appendChild(findings);
        }
        if (counts.childNodes.length) { box.appendChild(counts); }
        if (show.status) { box.appendChild(line(t.status + ': ' + node.status)); }
        if (show.children && node.node_kind !== 'location') { box.appendChild(line(num(node.total_children) + ' ' + t.children)); }
        fo.appendChild(box);
        group.appendChild(fo);
        return group;
    }

    function control(label, help, x, y, onClick) {
        var group = svgEl('g', { 'class': 'dd-hier-control', transform: 'translate(' + x + ',' + y + ')', tabindex: '0', role: 'button' });
        var title = svgEl('title');
        title.textContent = help;
        var text = svgEl('text', { x: 0, y: 0, 'text-anchor': 'middle', 'dominant-baseline': 'central' });
        text.textContent = label;
        group.appendChild(title);
        group.appendChild(svgEl('rect', { x: -40, y: -11, width: 80, height: 22, rx: 11 }));
        group.appendChild(text);
        group.setAttribute('aria-label', help);
        group.addEventListener('click', function (e) { e.stopPropagation(); onClick(); });
        group.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } });
        return group;
    }

    function draw() {
        while (svg.firstChild) { svg.removeChild(svg.firstChild); }
        empty.hidden = order.length > 0;
        if (!order.length) { stage = null; return; }
        stage = svgEl('g', { 'class': 'dd-hier-stage' });
        var placed = layout();
        var pos = placed.pos;
        if (show.boundaries) {
            var boundaries = svgEl('g', { 'class': 'dd-lmap-boundaries' });
            placed.roots.forEach(function (root) {
                var box = placed.boxes[root];
                var rect = svgEl('rect', { 'class': 'dd-lmap-boundary', x: box.x - PAD, y: box.y - PAD,
                    width: box.w + PAD * 2, height: box.h + PAD * 2, rx: 10 });
                rect.style.setProperty('--dd-lmap-color', colour(nodes[root].location_type));
                boundaries.appendChild(rect);
            });
            stage.appendChild(boundaries);
        }
        var edgeLayer = svgEl('g', { 'class': 'dd-hier-edges' });
        Object.keys(edges).forEach(function (key) {
            var edge = edges[key];
            var a = pos[edge.source_id], b = pos[edge.target_id];
            if (!a || !b) { return; }
            var x1 = a.x + GUTTER / 2, y1 = a.y + NODE_H, x2 = b.x + NODE_W / 2, mid = b.y - GAP_Y / 2;
            var related = current !== null && (edge.source_id === current || edge.target_id === current);
            edgeLayer.appendChild(svgEl('path', { 'class': 'dd-hier-edge' + (related ? ' is-related' : ''),
                d: 'M' + x1 + ',' + y1 + ' V' + mid + ' H' + x2 + ' V' + b.y, 'marker-end': 'url(#lm-arrow)' }));
        });
        var defs = svgEl('defs');
        var marker = svgEl('marker', { id: 'lm-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
        marker.appendChild(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', 'class': 'dd-hier-arrow' }));
        defs.appendChild(marker);
        svg.appendChild(defs);
        stage.appendChild(edgeLayer);
        order.forEach(function (id) {
            var node = nodes[id], p = pos[id];
            if (!p) { return; }
            stage.appendChild(card(node, p.x, p.y));
            var loadable = node.node_kind === 'type' ? node.has_more_children
                : node.node_kind === 'group' && children(id, 'location').length < node.total_children;
            if (loadable) {
                stage.appendChild(control(t.load, t.loadHelp, p.x + NODE_W - 44, p.y + NODE_H + 14, function () { loadMore(id); }));
            }
        });
        svg.appendChild(stage);
        applyView();
    }

    function fit() {
        if (!stage) { return; }
        var box = stage.getBBox();
        var rect = svg.getBoundingClientRect();
        if (!box.width || !rect.width) { return; }
        view.k = Math.max(0.2, Math.min(1, (rect.width - 40) / box.width));
        view.x = 20 - box.x * view.k;
        view.y = 20 - box.y * view.k;
        applyView();
    }

    document.querySelectorAll('[data-lm-zoom]').forEach(function (button) {
        button.addEventListener('click', function () {
            var mode = button.getAttribute('data-lm-zoom');
            if (mode === 'fit') { fit(); return; }
            var rect = svg.getBoundingClientRect();
            var k = Math.max(0.1, Math.min(3, view.k * (mode === 'in' ? 1.2 : 1 / 1.2)));
            view.x = rect.width / 2 - (rect.width / 2 - view.x) * (k / view.k);
            view.y = rect.height / 2 - (rect.height / 2 - view.y) * (k / view.k);
            view.k = k;
            applyView();
        });
    });

    var drag = null;
    svg.addEventListener('pointerdown', function (e) {
        if (e.target.closest('.dd-hier-node, .dd-hier-control')) { return; }
        drag = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
        svg.setPointerCapture(e.pointerId);
        canvas.classList.add('is-panning');
    });
    svg.addEventListener('pointermove', function (e) {
        if (!drag) { return; }
        view.x = drag.vx + e.clientX - drag.x;
        view.y = drag.vy + e.clientY - drag.y;
        applyView();
    });
    function endDrag() { drag = null; canvas.classList.remove('is-panning'); }
    svg.addEventListener('pointerup', endDrag);
    svg.addEventListener('pointercancel', endDrag);
    svg.addEventListener('click', function (e) {
        var group = e.target.closest('.dd-hier-node');
        if (group) { selectNode(group.getAttribute('data-node-id')); }
    });
    svg.addEventListener('keydown', function (e) {
        var group = e.target.closest('.dd-hier-node');
        if (group && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); selectNode(group.getAttribute('data-node-id')); }
    });

    // ----------------------------------------------------------------------------------------------
    // Rail and panel
    // ----------------------------------------------------------------------------------------------

    var actions = {};
    document.querySelectorAll('[data-lm-action]').forEach(function (button) {
        actions[button.getAttribute('data-lm-action')] = button;
        button.addEventListener('click', function () { runAction(button.getAttribute('data-lm-action')); });
    });

    function syncRail() {
        var node = current !== null ? nodes[current] : null;
        railHead.textContent = node ? node.name : t.selectNode;
        var isLocation = !!(node && node.node_kind === 'location');
        actions.open.disabled = !(isLocation && node.url);
        actions.copy.disabled = !isLocation;
        hint.textContent = !node ? t.selectFirst : (!isLocation ? t.selectLocation : (node.url ? '' : t.noPage));
        hint.hidden = !hint.textContent;
    }

    function runAction(name) {
        var node = current !== null ? nodes[current] : null;
        if (!node || node.node_kind !== 'location') { return; }
        if (name === 'open' && node.url) { window.location.href = node.url; return; }
        if (name === 'copy' && navigator.clipboard) {
            navigator.clipboard.writeText(node.name).then(function () { DDPro.toast(t.copied, 'success'); });
        }
    }

    function row(list, label, value) {
        list.appendChild(el('dt', '', label));
        list.appendChild(el('dd', '', value));
    }

    function selectNode(id) {
        current = id;
        var node = nodes[id];
        draw();
        syncRail();
        panelOverview.hidden = true;
        panelNode.hidden = false;
        while (panelNode.firstChild) { panelNode.removeChild(panelNode.firstChild); }
        var head = el('div', 'dd-lmap__node-head');
        head.style.setProperty('--dd-lmap-color', colour(node.location_type));
        head.appendChild(el('div', 'dd-hier-card__org', node.location_type_label));
        head.appendChild(el('h2', 'dd-hier__panel-title dd-lmap__node-name', node.name));
        var close = el('button', 'dd-btn dd-btn--icon dd-btn--sm dd-hier-tonal');
        close.type = 'button';
        close.setAttribute('aria-label', t.selectNode);
        close.appendChild(icon('fa-solid fa-xmark'));
        close.addEventListener('click', closeNode);
        head.appendChild(close);
        panelNode.appendChild(head);
        var facts = el('dl', 'dd-lmap-facts');
        row(facts, t.status, node.status);
        if (node.node_kind !== 'location') {
            row(facts, t.locations, num(node.locations_count));
            row(facts, t.children, num(node.total_children));
        }
        row(facts, t.activeFindings, num(node.findings_count));
        row(facts, t.severity, node.severity || t.none);
        panelNode.appendChild(facts);
        if (node.node_kind === 'more') { return; }
        panelNode.appendChild(el('h3', 'dd-hier__rail-title', t.bySeverity));
        var stats = el('dl', 'dd-lmap-facts', null);
        stats.appendChild(el('dd', '', t.loading));
        panelNode.appendChild(stats);
        var params = { type: node.location_type };
        if (node.node_kind === 'group') { params.group = node.name; }
        if (node.node_kind === 'location') {
            params.group = nodes[node.parent_id] ? nodes[node.parent_id].name : null;
            params.value = node.location_value;
        }
        DDPro.fetchJSON(config.urls.stats + query(params))
            .then(function (data) {
                if (current !== id) { return; }
                while (stats.firstChild) { stats.removeChild(stats.firstChild); }
                data.rows.forEach(function (r) {
                    var label = el('dt', 'dd-lmap-sev dd-lmap-sev--' + r.severity.toLowerCase(), r.severity);
                    stats.appendChild(label);
                    stats.appendChild(el('dd', '', num(r.count)));
                });
                row(stats, t.total, num(data.total));
            })
            .catch(function () {
                if (current !== id) { return; }
                while (stats.firstChild) { stats.removeChild(stats.firstChild); }
                stats.appendChild(el('dd', '', t.statsUnavailable));
            });
    }

    function closeNode() {
        current = null;
        panelOverview.hidden = false;
        panelNode.hidden = true;
        syncRail();
        draw();
    }

    syncRail();
    sizeWorkspace();
    loadMap();
}());
