/*
 * Asset Hierarchy page (pro/hierarchy/hierarchy.html), Pro's table-first variant.
 *
 *  - Row checkboxes pick the assets the canvas starts from. The pick is kept in ?assets=<id>,<id>, which every
 *    table link and filter form carries, so paging, sorting and filtering keep it.
 *  - The canvas is hand-rolled SVG: a top-down tidy tree, cards drawn in <foreignObject> and edges as paths. All
 *    text is set with textContent. Colours come from CSS tokens (dd-hier-* classes), so both themes work.
 *  - Load Parents / Load call the JSON endpoints and merge what they return; nothing is drawn twice.
 *  - The left rail acts on the selected node; the right panel shows the overview, the node, or an action form.
 *    Changes POST to pro_asset_hierarchy_change, which checks permissions; the rail's disabled states only mirror it.
 *  - As on Pro, the asset table scrolls in a short box and the rail / canvas / panel fill the rest of the viewport.
 */
(function () {
    'use strict';

    var configEl = document.getElementById('ah-config');
    if (!configEl) { return; }
    var config = JSON.parse(configEl.textContent);
    var t = config.i18n;
    var SVG = 'http://www.w3.org/2000/svg';
    var XHTML = 'http://www.w3.org/1999/xhtml';
    var NODE_W = 236, NODE_H = 104, GAP_X = 40, GAP_Y = 120, PER_LEVEL = 5;

    var selected = config.selected.slice();
    var nodes = {};          // id -> node (Pro's Node shape)
    var edges = {};          // "source>target>code" -> edge
    var current = null;      // selected node id
    var view = { x: 40, y: 40, k: 1 };
    var show = {};

    var list = document.querySelector('[data-ah-list]');
    var svg = document.querySelector('[data-ah-svg]');
    var empty = document.querySelector('[data-ah-empty]');
    var canvas = document.querySelector('[data-ah-canvas]');
    var panelOverview = document.querySelector('[data-ah-overview]');
    var panelNode = document.querySelector('[data-ah-node]');
    var railHead = document.querySelector('[data-ah-rail-head]');
    var workspace = document.querySelector('[data-ah-workspace]');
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
    function fmt(template, n) { return template.replace('%(n)s', DDPro.fmt.number(n)); }
    function query(params) {
        var search = new URLSearchParams();
        Object.keys(params).forEach(function (key) {
            if (params[key] !== undefined && params[key] !== null && params[key] !== '') { search.set(key, params[key]); }
        });
        return '?' + search.toString();
    }
    function fail(title, error) {
        var detail = error && error.data && error.data.detail ? error.data.detail : t.loadFailed;
        DDPro.toast(title + ': ' + detail, 'error');
    }
    function withId(url, id) { return url.replace('/0/', '/' + id + '/'); }

    // ----------------------------------------------------------------------------------------------
    // Selection (row checkboxes, ?assets=)
    // ----------------------------------------------------------------------------------------------

    function syncSelection() {
        var value = selected.join(',');
        var text = t.selected.replace('%(n)s', selected.length);
        document.querySelectorAll('[data-ah-selected-chip], [data-ah-selected-text]').forEach(function (node) {
            node.textContent = text;
        });
        document.querySelector('[data-ah-selected-chip]').hidden = !selected.length;
        document.querySelector('[data-ah-selected-bar]').hidden = !selected.length;
        document.querySelectorAll('[data-ah-pick]').forEach(function (box) {
            box.checked = selected.indexOf(Number(box.value)) !== -1;
            box.closest('tr').classList.toggle('is-selected', box.checked);
        });
        // Every link and GET form that reloads this page carries the pick along.
        document.querySelectorAll('a[href]').forEach(function (a) {
            var url = new URL(a.href, window.location.href);
            if (url.pathname !== window.location.pathname || url.origin !== window.location.origin) { return; }
            if (value) { url.searchParams.set('assets', value); } else { url.searchParams.delete('assets'); }
            a.setAttribute('href', url.pathname + url.search);
        });
        document.querySelectorAll('form[method="get"]').forEach(function (form) {
            var action = new URL(form.getAttribute('action') || window.location.href, window.location.href);
            if (action.pathname !== window.location.pathname) { return; }
            var input = form.querySelector('input[type=hidden][name=assets]');
            if (!value) { if (input) { input.remove(); } return; }
            if (!input) { input = el('input'); input.type = 'hidden'; input.name = 'assets'; form.appendChild(input); }
            input.value = value;
        });
        var url = new URL(window.location.href);
        if (value) { url.searchParams.set('assets', value); } else { url.searchParams.delete('assets'); }
        window.history.replaceState(null, '', url.pathname + url.search);
        sizeWorkspace();
    }

    // The workspace reaches down to the bottom of the viewport (Pro: the card ends ~55px above it), never below 280px.
    // Sized again once the page has loaded: the Pro selects above it are built after this script runs.
    function sizeWorkspace() {
        if (stacked.matches) { workspace.style.height = ''; return; }
        var top = workspace.getBoundingClientRect().top + window.scrollY;
        workspace.style.height = Math.max(280, Math.round(window.innerHeight - top - 56)) + 'px';
    }
    window.addEventListener('resize', function () { sizeWorkspace(); fit(); });
    window.addEventListener('load', function () { sizeWorkspace(); fit(); });

    document.addEventListener('change', function (e) {
        var box = e.target.closest('[data-ah-pick]');
        if (box) {
            var id = Number(box.value);
            var at = selected.indexOf(id);
            if (box.checked && at === -1) { selected.push(id); }
            if (!box.checked && at !== -1) { selected.splice(at, 1); }
            syncSelection();
            loadRoots();
            return;
        }
        if (e.target.closest('[data-ah-pick-page]')) {
            var on = e.target.checked;
            document.querySelectorAll('[data-ah-pick]').forEach(function (b) {
                var bid = Number(b.value), bat = selected.indexOf(bid);
                if (on && bat === -1) { selected.push(bid); }
                if (!on && bat !== -1) { selected.splice(bat, 1); }
            });
            syncSelection();
            loadRoots();
            return;
        }
        var toggle = e.target.closest('[data-ah-show]');
        if (toggle) {
            show[toggle.getAttribute('data-ah-show')] = toggle.checked;
            draw();
        }
    });

    var toggleList = document.querySelector('[data-ah-toggle-list]');
    toggleList.addEventListener('click', function () {
        var hide = !list.hidden;
        list.hidden = hide;
        toggleList.setAttribute('aria-expanded', String(!hide));
        toggleList.querySelector('[data-ah-toggle-label]').textContent = hide ? t.chooseAssets : t.hideList;
        toggleList.querySelector('[data-ah-toggle-icon]').className = hide ? 'fa-solid fa-list-check' : 'fa-solid fa-chevron-up';
        sizeWorkspace();
        fit();
    });

    document.querySelectorAll('[data-ah-show]').forEach(function (box) { show[box.getAttribute('data-ah-show')] = box.checked; });

    // ----------------------------------------------------------------------------------------------
    // Graph model
    // ----------------------------------------------------------------------------------------------

    function merge(list, newEdges) {
        (list || []).forEach(function (node) {
            var known = nodes[node.id];
            // A node keeps the place it was first drawn at; counts and permissions are refreshed.
            if (known) {
                ['has_more_children', 'total_children', 'findings_count', 'direct_findings_count',
                    'indirect_findings_count', 'permissions', 'has_parent'].forEach(function (key) { known[key] = node[key]; });
            } else {
                nodes[node.id] = node;
            }
        });
        (newEdges || []).forEach(function (edge) {
            edges[edge.source_id + '>' + edge.target_id + '>' + edge.relationship_code] = edge;
        });
    }

    function loadedChildren(id) {
        return Object.keys(edges).map(function (key) { return edges[key]; })
            .filter(function (edge) { return edge.source_id === id && nodes[edge.target_id]; });
    }

    function loadRoots() {
        nodes = {};
        edges = {};
        if (!selected.length) { closeNode(); return; }
        DDPro.fetchJSON(config.urls.tree + query({ roots: selected.join(','), depth: 3, per_level: PER_LEVEL }))
            .then(function (data) {
                data.trees.forEach(function (tree) { merge([tree.root].concat(tree.nodes), tree.edges); });
                if (current !== null && nodes[current]) { selectNode(current); } else { closeNode(); }
                fit();
            })
            .catch(function (error) { fail(t.loadFailed, error); });
    }

    function loadChildren(id) {
        var offset = loadedChildren(id).length;
        DDPro.fetchJSON(config.urls.children + query({ node: id, offset: offset, limit: PER_LEVEL }))
            .then(function (data) { merge(data.nodes, data.edges); nodes[id].has_more_children = data.has_more; draw(); fit(); })
            .catch(function (error) { fail(t.loadFailed, error); });
    }

    function loadParents(id) {
        DDPro.fetchJSON(config.urls.parents + query({ node: id, depth_up: 2, per_level: PER_LEVEL }))
            .then(function (data) { merge([data.tree.root].concat(data.tree.nodes), data.tree.edges); draw(); fit(); })
            .catch(function (error) { fail(t.loadFailed, error); });
    }

    // ----------------------------------------------------------------------------------------------
    // Layout: a top-down tidy tree over the loaded edges. A node sits under its parent; only a node with no loaded
    // parent link sits under the first other link into it, and only when that does not close a loop (loops are
    // checked per link type, so parent A->B with contains B->A is allowed). The placement is therefore a forest:
    // every node reaches a root and gets a position. Links not used for placement are drawn without moving a node.
    // ----------------------------------------------------------------------------------------------

    function layout() {
        var placedUnder = {};
        // Walks up the placement forest from `from` (it has no loop, so this ends); true when it meets `to`.
        function reaches(from, to) {
            for (var n = from; n !== undefined; n = placedUnder[n]) { if (n === to) { return true; } }
            return false;
        }
        Object.keys(edges).map(function (key) { return edges[key]; }).sort(function (a, b) {
            return (a.relationship_code === 'parent' ? 0 : 1) - (b.relationship_code === 'parent' ? 0 : 1);
        }).forEach(function (edge) {
            var source = edge.source_id, target = edge.target_id;
            if (!nodes[source] || !nodes[target] || source === target || placedUnder[target] !== undefined) { return; }
            if (reaches(source, target)) { return; }
            placedUnder[target] = source;
        });
        var kids = {};
        Object.keys(placedUnder).forEach(function (child) {
            var parent = placedUnder[child];
            (kids[parent] = kids[parent] || []).push(Number(child));
        });
        Object.keys(kids).forEach(function (parent) {
            kids[parent].sort(function (a, b) { return nodes[a].name.localeCompare(nodes[b].name) || a - b; });
        });
        var roots = Object.keys(nodes).map(Number).filter(function (id) { return placedUnder[id] === undefined; });
        roots.sort(function (a, b) {
            var ia = selected.indexOf(a), ib = selected.indexOf(b);
            return (ia === -1 ? 1e9 : ia) - (ib === -1 ? 1e9 : ib) || nodes[a].name.localeCompare(nodes[b].name);
        });
        var pos = {}, cursor = 0, seen = {};
        function place(id, depth) {
            if (seen[id]) { return pos[id] ? pos[id].x : cursor; }
            seen[id] = true;
            var children = (kids[id] || []).filter(function (c) { return !seen[c]; });
            var x;
            if (!children.length) {
                x = cursor;
                cursor += NODE_W + GAP_X;
            } else {
                var xs = children.map(function (c) { return place(c, depth + 1); });
                x = (Math.min.apply(null, xs) + Math.max.apply(null, xs)) / 2;
            }
            pos[id] = { x: x, y: depth * (NODE_H + GAP_Y) };
            return x;
        }
        // A pulled-in ancestor that is not a root yet is drawn above its child: depth comes from the chain.
        roots.forEach(function (root) { place(root, 0); cursor += GAP_X; });
        // The forest reaches every node from a root; this only guards that every node is drawn.
        Object.keys(nodes).map(Number).forEach(function (id) { if (!pos[id]) { place(id, 0); cursor += GAP_X; } });
        return { pos: pos, under: placedUnder };
    }

    // ----------------------------------------------------------------------------------------------
    // Drawing
    // ----------------------------------------------------------------------------------------------

    var stage = null;

    function applyView() {
        if (stage) { stage.setAttribute('transform', 'translate(' + view.x + ',' + view.y + ') scale(' + view.k + ')'); }
    }

    function card(node, x, y) {
        var isRoot = !node.parent_id || !nodes[node.parent_id];
        var group = svgEl('g', { 'class': 'dd-hier-node' + (node.id === current ? ' is-selected' : '') + (isRoot ? ' is-root' : ''),
            transform: 'translate(' + x + ',' + y + ')', 'data-node-id': node.id });
        var fo = svgEl('foreignObject', { x: 0, y: 0, width: NODE_W, height: NODE_H });
        var box = document.createElementNS(XHTML, 'div');
        box.className = 'dd-hier-card' + (node.id === current ? ' is-selected' : '') + (isRoot ? ' is-root' : '');
        box.setAttribute('role', 'button');
        box.setAttribute('tabindex', '0');
        box.setAttribute('aria-pressed', String(node.id === current));
        var org = el('div', 'dd-hier-card__org');
        org.appendChild(icon(isRoot ? 'fa-solid fa-bullseye' : 'fa-solid fa-cube'));
        var orgText = [];
        if (show.organization_name) { orgText.push(node.permissions.organization_label); }
        if (show.organization_id) { orgText.push('#' + node.permissions.organization); }
        org.appendChild(el('span', '', ' ' + orgText.join(' ')));
        box.appendChild(org);
        var name = el('div', 'dd-hier-card__name', node.name);
        name.title = node.name;
        box.appendChild(name);
        if (show.asset_id) { box.appendChild(el('div', 'dd-hier-card__meta', '#' + node.id)); }
        if (show.type) { box.appendChild(el('div', 'dd-hier-card__meta', node.asset_type_label || '—')); }
        if (show.child_count) {
            box.appendChild(el('div', 'dd-hier-card__meta', node.total_children + ' ' + (node.total_children === 1 ? t.child : t.children)));
        }
        if (show.vulnerabilities) {
            var counts = el('div', 'dd-hier-card__counts');
            var direct = el('span', '');
            direct.title = t.directHelp;
            direct.appendChild(icon('fa-solid fa-bug'));
            direct.appendChild(document.createTextNode(' ' + DDPro.fmt.number(node.direct_findings_count) + ' ' + t.direct));
            var indirect = el('span', '');
            indirect.title = t.indirectHelp;
            indirect.appendChild(icon('fa-solid fa-diagram-project'));
            indirect.appendChild(document.createTextNode(' ' + DDPro.fmt.number(node.indirect_findings_count) + ' ' + t.indirect));
            counts.appendChild(direct);
            counts.appendChild(indirect);
            box.appendChild(counts);
        }
        fo.appendChild(box);
        group.appendChild(fo);
        group.appendChild(svgEl('circle', { 'class': 'dd-hier-handle', cx: NODE_W / 2, cy: 0, r: 4 }));
        group.appendChild(svgEl('circle', { 'class': 'dd-hier-handle dd-hier-handle--out', cx: NODE_W / 2, cy: NODE_H, r: 4 }));
        return group;
    }

    function control(label, help, x, y, onClick) {
        var group = svgEl('g', { 'class': 'dd-hier-control', transform: 'translate(' + x + ',' + y + ')', tabindex: '0', role: 'button' });
        var title = svgEl('title');
        title.textContent = help;
        var text = svgEl('text', { x: 0, y: 0, 'text-anchor': 'middle', 'dominant-baseline': 'central' });
        text.textContent = label;
        group.appendChild(title);
        group.appendChild(svgEl('rect', { x: -48, y: -11, width: 96, height: 22, rx: 11 }));
        group.appendChild(text);
        group.setAttribute('aria-label', help);
        group.addEventListener('click', function (e) { e.stopPropagation(); onClick(); });
        group.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } });
        return group;
    }

    function draw() {
        while (svg.firstChild) { svg.removeChild(svg.firstChild); }
        var ids = Object.keys(nodes);
        empty.hidden = ids.length > 0;
        if (!ids.length) { stage = null; return; }
        stage = svgEl('g', { 'class': 'dd-hier-stage' });
        var placed = layout();
        var pos = placed.pos;
        var edgeLayer = svgEl('g', { 'class': 'dd-hier-edges' });
        Object.keys(edges).forEach(function (key) {
            var edge = edges[key];
            var a = pos[edge.source_id], b = pos[edge.target_id];
            if (!a || !b || edge.source_id === edge.target_id) { return; }
            var x1 = a.x + NODE_W / 2, y1 = a.y + NODE_H, x2 = b.x + NODE_W / 2;
            var tree = placed.under[edge.target_id] === edge.source_id;
            var d, lx, ly;
            if (b.y > a.y) {
                // Down: source bottom to target top. The link a node is placed by is labelled above the node; any
                // other link into it below its own source, so two links into one node never share a label spot.
                var mid = (y1 + b.y) / 2;
                d = 'M' + x1 + ',' + y1 + ' V' + mid + ' H' + x2 + ' V' + b.y;
                lx = tree ? x2 : x1;
                ly = tree ? mid + (b.y - mid) / 2 : y1 + (mid - y1) / 2;
            } else if (b.y === a.y) {
                // Same row: below the row, into the target's bottom.
                var turn = y1 + 30;
                d = 'M' + x1 + ',' + y1 + ' V' + turn + ' H' + x2 + ' V' + (b.y + NODE_H);
                lx = x1;
                ly = y1 + 15;
            } else {
                // Up (a link back to an ancestor): out of the source's right side, up the gutter, into the target's.
                var gutter = Math.max(a.x, b.x) + NODE_W + GAP_X / 2;
                var ya = a.y + NODE_H / 2, yb = b.y + NODE_H / 2;
                d = 'M' + (a.x + NODE_W) + ',' + ya + ' H' + gutter + ' V' + yb + ' H' + (b.x + NODE_W);
                lx = gutter;
                ly = (ya + yb) / 2;
            }
            var related = current !== null && (edge.source_id === current || edge.target_id === current);
            edgeLayer.appendChild(svgEl('path', { 'class': 'dd-hier-edge' + (related ? ' is-related' : ''),
                d: d, 'marker-end': 'url(#ah-arrow)' }));
            var label = svgEl('g', { 'class': 'dd-hier-edge-label', transform: 'translate(' + lx + ',' + ly + ')' });
            var text = svgEl('text', { x: 0, y: 0, 'text-anchor': 'middle', 'dominant-baseline': 'central' });
            text.textContent = edge.relationship_label;
            var width = Math.max(36, edge.relationship_label.length * 7 + 10);
            label.appendChild(svgEl('rect', { x: -width / 2, y: -9, width: width, height: 18, rx: 3 }));
            label.appendChild(text);
            edgeLayer.appendChild(label);
        });
        var defs = svgEl('defs');
        var marker = svgEl('marker', { id: 'ah-arrow', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
        marker.appendChild(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', 'class': 'dd-hier-arrow' }));
        defs.appendChild(marker);
        svg.appendChild(defs);
        stage.appendChild(edgeLayer);
        ids.forEach(function (key) {
            var node = nodes[key], p = pos[node.id];
            if (!p) { return; }
            stage.appendChild(card(node, p.x, p.y));
            if (node.has_parent && (!node.parent_id || !nodes[node.parent_id])) {
                stage.appendChild(control(t.loadParents, t.loadParentsHelp, p.x + NODE_W / 2, p.y - 26, function () { loadParents(node.id); }));
            }
            if (node.has_more_children) {
                stage.appendChild(control(t.load, t.loadHelp, p.x + NODE_W / 2, p.y + NODE_H + 26, function () { loadChildren(node.id); }));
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
        view.k = Math.max(0.2, Math.min(1, (rect.width - 40) / box.width, (rect.height - 80) / box.height));
        view.x = (rect.width - box.width * view.k) / 2 - box.x * view.k;
        view.y = 40 - box.y * view.k;
        applyView();
    }

    document.querySelectorAll('[data-ah-zoom]').forEach(function (button) {
        button.addEventListener('click', function () {
            var mode = button.getAttribute('data-ah-zoom');
            if (mode === 'fit') { fit(); return; }
            var rect = svg.getBoundingClientRect();
            var factor = mode === 'in' ? 1.2 : 1 / 1.2;
            var k = Math.max(0.1, Math.min(3, view.k * factor));
            view.x = rect.width / 2 - (rect.width / 2 - view.x) * (k / view.k);
            view.y = rect.height / 2 - (rect.height / 2 - view.y) * (k / view.k);
            view.k = k;
            applyView();
        });
    });

    // Drag the background to pan.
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
        if (group) { selectNode(Number(group.getAttribute('data-node-id'))); }
    });
    svg.addEventListener('keydown', function (e) {
        var group = e.target.closest('.dd-hier-node');
        if (group && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); selectNode(Number(group.getAttribute('data-node-id'))); }
    });

    // ----------------------------------------------------------------------------------------------
    // Rail and panel
    // ----------------------------------------------------------------------------------------------

    var actions = {};
    document.querySelectorAll('[data-ah-action]').forEach(function (button) {
        // Pro shows the help (or why the action is off) in a bubble beside the action, not a native tooltip.
        actions[button.getAttribute('data-ah-action')] = { button: button, help: button.title };
        button.removeAttribute('title');
        button.addEventListener('click', function () { runAction(button.getAttribute('data-ah-action')); });
    });

    function setAction(name, enabled, reason) {
        var action = actions[name];
        action.button.disabled = !enabled;
        action.button.setAttribute('data-ah-tip', enabled ? action.help : reason);
        action.button.classList.remove('is-active');
    }

    var tip = el('div', 'dd-tooltip dd-hier-tip');
    tip.id = 'ah-action-tip';
    tip.setAttribute('role', 'tooltip');
    document.body.appendChild(tip);
    function showTip(button) {
        tip.textContent = button.getAttribute('data-ah-tip') || '';
        var r = button.getBoundingClientRect();
        tip.style.left = (r.right + 4) + 'px';
        tip.style.top = (r.top + r.height / 2) + 'px';
        tip.classList.add('is-visible');
        button.setAttribute('aria-describedby', tip.id);
    }
    function hideTip() {
        tip.classList.remove('is-visible');
        document.querySelectorAll('[data-ah-action][aria-describedby]').forEach(function (b) { b.removeAttribute('aria-describedby'); });
    }
    var actionList = document.querySelector('.dd-hier__actions');
    // A disabled button gets no pointer events (CSS), so its <li> is what the pointer is over.
    actionList.addEventListener('mouseover', function (e) {
        var item = e.target.closest('li');
        if (item) { showTip(item.querySelector('[data-ah-action]')); }
    });
    actionList.addEventListener('mouseleave', hideTip);
    actionList.addEventListener('focusin', function (e) { if (e.target.matches('[data-ah-action]')) { showTip(e.target); } });
    actionList.addEventListener('focusout', hideTip);
    window.addEventListener('scroll', hideTip, true);

    function syncRail() {
        var node = current !== null ? nodes[current] : null;
        railHead.textContent = node ? node.name : t.selectNode;
        var reason = node ? t.noEdit : t.selectFirst;
        var canEdit = !!(node && node.permissions.has_edit_permission);
        setAction('open', !!node, t.selectFirst);
        setAction('edit', canEdit, reason);
        setAction('add_child', canEdit, reason);
        setAction('change_parent', canEdit, reason);
        setAction('remove', canEdit && node.has_parent, canEdit ? t.noParent : reason);
    }

    function closeNode() {
        current = null;
        panelNode.hidden = true;
        panelOverview.hidden = false;
        syncRail();
        draw();
    }

    function header(node) {
        var isRoot = !node.has_parent;
        var head = el('div', 'dd-hier-panel__head' + (isRoot ? ' is-root' : ''));
        var text = el('div', '');
        text.appendChild(el('div', 'dd-hier-panel__org', node.permissions.organization_label));
        text.appendChild(el('div', 'dd-hier-panel__name', node.name));
        text.appendChild(el('div', 'dd-hier-panel__id', '#' + node.id));
        var close = el('button', 'dd-btn dd-btn--text dd-btn--icon dd-hier-panel__close');
        close.type = 'button';
        close.setAttribute('aria-label', t.close);
        close.title = t.close;
        close.appendChild(icon('fa-solid fa-xmark'));
        close.addEventListener('click', closeNode);
        head.appendChild(text);
        head.appendChild(close);
        return head;
    }

    function row(label, value) {
        var line = el('div', 'dd-hier-panel__row');
        line.appendChild(el('span', '', label));
        line.appendChild(el('span', '', value));
        return line;
    }

    function insightsBlock(node) {
        var block = el('div', 'dd-hier-panel__metrics');
        block.appendChild(el('div', 'dd-hier-panel__subtitle', t.metrics));
        var label = el('label', 'dd-hier-switch');
        var box = el('input', 'dd-checkbox');
        box.type = 'checkbox';
        box.checked = false; // D4: off by default
        label.appendChild(box);
        label.appendChild(document.createTextNode(' ' + t.includeChildren + ' '));
        var help = icon('fa-solid fa-circle-question');
        help.title = t.includeChildrenHelp;
        label.appendChild(help);
        block.appendChild(label);
        var links = el('ul', 'dd-hier-panel__links');
        function render() {
            while (links.firstChild) { links.removeChild(links.firstChild); }
            config.insights.forEach(function (page) {
                var item = el('li', '');
                var a = el('a', '');
                a.href = page.url + query({ products: node.id, include_child_assets: box.checked ? 'true' : '' });
                a.appendChild(icon(page.icon + ' fa-fw'));
                a.appendChild(document.createTextNode(' ' + page.label));
                item.appendChild(a);
                links.appendChild(item);
            });
        }
        box.addEventListener('change', render);
        render();
        block.appendChild(links);
        return block;
    }

    function showNodePanel(node) {
        while (panelNode.firstChild) { panelNode.removeChild(panelNode.firstChild); }
        panelNode.appendChild(header(node));
        var body = el('div', 'dd-hier-panel__body');
        body.appendChild(row(t.organization, node.permissions.organization_label));
        body.appendChild(row(t.children, fmt(node.total_children === 1 ? t.childCount : t.childrenCount, node.total_children)));
        body.appendChild(row(t.inHierarchy, node.has_parent ? t.nested : t.topLevel));
        body.appendChild(insightsBlock(node));
        panelNode.appendChild(body);
        panelOverview.hidden = true;
        panelNode.hidden = false;
    }

    function selectNode(id) {
        if (!nodes[id]) { return; }
        current = id;
        syncRail();
        showNodePanel(nodes[id]);
        draw();
    }

    function actionPanel(title, build) {
        var node = nodes[current];
        while (panelNode.firstChild) { panelNode.removeChild(panelNode.firstChild); }
        panelNode.appendChild(header(node));
        var bar = el('button', 'dd-hier-panel__back');
        bar.type = 'button';
        bar.appendChild(icon('fa-solid fa-chevron-left'));
        bar.appendChild(document.createTextNode(' ' + title));
        bar.setAttribute('aria-label', t.back);
        bar.addEventListener('click', function () { selectNode(current); });
        panelNode.appendChild(bar);
        var body = el('div', 'dd-hier-panel__body');
        build(body, node);
        panelNode.appendChild(body);
        panelOverview.hidden = true;
        panelNode.hidden = false;
    }

    function fieldLabel(text, help, forId) {
        var label = el('label', 'dd-hier-field__label');
        label.htmlFor = forId;
        label.appendChild(document.createTextNode(text));
        label.appendChild(el('span', 'dd-hier-required', '*'));
        var tip = icon('fa-solid fa-circle-question');
        tip.title = help;
        label.appendChild(document.createTextNode(' '));
        label.appendChild(tip);
        return label;
    }

    function picker(body, node, mode, label, help) {
        var id = 'ah-picker-' + mode;
        body.appendChild(fieldLabel(label, help, id));
        var select = el('select', 'dd-select w-full');
        select.id = id;
        select.required = true;
        select.setAttribute('data-dd-search', 'true'); // Pro's picker always has a search box
        var placeholder = el('option', '', t.selectAsset);
        placeholder.value = '';
        placeholder.hidden = true; // shown on the closed picker, not listed as a choice
        select.appendChild(placeholder);
        body.appendChild(select);
        // The server returns one page of options (has_more when there are others); while the user types in the
        // picker's search box, it is asked again with ?q= so every asset can be found.
        var asked = null;
        function load(q) {
            asked = q;
            return DDPro.fetchJSON(config.urls.options + query({ node: node.id, mode: mode, q: q }))
                .then(function (data) {
                    if (asked !== q) { return; } // an older answer
                    Array.prototype.slice.call(select.options).forEach(function (opt) {
                        if (opt !== placeholder && !opt.selected) { opt.remove(); }
                    });
                    var kept = select.value;
                    data.results.forEach(function (option) {
                        if (String(option.id) === kept) { return; }
                        var opt = el('option', '', option.name);
                        opt.value = option.id;
                        select.appendChild(opt);
                    });
                    if (!q && !data.results.length) { placeholder.textContent = t.noOptions; }
                    return data;
                });
        }
        load('').then(function (data) {
            if (!data || !data.has_more) { return; }
            var timer = null;
            var onType = function (event) {
                if (!select.isConnected) { document.removeEventListener('input', onType, true); return; }
                var listbox = DDPro.select.get(select);
                if (!listbox || event.target !== listbox.searchEl) { return; }
                clearTimeout(timer);
                var q = event.target.value.trim();
                timer = setTimeout(function () {
                    load(q).catch(function (error) { fail(t.loadFailed, error); });
                }, 250);
            };
            document.addEventListener('input', onType, true);
        }).catch(function (error) { fail(t.loadFailed, error); });
        return select;
    }

    function submitButton(onSubmit) {
        var button = el('button', 'dd-btn dd-btn--primary w-full dd-hier-submit', t.submit);
        button.type = 'button';
        button.addEventListener('click', function () {
            button.disabled = true;
            onSubmit().finally(function () { button.disabled = false; });
        });
        return button;
    }

    function change(body, failure) {
        return DDPro.fetchJSON(config.urls.change, { method: 'POST', body: body })
            .then(function () {
                DDPro.toast(t.updated, 'success');
                loadRoots();
            })
            .catch(function (error) { fail(failure, error); });
    }

    function runAction(name) {
        var node = current !== null ? nodes[current] : null;
        if (!node) { return; }
        Object.keys(actions).forEach(function (key) { actions[key].button.classList.toggle('is-active', key === name); });
        if (name === 'open') { window.location.href = node.url; return; }
        if (name === 'edit') { window.location.href = withId(config.urls.editAsset, node.id); return; }
        if (name === 'change_parent') {
            actionPanel(t.changeParent, function (body) {
                var select = picker(body, node, 'parent', t.parentAsset, t.parentHelp);
                body.appendChild(submitButton(function () {
                    if (!select.value) { DDPro.toast(t.selectAsset, 'warn'); return Promise.resolve(); }
                    return change({ op: 'set_parent', asset: node.id, parent: Number(select.value) }, t.updateFailed);
                }));
            });
        } else if (name === 'add_child') {
            actionPanel(t.addChild, function (body) {
                // Pro: two buttons, the active one filled.
                var tabs = el('div', 'dd-hier-tabs');
                tabs.setAttribute('role', 'tablist');
                var existingTab = el('button', 'dd-btn dd-btn--primary', t.existing);
                var newTab = el('button', 'dd-btn dd-btn--secondary', t.createNew);
                [existingTab, newTab].forEach(function (tab) { tab.type = 'button'; tab.setAttribute('role', 'tab'); tabs.appendChild(tab); });
                existingTab.setAttribute('aria-selected', 'true');
                newTab.setAttribute('aria-selected', 'false');
                body.appendChild(tabs);
                var existing = el('div', 'dd-hier-tabpanel');
                var select = picker(existing, node, 'child', t.childAsset, t.childHelp);
                existing.appendChild(submitButton(function () {
                    if (!select.value) { DDPro.toast(t.selectAsset, 'warn'); return Promise.resolve(); }
                    return change({ op: 'add_child', asset: node.id, child: Number(select.value) }, t.createFailed);
                }));
                var create = el('div', 'dd-hier-tabpanel');
                create.hidden = true;
                create.appendChild(el('p', 'dd-hier-help', t.createChildHelp));
                var link = el('a', 'dd-btn dd-btn--primary w-full', t.createChild);
                link.href = withId(config.urls.newAsset, node.permissions.organization) + query({ parent: node.id });
                create.appendChild(link);
                body.appendChild(existing);
                body.appendChild(create);
                function activate(onExisting) {
                    existingTab.className = 'dd-btn ' + (onExisting ? 'dd-btn--primary' : 'dd-btn--secondary');
                    newTab.className = 'dd-btn ' + (onExisting ? 'dd-btn--secondary' : 'dd-btn--primary');
                    existingTab.setAttribute('aria-selected', String(onExisting));
                    newTab.setAttribute('aria-selected', String(!onExisting));
                    existing.hidden = !onExisting;
                    create.hidden = onExisting;
                }
                existingTab.addEventListener('click', function () { activate(true); });
                newTab.addEventListener('click', function () { activate(false); });
            });
        } else if (name === 'remove') {
            actionPanel(t.removeFromHierarchy, function (body) {
                var label = el('label', 'dd-hier-switch');
                var box = el('input', 'dd-checkbox');
                box.type = 'checkbox';
                label.appendChild(box);
                label.appendChild(document.createTextNode(' ' + t.orphanChildren + ' '));
                var tip = icon('fa-solid fa-circle-question');
                tip.title = t.orphanHelp;
                label.appendChild(tip);
                body.appendChild(label);
                body.appendChild(submitButton(function () {
                    return change({ op: 'remove', asset: node.id, orphan_children: box.checked }, t.removeFailed);
                }));
            });
        }
    }

    syncRail();
    syncSelection();
    loadRoots();
})();
