/*
 * Remediation Center pages (overview charts, hand-written SVG sankey, action table behaviour).
 * Data arrives through json_script blocks; the DOM is built with textContent only.
 */
(function () {
    'use strict';

    var DDPro = window.DDPro || {};
    var SVG_NS = 'http://www.w3.org/2000/svg';
    var STAGE_COLORS = ['#6366F1', '#5A83C9', '#F97316'];
    var LS_COLUMNS = 'dd.rem.columns.';
    var LS_DENSITY = 'dd.rem.density';

    function $(sel, root) { return (root || document).querySelector(sel); }
    function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
    function num(n) { return DDPro.fmt ? DDPro.fmt.number(n) : String(n); }
    function el(tag, attrs, text) {
        var node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }
    function svg(tag, attrs) {
        var node = document.createElementNS(SVG_NS, tag);
        Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
        return node;
    }
    function storageGet(key) { try { return window.localStorage.getItem(key); } catch (e) { return null; } }
    function storageSet(key, value) { try { window.localStorage.setItem(key, value); } catch (e) { /* unavailable */ } }

    /* ---------------- menus (<details data-pro-menu>) ---------------- */

    if (!window.__ddProMenus) {
        window.__ddProMenus = true;
        document.addEventListener('click', function (e) {
            var inside = e.target.closest ? e.target.closest('details[data-pro-menu]') : null;
            $all('details[data-pro-menu][open]').forEach(function (m) { if (m !== inside) { m.removeAttribute('open'); } });
            if (inside && e.target.closest('.dd-menu__item')) { inside.removeAttribute('open'); }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape') { $all('details[data-pro-menu][open]').forEach(function (m) { m.removeAttribute('open'); }); }
        });
    }
    if (!window.__ddProAutosubmit) {
        window.__ddProAutosubmit = true;
        document.addEventListener('change', function (e) {
            if (e.target.matches && e.target.matches('[data-pro-autosubmit]') && e.target.form) { e.target.form.submit(); }
        });
    }

    /* ---------------- overview ---------------- */

    var dataNode = document.getElementById('rem-overview-data');
    var overview = dataNode ? JSON.parse(dataNode.textContent) : null;
    var charts = {};

    function scopeQuery() {
        return overview && overview.scope && overview.scope !== 'all' ? '&scope=' + encodeURIComponent(overview.scope) : '';
    }

    function valueLabels(color) {
        return {
            id: 'remValueLabels',
            afterDatasetsDraw: function (chart) {
                var ctx = chart.ctx;
                var meta = chart.getDatasetMeta(0);
                ctx.save();
                ctx.fillStyle = color();
                ctx.font = '12px ' + (DDPro.tokens ? DDPro.tokens().fontSans : 'sans-serif');
                ctx.textBaseline = 'middle';
                meta.data.forEach(function (bar, i) {
                    var v = chart.data.datasets[0].data[i];
                    ctx.fillText(num(v), bar.x + 6, bar.y);
                });
                ctx.restore();
            }
        };
    }

    function renderPressure() {
        var canvas = $('[data-rem-canvas="pressure"]');
        if (!canvas || !overview) { return; }
        var funnel = overview.funnel;
        charts.pressure = DDPro.chart(canvas, function (tk) {
            return {
                type: 'bar',
                data: {
                    labels: funnel.map(function (r) { return r.label; }),
                    datasets: [{
                        data: funnel.map(function (r) { return r.actions; }),
                        backgroundColor: funnel.map(function (r) { return overview.colors[r.state]; }),
                        borderRadius: 3, barPercentage: 0.7, categoryPercentage: 0.9
                    }]
                },
                options: {
                    indexAxis: 'y', maintainAspectRatio: false, responsive: true,
                    layout: { padding: { right: 36 } },
                    plugins: {
                        legend: { display: false },
                        tooltip: { callbacks: { label: function (c) { var r = funnel[c.dataIndex]; return num(r.actions) + ' ' + overview.labels.actions + ', ' + num(r.findings) + ' ' + overview.labels.findings; } } }
                    },
                    scales: { x: { beginAtZero: true, ticks: { precision: 0 } }, y: { grid: { display: false } } },
                    onHover: function (evt, els) { evt.native.target.style.cursor = els.length ? 'pointer' : 'default'; },
                    onClick: function (evt, els) {
                        if (!els.length) { return; }
                        var state = funnel[els[0].index].state;
                        window.location.href = overview.urls.actions + '?sla_state=' + encodeURIComponent(state) + '&view=open' + scopeQuery();
                    }
                },
                plugins: [valueLabels(function () { return tk.muted; })]
            };
        });
    }

    function renderPareto() {
        var canvas = $('[data-rem-canvas="pareto"]');
        if (!canvas || !overview) { return; }
        var items = overview.pareto.items;
        charts.pareto = DDPro.chart(canvas, function (tk) {
            return {
                data: {
                    labels: items.map(function (r, i) { return '#' + (i + 1); }),
                    datasets: [
                        { type: 'line', label: overview.labels.cumulative, data: items.map(function (r) { return r.cumulative_percent; }), yAxisID: 'y1', borderColor: '#F97316', backgroundColor: '#F97316', pointBackgroundColor: tk.panel, pointBorderColor: '#F97316', pointRadius: 3, tension: 0.2, order: 0 },
                        { type: 'bar', label: overview.labels.findingsPerAction, data: items.map(function (r) { return r.findings; }), backgroundColor: '#6366F1', borderRadius: 3, yAxisID: 'y', order: 1 }
                    ]
                },
                options: {
                    maintainAspectRatio: false, responsive: true, interaction: { mode: 'index', intersect: false },
                    plugins: {
                        legend: { display: false },
                        tooltip: { callbacks: {
                            title: function (c) { var r = items[c[0].dataIndex]; return r.title; },
                            afterTitle: function (c) { var r = items[c[0].dataIndex]; return r.location; },
                            label: function (c) { return c.dataset.type === 'line' ? c.parsed.y + '% ' + overview.labels.share : num(c.parsed.y) + ' ' + overview.labels.findings; }
                        } }
                    },
                    scales: {
                        y: { beginAtZero: true, ticks: { precision: 0 } },
                        y1: { position: 'right', min: 0, max: 100, grid: { display: false }, ticks: { callback: function (v) { return v + '%'; } } },
                        x: { grid: { display: false } }
                    },
                    onHover: function (evt, els) { evt.native.target.style.cursor = els.length ? 'pointer' : 'default'; },
                    onClick: function (evt, els) {
                        if (!els.length) { return; }
                        var item = items[els[0].index];
                        window.location.href = overview.urls.action.replace('/0/', '/' + item.id + '/');
                    }
                }
            };
        });
    }

    function weekLabel(iso) {
        var d = new Date(iso + 'T00:00:00');
        return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    }

    function renderThroughput() {
        var canvas = $('[data-rem-canvas="throughput"]');
        if (!canvas || !overview) { return; }
        var rows = overview.throughput;
        charts.throughput = DDPro.chart(canvas, function (tk) {
            return {
                data: {
                    labels: rows.map(function (r) { return weekLabel(r.week); }),
                    datasets: [
                        { type: 'line', label: overview.labels.findingsClosed, data: rows.map(function (r) { return r.findings_closed; }), yAxisID: 'y1', borderColor: tk.text, backgroundColor: tk.text, pointRadius: 3, tension: 0.2, order: 0 },
                        { type: 'bar', label: overview.labels.newActions, data: rows.map(function (r) { return r.created; }), backgroundColor: '#5A83C9', borderRadius: 3, order: 1 },
                        { type: 'bar', label: overview.labels.completedActions, data: rows.map(function (r) { return r.completed; }), backgroundColor: '#62A744', borderRadius: 3, order: 1 }
                    ]
                },
                options: {
                    maintainAspectRatio: false, responsive: true, interaction: { mode: 'index', intersect: false },
                    plugins: { legend: { position: 'top', labels: { boxWidth: 12 } } },
                    scales: {
                        y: { beginAtZero: true, ticks: { precision: 0 } },
                        y1: { position: 'right', beginAtZero: true, grid: { display: false }, ticks: { precision: 0 } },
                        x: { grid: { display: false } }
                    }
                }
            };
        });
    }

    /* ---- sankey (three fixed columns, hand-written SVG) ---- */

    var sankeyData = overview ? overview.sankey : null;
    var tip = null;

    function showTip(host, text, evt) {
        if (!tip) {
            tip = el('div', { 'class': 'dd-hovercard', role: 'tooltip' });
            tip.style.pointerEvents = 'none';
            tip.style.minWidth = '0';
            document.body.appendChild(tip);
        }
        tip.textContent = '';
        tip.appendChild(el('strong', {}, text[0]));
        tip.appendChild(document.createTextNode(' ' + text[1]));
        tip.style.left = (evt.pageX + 12) + 'px';
        tip.style.top = (evt.pageY + 12) + 'px';
        tip.hidden = false;
    }
    function hideTip() { if (tip) { tip.hidden = true; } }

    function findingsText(findings, actions) {
        return num(findings) + ' ' + overview.labels.findings + ' ' + overview.labels['in'] + ' ' + num(actions) + ' ' + overview.labels.actions;
    }

    function renderSankey() {
        var host = $('[data-rem-sankey]');
        if (!host || !sankeyData) { return; }
        host.textContent = '';
        var nodes = sankeyData.nodes;
        if (!nodes.length) {
            host.appendChild(el('div', { 'class': 'dd-empty' }, overview.labels.noData));
            return;
        }
        var tk = DDPro.tokens ? DDPro.tokens() : { text: '#000', muted: '#666', fontSans: 'sans-serif' };
        var W = Math.max(host.clientWidth, 240);
        var H = 360;
        var nodeW = 14;
        var gap = 10;
        var rightPad = Math.min(170, Math.round(W * 0.24));
        var stages = [[], [], []];
        nodes.forEach(function (n) { stages[n.stage].push(n); });
        var total = stages[0].reduce(function (s, n) { return s + n.findings; }, 0) || 1;
        var maxNodes = Math.max(stages[0].length, stages[1].length, stages[2].length);
        var scale = (H - gap * (maxNodes - 1)) / total;
        var xs = [0, Math.round((W - rightPad - nodeW) / 2), W - rightPad - nodeW];
        var byName = {};
        stages.forEach(function (list, s) {
            var used = list.reduce(function (sum, n) { return sum + Math.max(2, n.findings * scale); }, 0) + gap * (list.length - 1);
            var y = Math.max(0, (H - used) / 2);
            list.forEach(function (n) {
                n._x = xs[s]; n._y = y; n._h = Math.max(2, n.findings * scale); n._out = 0; n._in = 0;
                byName[n.name] = n;
                y += n._h + gap;
            });
        });
        var root = svg('svg', { width: W, height: H, viewBox: '0 0 ' + W + ' ' + H, role: 'presentation', 'font-family': tk.fontSans });
        var defs = svg('defs');
        root.appendChild(defs);
        var links = sankeyData.links.slice().sort(function (a, b) {
            var sa = byName[a.source], sb = byName[b.source], ta = byName[a.target], tb = byName[b.target];
            return (sa._y - sb._y) || (ta._y - tb._y);
        });
        var linkLayer = svg('g');
        root.appendChild(linkLayer);
        links.forEach(function (link, i) {
            var s = byName[link.source], t = byName[link.target];
            if (!s || !t) { return; }
            var h = Math.max(1, link.value * scale * (s._h / Math.max(s.findings * scale, 1)));
            var th = Math.max(1, link.value * scale * (t._h / Math.max(t.findings * scale, 1)));
            var x0 = s._x + nodeW, x1 = t._x;
            var y0 = s._y + s._out, y1 = t._y + t._in;
            s._out += h; t._in += th;
            var mx = (x0 + x1) / 2;
            var gid = 'rem-g-' + i;
            var grad = svg('linearGradient', { id: gid, x1: '0%', x2: '100%' });
            grad.appendChild(svg('stop', { offset: '0%', 'stop-color': STAGE_COLORS[s.stage] }));
            grad.appendChild(svg('stop', { offset: '100%', 'stop-color': STAGE_COLORS[t.stage] }));
            defs.appendChild(grad);
            var d = 'M' + x0 + ',' + y0 + ' C' + mx + ',' + y0 + ' ' + mx + ',' + y1 + ' ' + x1 + ',' + y1 +
                ' L' + x1 + ',' + (y1 + th) + ' C' + mx + ',' + (y1 + th) + ' ' + mx + ',' + (y0 + h) + ' ' + x0 + ',' + (y0 + h) + ' Z';
            var path = svg('path', { d: d, fill: 'url(#' + gid + ')', 'fill-opacity': '0.32' });
            path.addEventListener('mousemove', function (e) { path.setAttribute('fill-opacity', '0.6'); showTip(host, [s.label + ' → ' + t.label, findingsText(link.value, link.actions)], e); });
            path.addEventListener('mouseleave', function () { path.setAttribute('fill-opacity', '0.32'); hideTip(); });
            linkLayer.appendChild(path);
        });
        nodes.forEach(function (n) {
            var g = svg('g');
            var rect = svg('rect', { x: n._x, y: n._y, width: nodeW, height: n._h, rx: 2, fill: STAGE_COLORS[n.stage] });
            g.appendChild(rect);
            var label = svg('text', { x: n._x + nodeW + 6, y: n._y + n._h / 2, 'dominant-baseline': 'middle', 'font-size': '12', fill: tk.text });
            label.textContent = n.label + ': ' + num(n.findings);
            g.appendChild(label);
            g.addEventListener('mousemove', function (e) { showTip(host, [n.label, findingsText(n.findings, n.actions)], e); });
            g.addEventListener('mouseleave', hideTip);
            root.appendChild(g);
        });
        host.appendChild(root);
    }

    function reloadSankey(target) {
        var url = overview.urls.summary + '?sections=sankey&sankey_target=' + encodeURIComponent(target) + scopeQuery();
        DDPro.fetchJSON(url).then(function (data) {
            sankeyData = data.sankey;
            renderSankey();
            var card = $('[data-rem-chart="sankey"]');
            var table = card && $('[data-rem-table]', card);
            if (table && !table.classList.contains('hidden')) { buildTable('sankey', table); }
        }).catch(function () { if (DDPro.toast) { DDPro.toast('Could not load the chart.', 'error'); } });
    }

    /* ---- chart menus: expand, download, view as table ---- */

    function tableFrom(headers, rows) {
        var wrap = el('div', { 'class': 'dd-table-wrap mt-3' });
        var table = el('table', { 'class': 'dd-table' });
        var thead = el('thead');
        var tr = el('tr');
        headers.forEach(function (h, i) { tr.appendChild(el('th', { scope: 'col', 'class': i ? 'num' : '' }, h)); });
        thead.appendChild(tr);
        table.appendChild(thead);
        var tbody = el('tbody');
        rows.forEach(function (row) {
            var r = el('tr');
            row.forEach(function (cell, i) { r.appendChild(el('td', { 'class': i && typeof cell === 'number' ? 'num' : '' }, typeof cell === 'number' ? num(cell) : cell)); });
            tbody.appendChild(r);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    function buildTable(chart, host) {
        host.textContent = '';
        var t;
        if (chart === 'sankey') {
            var names = {};
            sankeyData.nodes.forEach(function (n) { names[n.name] = n.label; });
            t = tableFrom(['From', 'To', 'Findings', 'Actions'], sankeyData.links.map(function (l) { return [names[l.source], names[l.target], l.value, l.actions]; }));
        } else if (chart === 'pressure') {
            t = tableFrom(['SLA', 'Actions', 'Findings'], overview.funnel.map(function (r) { return [r.label, r.actions, r.findings]; }));
        } else if (chart === 'pareto') {
            t = tableFrom(['#', 'Action', 'Location', 'Findings', 'Cumulative %'], overview.pareto.items.map(function (r, i) { return ['#' + (i + 1), r.title, r.location, r.findings, r.cumulative_percent + '%']; }));
        } else {
            t = tableFrom(['Week', 'New Actions', 'Completed Actions', 'Findings Closed'], overview.throughput.map(function (r) { return [weekLabel(r.week), r.created, r.completed, r.findings_closed]; }));
        }
        host.appendChild(t);
    }

    function download(chart, card) {
        var link = document.createElement('a');
        if (chart === 'sankey') {
            var node = $('[data-rem-sankey] svg', card);
            if (!node) { return; }
            var clone = node.cloneNode(true);
            clone.setAttribute('xmlns', SVG_NS);
            link.href = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' }));
            link.download = 'from-findings-to-work.svg';
        } else if (charts[chart]) {
            link.href = charts[chart].chart.toBase64Image();
            link.download = chart + '.png';
        } else {
            return;
        }
        document.body.appendChild(link);
        link.click();
        link.remove();
    }

    document.addEventListener('click', function (e) {
        var btn = e.target.closest ? e.target.closest('[data-rem-chart-action]') : null;
        if (!btn) { return; }
        var chart = btn.getAttribute('data-chart');
        var card = btn.closest('[data-rem-chart]');
        var action = btn.getAttribute('data-rem-chart-action');
        if (action === 'download') { download(chart, card); }
        if (action === 'table') {
            var host = $('[data-rem-table]', card);
            if (host.classList.contains('hidden')) { buildTable(chart, host); host.classList.remove('hidden'); } else { host.classList.add('hidden'); }
        }
        if (action === 'expand' && card.requestFullscreen) {
            if (document.fullscreenElement) { document.exitFullscreen(); } else { card.requestFullscreen(); }
        }
    });

    if (overview) {
        renderPressure();
        renderPareto();
        renderThroughput();
        renderSankey();
        var select = $('[data-rem-sankey-target]');
        if (select) { select.addEventListener('change', function () { reloadSankey(select.value); }); }
        if (DDPro.onThemeChange) { DDPro.onThemeChange(function () { renderSankey(); }); }
        var sankeyHost = $('[data-rem-sankey]');
        if (sankeyHost && window.ResizeObserver) {
            var lastWidth = sankeyHost.clientWidth;
            new ResizeObserver(function () {
                if (Math.abs(sankeyHost.clientWidth - lastWidth) > 4) { lastWidth = sankeyHost.clientWidth; renderSankey(); }
            }).observe(sankeyHost);
        }
    }

    /* ---------------- action table ---------------- */

    var table = $('[data-rem-table-key]');
    if (table) {
        var key = LS_COLUMNS + table.getAttribute('data-rem-table-key');
        var defaults = $all('[data-rem-col-toggle]').filter(function (c) { return c.hasAttribute('data-default'); }).map(function (c) { return c.value; });
        var saved = storageGet(key);
        var visible = saved ? saved.split(',') : defaults;

        var applyColumns = function () {
            $all('[data-rem-col-toggle]').forEach(function (box) { box.checked = visible.indexOf(box.value) !== -1; });
            $all('[data-col]', table).forEach(function (cell) { cell.hidden = visible.indexOf(cell.getAttribute('data-col')) === -1; });
        };
        applyColumns();
        $all('[data-rem-col-toggle]').forEach(function (box) {
            box.addEventListener('change', function () {
                visible = $all('[data-rem-col-toggle]').filter(function (c) { return c.checked; }).map(function (c) { return c.value; });
                storageSet(key, visible.join(','));
                applyColumns();
            });
        });
        var resetCols = $('[data-rem-col-reset]');
        if (resetCols) {
            resetCols.addEventListener('click', function () { visible = defaults.slice(); storageSet(key, visible.join(',')); applyColumns(); });
        }

        var density = $('[data-rem-density]');
        var applyDensity = function (compact) {
            table.classList.toggle('rem-compact', compact);
            $all('td', table).forEach(function (td) { td.style.height = compact ? '2.25rem' : ''; td.style.paddingBlock = compact ? '.25rem' : ''; });
            if (density) { density.setAttribute('aria-pressed', compact ? 'true' : 'false'); density.title = compact ? density.getAttribute('data-label-compact') : density.getAttribute('data-label-comfortable'); }
        };
        applyDensity(storageGet(LS_DENSITY) === 'compact');
        if (density) {
            density.addEventListener('click', function () {
                var compact = !table.classList.contains('rem-compact');
                storageSet(LS_DENSITY, compact ? 'compact' : 'comfortable');
                applyDensity(compact);
            });
        }

        var bulkBar = $('[data-rem-bulk]');
        var selectAll = $('[data-rem-select-all]');
        var rowBoxes = function () { return $all('[data-rem-select]', table); };
        var selectedIds = function () { return rowBoxes().filter(function (b) { return b.checked; }).map(function (b) { return b.value; }); };
        var syncBulk = function () {
            var ids = selectedIds();
            if (bulkBar) {
                bulkBar.hidden = !ids.length;
                var count = $('[data-rem-bulk-count]', bulkBar);
                if (count) { count.textContent = String(ids.length); }
            }
            if (selectAll) {
                selectAll.checked = ids.length > 0 && ids.length === rowBoxes().length;
                selectAll.indeterminate = ids.length > 0 && ids.length < rowBoxes().length;
            }
        };
        table.addEventListener('change', function (e) { if (e.target.matches('[data-rem-select]')) { syncBulk(); } });
        if (selectAll) {
            selectAll.addEventListener('change', function () { rowBoxes().forEach(function (b) { b.checked = selectAll.checked; }); syncBulk(); });
        }
        syncBulk();

        document.addEventListener('click', function (e) {
            var opener = e.target.closest ? e.target.closest('[data-rem-open]') : null;
            if (!opener) { return; }
            var dialog = document.getElementById('rem-dialog-' + opener.getAttribute('data-rem-open'));
            if (!dialog) { return; }
            var ids = opener.hasAttribute('data-rem-ids') ? opener.getAttribute('data-rem-ids') : selectedIds().join(',');
            if (!ids) { return; }
            var input = $('input[name="ids"]', dialog);
            if (input) { input.value = ids; }
            var count = $('[data-rem-dialog-count]', dialog);
            if (count) { count.textContent = String(ids.split(',').length); }
            dialog.showModal();
        });
    }

    /* ---------------- dialogs and detail page ---------------- */

    document.addEventListener('click', function (e) {
        var close = e.target.closest ? e.target.closest('[data-rem-dialog-close]') : null;
        if (close) { close.closest('dialog').close(); return; }
        var open = e.target.closest ? e.target.closest('[data-rem-dialog]') : null;
        if (open) {
            var dialog = document.getElementById(open.getAttribute('data-rem-dialog'));
            if (dialog) { dialog.showModal(); }
            return;
        }
        var copy = e.target.closest ? e.target.closest('[data-rem-copy]') : null;
        if (copy) {
            var source = document.getElementById(copy.getAttribute('data-rem-copy'));
            if (source && navigator.clipboard) {
                navigator.clipboard.writeText(source.value || source.textContent).then(function () {
                    if (DDPro.toast) { DDPro.toast(copy.getAttribute('data-rem-copied') || 'Copied', 'success'); }
                });
            }
        }
    });

    document.addEventListener('submit', function (e) {
        $all('[data-rem-multi-target]', e.target).forEach(function (hidden) {
            var name = hidden.getAttribute('data-rem-multi-target');
            hidden.value = $all('[data-rem-multi="' + name + '"]', e.target).filter(function (b) { return b.checked; }).map(function (b) { return b.value; }).join(',');
            if (!hidden.value) { hidden.disabled = true; }
        });
    });

    document.addEventListener('change', function (e) {
        if (e.target.matches && e.target.matches('[data-rem-status-select]')) {
            var form = e.target.form;
            var reason = form && $('[data-rem-reason]', form);
            if (reason) { reason.hidden = e.target.value !== 'blocked'; }
        }
    });

    /* ---------------- merge, handback, and move finding ---------------- */

    function actionUrl(dialog, attr, fallback) {
        if (dialog && dialog.getAttribute(attr)) {
            return dialog.getAttribute(attr);
        }
        var sample = document.querySelector('a[href*="/remediation-center/"], form[action*="/remediation-center/"]');
        var prefix = '';
        if (sample) {
            var href = sample.getAttribute('href') || sample.getAttribute('action') || '';
            var idx = href.indexOf('/remediation-center/');
            if (idx > 0) { prefix = href.slice(0, idx); }
        }
        return prefix + fallback;
    }

    function loadCandidates(url, listEl, renderItem, search) {
        // Each search on this list gets an increasing number; a response older than the latest is dropped,
        // so a slow earlier search never overwrites a later one (and reopening the dialog supersedes both).
        var seq = (listEl._remCandidatesSeq || 0) + 1;
        listEl._remCandidatesSeq = seq;
        listEl.textContent = '';
        var loading = el('div', { 'class': 'text-sm text-text-muted p-2' }, 'Loading actions...');
        listEl.appendChild(loading);
        var targetUrl = url;
        if (search) {
            targetUrl += (targetUrl.indexOf('?') === -1 ? '?' : '&') + 'search=' + encodeURIComponent(search);
        }
        var fetcher = DDPro.fetchJSON || function (u) { return fetch(u, { headers: { 'Accept': 'application/json' } }).then(function (r) { return r.json(); }); };
        return fetcher(targetUrl).then(function (data) {
            if (listEl._remCandidatesSeq !== seq) { return; }
            listEl.textContent = '';
            var items = (data && data.results) || [];
            if (!items.length) {
                var emptyMsg = search ? 'No matching actions found.' : 'No other open actions on this asset.';
                listEl.appendChild(el('div', { 'class': 'text-sm text-text-muted p-2' }, emptyMsg));
                return;
            }
            items.forEach(function (c) {
                var node = renderItem(c);
                listEl.appendChild(node);
            });
        }).catch(function () {
            if (listEl._remCandidatesSeq !== seq) { return; }
            listEl.textContent = '';
            listEl.appendChild(el('div', { 'class': 'text-sm text-danger p-2' }, 'Failed to load actions.'));
        });
    }

    document.addEventListener('click', function (e) {
        var mergeBtn = e.target.closest ? e.target.closest('[data-rem-merge]') : null;
        if (mergeBtn) {
            var actionId = mergeBtn.getAttribute('data-rem-merge');
            var dialog = document.getElementById('rem-dialog-merge');
            if (!dialog) { return; }
            var form = $('[data-rem-merge-form]', dialog);
            var mergeUrlTmpl = actionUrl(dialog, 'data-rem-merge-url', '/remediation-center/actions/0/merge/');
            if (form) { form.action = mergeUrlTmpl.replace('/0/', '/' + encodeURIComponent(actionId) + '/'); }
            var idsInput = $('[data-rem-merge-ids]', dialog);
            if (idsInput) { idsInput.value = ''; }
            var selectedIds = {};
            var submitBtn = $('[data-rem-merge-submit]', dialog);
            if (submitBtn) { submitBtn.disabled = true; }
            var searchInput = $('[data-rem-merge-search]', dialog);
            if (searchInput) { searchInput.value = ''; }
            var listEl = $('[data-rem-merge-list]', dialog);
            var candUrlTmpl = actionUrl(dialog, 'data-rem-candidates-url', '/remediation-center/actions/0/merge-candidates/');
            var candUrl = candUrlTmpl.replace('/0/', '/' + encodeURIComponent(actionId) + '/');
            function renderMergeItem(c) {
                var label = el('label', { 'class': 'flex items-center gap-2 p-2 rounded hover:bg-bg cursor-pointer text-sm border-b border-border last:border-b-0' });
                var chk = el('input', { 'type': 'checkbox', 'class': 'dd-checkbox', 'value': String(c.id), 'data-rem-merge-item': '' });
                if (selectedIds[String(c.id)]) { chk.checked = true; }
                chk.addEventListener('change', function () {
                    if (chk.checked) {
                        selectedIds[String(c.id)] = true;
                    } else {
                        delete selectedIds[String(c.id)];
                    }
                    var ids = Object.keys(selectedIds);
                    if (idsInput) { idsInput.value = ids.join(','); }
                    if (submitBtn) { submitBtn.disabled = !ids.length; }
                });
                var textWrap = el('div', { 'class': 'min-w-0 flex-1' });
                var titleEl = el('div', { 'class': 'font-semibold text-text truncate' }, c.title);
                var subtitle = c.scope_label + ' · ' + c.open_findings + ' open findings' + (c.due_date ? ' · Due ' + c.due_date : '');
                var subEl = el('div', { 'class': 'text-xs text-text-muted truncate' }, subtitle);
                textWrap.appendChild(titleEl);
                textWrap.appendChild(subEl);
                label.appendChild(chk);
                label.appendChild(textWrap);
                return label;
            }
            if (listEl) {
                loadCandidates(candUrl, listEl, renderMergeItem, '');
            }
            if (searchInput && listEl) {
                var debounceTimer = null;
                searchInput.oninput = function () {
                    clearTimeout(debounceTimer);
                    debounceTimer = setTimeout(function () {
                        var q = searchInput.value.trim();
                        loadCandidates(candUrl, listEl, renderMergeItem, q);
                    }, 250);
                };
            }
            dialog.showModal();
            return;
        }

        var handbackBtn = e.target.closest ? e.target.closest('[data-rem-handback]') : null;
        if (handbackBtn) {
            var hbActionId = handbackBtn.getAttribute('data-rem-handback');
            var hbDialog = document.getElementById('rem-dialog-handback');
            if (!hbDialog) { return; }
            var hbForm = $('[data-rem-handback-form]', hbDialog);
            var hbUrlTmpl = actionUrl(hbDialog, 'data-rem-handback-url', '/remediation-center/actions/0/handback/');
            if (hbForm) { hbForm.action = hbUrlTmpl.replace('/0/', '/' + encodeURIComponent(hbActionId) + '/'); }
            hbDialog.showModal();
            return;
        }

        var moveBtn = e.target.closest ? e.target.closest('[data-rem-move-finding]') : null;
        if (moveBtn) {
            var findingId = moveBtn.getAttribute('data-rem-move-finding');
            var mvActionId = moveBtn.getAttribute('data-rem-action-id');
            var mvDialog = document.getElementById('rem-dialog-move-finding');
            if (!mvDialog) { return; }
            var mvForm = $('[data-rem-move-form]', mvDialog);
            var mvMoveUrlTmpl = actionUrl(mvDialog, 'data-rem-move-url', '/remediation-center/actions/0/findings/0/move/');
            if (mvForm) {
                mvForm.action = mvMoveUrlTmpl.replace('/actions/0/', '/actions/' + encodeURIComponent(mvActionId) + '/')
                                             .replace('/findings/0/', '/findings/' + encodeURIComponent(findingId) + '/');
            }
            var targetInput = $('[data-rem-move-target]', mvDialog);
            if (targetInput) { targetInput.value = ''; }
            var mvSubmitBtn = $('[data-rem-move-submit]', mvDialog);
            if (mvSubmitBtn) { mvSubmitBtn.disabled = true; }
            var mvSearchInput = $('[data-rem-move-search]', mvDialog);
            if (mvSearchInput) { mvSearchInput.value = ''; }
            var mvListEl = $('[data-rem-move-list]', mvDialog);
            var mvCandUrlTmpl = actionUrl(mvDialog, 'data-rem-candidates-url', '/remediation-center/actions/0/merge-candidates/');
            var mvCandUrl = mvCandUrlTmpl.replace('/0/', '/' + encodeURIComponent(mvActionId) + '/');
            function renderMoveItem(c) {
                var label = el('label', { 'class': 'flex items-center gap-2 p-2 rounded hover:bg-bg cursor-pointer text-sm border-b border-border last:border-b-0' });
                var radio = el('input', { 'type': 'radio', 'name': 'move_target_choice', 'class': 'dd-radio', 'value': String(c.id), 'data-rem-move-item': '' });
                if (targetInput && targetInput.value === String(c.id)) { radio.checked = true; }
                radio.addEventListener('change', function () {
                    if (radio.checked) {
                        if (targetInput) { targetInput.value = radio.value; }
                        if (mvSubmitBtn) { mvSubmitBtn.disabled = false; }
                    }
                });
                var textWrap = el('div', { 'class': 'min-w-0 flex-1' });
                var titleEl = el('div', { 'class': 'font-semibold text-text truncate' }, c.title);
                var subtitle = c.scope_label + ' · ' + c.open_findings + ' open findings' + (c.due_date ? ' · Due ' + c.due_date : '');
                var subEl = el('div', { 'class': 'text-xs text-text-muted truncate' }, subtitle);
                textWrap.appendChild(titleEl);
                textWrap.appendChild(subEl);
                label.appendChild(radio);
                label.appendChild(textWrap);
                return label;
            }
            if (mvListEl) {
                loadCandidates(mvCandUrl, mvListEl, renderMoveItem, '');
            }
            if (mvSearchInput && mvListEl) {
                var mvDebounceTimer = null;
                mvSearchInput.oninput = function () {
                    clearTimeout(mvDebounceTimer);
                    mvDebounceTimer = setTimeout(function () {
                        var q = mvSearchInput.value.trim();
                        loadCandidates(mvCandUrl, mvListEl, renderMoveItem, q);
                    }, 250);
                };
            }
            mvDialog.showModal();
            return;
        }
    });
})();
