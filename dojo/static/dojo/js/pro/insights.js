/*
 * Insights pages (Executive, Priority, Program, Remediation, Tool).
 *
 * Every card is a <section data-ins-card data-renderer="<name>" data-src="<JSON URL>">. The script
 * fetches the card's endpoint once (cards sharing an endpoint share the request), hands the payload's
 * `data` to RENDERERS[name], and draws it with Chart.js through DDPro.chart (theme-aware, rebuilt on
 * theme change) or as DOM (treemaps, tables). Each card's menu offers Force Refresh, Expand Plot,
 * Download Plot as PNG and View as Table. All text from the server is set with textContent.
 *
 * Also here: the filter bar (multiselects, tag chips, date clear), Export as PDF (window.print()).
 */
(function () {
    'use strict';

    var DDPro = window.DDPro;
    if (!DDPro) { return; }

    var I18N = {};
    try { I18N = JSON.parse((document.getElementById('ins-i18n') || {}).textContent || '{}') || {}; } catch (e) { I18N = {}; }
    function t(key, fallback) { return I18N[key] || fallback; }

    var cache = {};
    function load(url, force) {
        if (force || !cache[url]) { cache[url] = DDPro.fetchJSON(url); }
        return cache[url];
    }

    /* ---------------- colours ---------------- */

    var probe = document.createElement('canvas').getContext('2d');
    function rgba(color, alpha) {
        probe.fillStyle = '#000';
        probe.fillStyle = color || '#888';
        var c = probe.fillStyle;
        if (c.charAt(0) === '#') {
            var n = parseInt(c.slice(1), 16);
            return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
        }
        var m = c.match(/rgba?\(([^)]+)\)/);
        if (m) { var p = m[1].split(','); return 'rgba(' + p[0] + ',' + p[1] + ',' + p[2] + ',' + alpha + ')'; }
        return c;
    }
    function v(name) { return DDPro.token(name); }
    // Text colour that stays readable on a tile of the given colour.
    function inkOn(color) {
        var m = rgba(color, 1).match(/rgba\((\d+),(\d+),(\d+)/);
        if (!m) { return '#fff'; }
        var lum = (0.299 * m[1] + 0.587 * m[2] + 0.114 * m[3]) / 255;
        return lum > 0.6 ? '#1f2937' : '#fff';
    }
    function palette(tk) {
        var cat = [];
        for (var i = 1; i <= 10; i++) { cat.push(v('--ins-cat-' + i)); }
        return {
            sev: [tk.sev.critical, tk.sev.high, tk.sev.medium, tk.sev.low, tk.sev.info],
            risk: [tk.risk.urgent, tk.risk.needsAction, tk.risk.medium, tk.risk.low],
            cyan: v('--ins-cyan'), pink: v('--ins-pink'),
            active: v('--ins-active'), mitigated: v('--ins-mitigated'), accepted: v('--ins-accepted'),
            within: v('--ins-within'), outside: v('--ins-outside'), nosla: v('--ins-nosla'),
            noise: [v('--ins-noise-act'), v('--ins-noise-dup'), v('--ins-noise-fp'), v('--ins-noise-ria')],
            hours: v('--ins-hours'),
            cat: cat
        };
    }

    var SEV = [['c', 'Critical'], ['h', 'High'], ['m', 'Medium'], ['l', 'Low'], ['i', 'Info']];
    var RISK = [['ur', 'Urgent'], ['nr', 'Needs Action'], ['mr', 'Medium'], ['lr', 'Low']];
    var PRISK = [['u', 'Urgent'], ['na', 'Needs Action'], ['m', 'Medium'], ['l', 'Low']];
    var RISK_NAMES = ['Urgent', 'Needs Action', 'Medium', 'Low'];
    var SEV_NAMES = ['Critical', 'High', 'Medium', 'Low', 'Info'];

    /* ---------------- formatting ---------------- */

    function num(n, digits) { return DDPro.fmt.number(n, { digits: digits || 0 }); }
    function compact(n) {
        if (n === null || n === undefined) { return '—'; }
        if (Math.abs(n) >= 1000) { return (Math.round(n / 10) / 100) + 'k'; }
        return String(n);
    }
    function dayLabel(n) { return num(n, 2) + ' ' + t('days', 'days'); }
    function currency() {
        var el = document.querySelector('[data-ins-currency]');
        return el ? el.getAttribute('data-ins-currency') : '$';
    }

    /* ---------------- chart building blocks ---------------- */

    function lineDataset(label, data, color, opts) {
        var ds = {
            label: label, data: data, borderColor: color, backgroundColor: rgba(color, 0.16), fill: true,
            tension: 0.4, cubicInterpolationMode: 'monotone', borderWidth: 2,
            pointRadius: data.length === 1 ? 3 : 0, pointHoverRadius: 4,
            pointBackgroundColor: color
        };
        return Object.assign(ds, opts || {});
    }
    function markers(color) { return { fill: false, pointRadius: 3, pointHoverRadius: 5, tension: 0.35, backgroundColor: color }; }

    function timeChart(rows, datasets, extra) {
        extra = extra || {};
        var cfg = {
            type: 'line',
            data: { labels: rows.map(function (r) { return r.d; }), datasets: datasets },
            options: {
                responsive: true, maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                plugins: { legend: { position: 'top', align: 'center' } },
                scales: {
                    x: { grid: { display: false } },
                    y: { beginAtZero: true, ticks: { precision: 0, maxTicksLimit: 7 } }
                }
            }
        };
        if (extra.y) { cfg.options.scales.y = Object.assign(cfg.options.scales.y, extra.y); }
        if (extra.tooltip) { cfg.options.plugins.tooltip = extra.tooltip; }
        if (extra.legend === false) { cfg.options.plugins.legend = { display: false }; }
        if (extra.plugins) { cfg.plugins = extra.plugins; }
        return cfg;
    }

    // Value labels above bars (Pro: 2 decimals).
    var valueLabels = {
        id: 'insValueLabels',
        afterDatasetsDraw: function (chart, args, opts) {
            var ctx = chart.ctx;
            var fmt = (opts && opts.format) || function (x) { return num(x, 2); };
            ctx.save();
            ctx.font = '600 11px ' + (DDPro.tokens().fontSans);
            ctx.fillStyle = DDPro.tokens().text;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'bottom';
            chart.data.datasets.forEach(function (ds, i) {
                chart.getDatasetMeta(i).data.forEach(function (bar, j) {
                    var value = ds.data[j];
                    if (value === null || value === undefined) { return; }
                    ctx.fillText(fmt(value), bar.x, bar.y - 4);
                });
            });
            ctx.restore();
        }
    };

    // Doughnut centre text ("Total: 1.33k").
    var centreText = {
        id: 'insCentreText',
        afterDraw: function (chart, args, opts) {
            if (!opts || !opts.text) { return; }
            var meta = chart.getDatasetMeta(0);
            if (!meta || !meta.data.length) { return; }
            var arc = meta.data[0];
            var tk = DDPro.tokens();
            var ctx = chart.ctx;
            ctx.save();
            ctx.font = '600 15px ' + tk.fontSans;
            ctx.fillStyle = tk.text;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(opts.text, arc.x, arc.y);
            ctx.restore();
        }
    };

    function barChart(labels, values, colors, opts) {
        opts = opts || {};
        return {
            type: 'bar',
            data: { labels: labels, datasets: [{ label: opts.label || '', data: values, backgroundColor: colors, borderRadius: 4, maxBarThickness: 64 }] },
            options: {
                responsive: true, maintainAspectRatio: false,
                layout: { padding: { top: 22 } },
                plugins: { legend: { display: false }, tooltip: opts.tooltip || {}, insValueLabels: { format: opts.format } },
                scales: {
                    x: { grid: { display: false }, title: opts.xTitle ? { display: true, text: opts.xTitle } : undefined },
                    y: { beginAtZero: true, ticks: Object.assign({ maxTicksLimit: 7 }, opts.yTicks || {}), title: opts.yTitle ? { display: true, text: opts.yTitle } : undefined }
                }
            },
            plugins: opts.noLabels ? [] : [valueLabels]
        };
    }

    function series(rows, key) { return rows.map(function (r) { return r[key]; }); }
    function sum(rows, key) { return rows.reduce(function (acc, r) { return acc + (r[key] || 0); }, 0); }
    function isEmptyRows(rows, keys) {
        if (!rows || !rows.length) { return true; }
        return !rows.some(function (r) { return keys.some(function (k) { return r[k]; }); });
    }

    /* ---------------- risk bands (Average Risk Over Time) ---------------- */

    function bandsOf(card) {
        try { return JSON.parse(card.getAttribute('data-bands') || '[10,47,66,100]'); } catch (e) { return [10, 47, 66, 100]; }
    }
    function bandFor(score, bands) {
        if (score <= bands[0]) { return 3; }
        if (score <= bands[1]) { return 2; }
        if (score <= bands[2]) { return 1; }
        return 0;
    }
    function bandGuides(bands) {
        return {
            id: 'insBandGuides',
            beforeDatasetsDraw: function (chart) {
                var y = chart.scales.y, area = chart.chartArea, ctx = chart.ctx, tk = DDPro.tokens();
                var guides = [[0, 'Low'], [bands[0], 'Medium'], [bands[1], 'Needs Action'], [bands[2], 'Urgent']];
                ctx.save();
                ctx.font = '11px ' + tk.fontSans;
                ctx.fillStyle = tk.faint;
                ctx.strokeStyle = tk.line2;
                ctx.setLineDash([4, 4]);
                ctx.textAlign = 'right';
                ctx.textBaseline = 'middle';
                guides.forEach(function (g) {
                    var py = y.getPixelForValue(g[0]);
                    ctx.beginPath();
                    ctx.moveTo(area.left, py);
                    ctx.lineTo(area.right, py);
                    ctx.stroke();
                    ctx.fillText(g[1], area.left - 6, py);
                });
                ctx.restore();
            }
        };
    }

    /* ---------------- treemap (squarified, DOM + canvas for PNG) ---------------- */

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
        var groups = squarify(items, { x: 0, y: 0, w: width, h: height });
        var tiles = [];
        groups.forEach(function (g) {
            var inner = { x: g.x + 2, y: g.y + GROUP_HEAD, w: g.w - 4, h: g.h - GROUP_HEAD - 2 };
            squarify(g.item.children, inner).forEach(function (tile) { tile.group = g.item; tiles.push(tile); });
        });
        return { tiles: tiles, groups: groups };
    }

    function treemapColor(pal, index) { return pal.cat[index % pal.cat.length]; }

    function drawTreemapDom(container, items, nested) {
        container.textContent = '';
        var box = document.createElement('div');
        box.className = 'dd-ins-treemap';
        container.appendChild(box);
        var pal = palette(DDPro.tokens());
        var layout = treemapLayout(box.clientWidth, box.clientHeight, items, nested);
        var colorIndex = {};
        var next = 0;
        function colorFor(key) { if (!(key in colorIndex)) { colorIndex[key] = next++; } return treemapColor(pal, colorIndex[key]); }
        layout.groups.forEach(function (g) {
            var el = document.createElement('div');
            el.className = 'dd-ins-treemap__group';
            place(el, g);
            var label = document.createElement('div');
            label.className = 'dd-ins-treemap__group-label';
            label.textContent = g.item.label;
            label.title = g.item.label;
            el.appendChild(label);
            box.appendChild(el);
        });
        layout.tiles.forEach(function (tile) {
            var it = tile.item;
            var el = document.createElement(it.href ? 'a' : 'div');
            el.className = 'dd-ins-treemap__tile';
            if (it.href) { el.href = it.href; }
            place(el, tile);
            var fill = colorFor(nested ? tile.group.label : it.label);
            el.style.background = fill;
            el.style.color = inkOn(fill);
            el.style.textShadow = 'none';
            el.title = it.title;
            if (tile.w > 48 && tile.h > 22) { el.textContent = it.title; }
            box.appendChild(el);
        });
        container._insTreemap = { layout: layout, colorFor: colorFor };
    }
    function place(el, r) {
        el.style.left = r.x + 'px'; el.style.top = r.y + 'px';
        el.style.width = Math.max(0, r.w) + 'px'; el.style.height = Math.max(0, r.h) + 'px';
    }

    function treemapCanvas(container) {
        var state = container._insTreemap;
        if (!state) { return null; }
        var tk = DDPro.tokens();
        var w = container.clientWidth, h = container.clientHeight, ratio = window.devicePixelRatio || 1;
        var canvas = document.createElement('canvas');
        canvas.width = w * ratio; canvas.height = h * ratio;
        var ctx = canvas.getContext('2d');
        ctx.scale(ratio, ratio);
        ctx.fillStyle = tk.panel; ctx.fillRect(0, 0, w, h);
        ctx.font = '12px ' + tk.fontSans;
        state.layout.groups.forEach(function (g) {
            ctx.fillStyle = tk.elev; ctx.fillRect(g.x, g.y, g.w, 22);
            ctx.fillStyle = tk.text; ctx.fillText(g.item.label, g.x + 6, g.y + 15, g.w - 12);
        });
        state.layout.tiles.forEach(function (tile) {
            var fill = state.colorFor(tile.group ? tile.group.label : tile.item.label);
            ctx.fillStyle = fill;
            ctx.fillRect(tile.x + 1, tile.y + 1, tile.w - 2, tile.h - 2);
            if (tile.w > 48 && tile.h > 22) { ctx.fillStyle = inkOn(fill); ctx.fillText(tile.item.title, tile.x + 6, tile.y + 16, tile.w - 12); }
        });
        return canvas;
    }

    /* ---------------- radar with per-axis maxima (as ECharts' indicators) ---------------- */

    function radarConfig(rows, nameKey, axes, pal) {
        var max = axes.map(function (a) { return Math.max(1, Math.max.apply(null, rows.map(function (r) { return r[a[0]] || 0; }))); });
        return {
            type: 'radar',
            data: {
                labels: axes.map(function (a) { return a[1]; }),
                datasets: rows.map(function (r, i) {
                    var color = pal.cat[i % pal.cat.length];
                    return {
                        label: r[nameKey], raw: axes.map(function (a) { return r[a[0]] || 0; }),
                        data: axes.map(function (a, j) { return 100 * (r[a[0]] || 0) / max[j]; }),
                        borderColor: color, backgroundColor: rgba(color, 0.12), pointBackgroundColor: color, borderWidth: 2, pointRadius: 2
                    };
                })
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'top' },
                    tooltip: { callbacks: { label: function (ctx) { return ctx.dataset.label + ': ' + num(ctx.dataset.raw[ctx.dataIndex]); } } }
                },
                scales: { r: { beginAtZero: true, max: 100, ticks: { display: false }, pointLabels: { font: { size: 12 } } } }
            }
        };
    }

    /* ---------------- DOM tables ---------------- */

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = text; }
        return node;
    }
    function link(href, text) {
        if (!href) { return document.createTextNode(text); }
        var a = el('a', null, text);
        a.href = href;
        return a;
    }
    function tableEl(columns, rows, opts) {
        opts = opts || {};
        var wrap = el('div', 'dd-table-wrap dd-ins-table-scroll');
        var table = el('table', 'dd-table');
        var thead = el('thead'), tr = el('tr');
        columns.forEach(function (c) { var th = el('th', c.num ? 'num' : null, c.label); th.scope = 'col'; tr.appendChild(th); });
        thead.appendChild(tr); table.appendChild(thead);
        var tbody = el('tbody');
        rows.forEach(function (row) {
            var r = el('tr');
            columns.forEach(function (c) {
                var td = el('td', c.num ? 'num' : null);
                var value = row[c.key];
                if (c.render) { td.appendChild(c.render(row)); }
                else if (value === null || value === undefined) { var u = el('span', 'dd-unavailable'); u.title = t('riskOff', 'Risk scoring is not configured'); td.appendChild(u); }
                else { td.textContent = c.format ? c.format(value) : String(value); }
                if (c.key === 'd') { td.style.whiteSpace = 'nowrap'; }
                r.appendChild(td);
            });
            tbody.appendChild(r);
        });
        table.appendChild(tbody);
        if (opts.footer) {
            var tfoot = el('tfoot'), fr = el('tr');
            columns.forEach(function (c, i) {
                var td = el('td', c.num ? 'num' : null);
                var value = opts.footer[c.key];
                td.textContent = i === 0 ? t('totals', 'Finding Totals') : (value === null || value === undefined ? (c.num ? '—' : '') : num(value));
                fr.appendChild(td);
            });
            tfoot.appendChild(fr); table.appendChild(tfoot);
        }
        wrap.appendChild(table);
        return wrap;
    }

    /* ---------------- renderers ---------------- */

    function cols(pairs) { return pairs.map(function (p) { return { key: p[0], label: p[1], num: p[0] !== 'd' && p[2] !== false }; }); }
    var DATE = ['d', 'Date', false];

    function timeRenderer(keys, build, opts) {
        opts = opts || {};
        return {
            columns: function () { return cols([DATE].concat(keys)); },
            empty: function (rows) { return isEmptyRows(rows, keys.map(function (k) { return k[0]; })); },
            chart: build
        };
    }

    var RENDERERS = {
        status: timeRenderer([['a', 'Active'], ['m', 'Mitigated'], ['r', 'Risk Accepted']], function (rows, tk, pal) {
            return timeChart(rows, [
                lineDataset('Active', series(rows, 'a'), pal.active),
                lineDataset('Mitigated', series(rows, 'm'), pal.mitigated),
                lineDataset('Risk Accepted', series(rows, 'r'), pal.accepted)
            ]);
        }),
        severity_lines: timeRenderer(SEV, function (rows, tk, pal) {
            return timeChart(rows, SEV.map(function (s, i) { return lineDataset(s[1], series(rows, s[0]), pal.sev[i]); }));
        }),
        risk_lines: timeRenderer(RISK, function (rows, tk, pal) {
            return timeChart(rows, RISK.map(function (s, i) { return lineDataset(s[1], series(rows, s[0]), pal.risk[i]); }));
        }),
        risk_exceptions_sev: timeRenderer(SEV, function (rows, tk, pal) {
            return timeChart(rows, SEV.map(function (s, i) { return lineDataset(s[1], series(rows, s[0]), pal.sev[i], markers(pal.sev[i])); }));
        }),
        risk_exceptions_risk: timeRenderer(PRISK, function (rows, tk, pal) {
            return timeChart(rows, PRISK.map(function (s, i) { return lineDataset(s[1], series(rows, s[0]), pal.risk[i], markers(pal.risk[i])); }));
        }),
        atr: timeRenderer([['a', 'Average Time (days)']], function (rows, tk, pal) {
            return timeChart(rows, [lineDataset('Average Time', series(rows, 'a'), pal.pink)], {
                legend: false,
                y: { ticks: { callback: function (x) { return x + ' ' + t('days', 'days'); } } },
                tooltip: { callbacks: { label: function (ctx) { return 'Average Time ' + dayLabel(ctx.parsed.y); } } }
            });
        }),
        mitigated_sla: timeRenderer([['mws', 'Mitigated Within SLA'], ['mos', 'Mitigated Outside of SLA'], ['mns', 'Other Mitigated (SLA Not Enforced)']], function (rows, tk, pal) {
            return timeChart(rows, [
                lineDataset('Mitigated Within SLA', series(rows, 'mws'), pal.within),
                lineDataset('Mitigated Outside of SLA', series(rows, 'mos'), pal.outside),
                lineDataset('Other Mitigated (SLA Not Enforced)', series(rows, 'mns'), pal.nosla)
            ]);
        }),
        open_area: timeRenderer([['rt', 'Open Findings']], function (rows, tk, pal) {
            return timeChart(rows, [lineDataset('Open Findings', series(rows, 'rt'), pal.cyan)], { legend: false });
        }),
        mit_in_sla: timeRenderer([['c', 'Urgent & Needs Action']], function (rows, tk, pal) {
            return timeChart(rows, [lineDataset('Urgent & Needs Action', series(rows, 'c'), pal.within)]);
        }),
        mit_out_sla: timeRenderer([['c', 'Urgent & Needs Action']], function (rows, tk, pal) {
            return timeChart(rows, [lineDataset('Urgent & Needs Action', series(rows, 'c'), pal.outside)]);
        }),
        avg_risk: {
            columns: function () { return cols([DATE, ['ar', 'Average Risk Score'], ['band', 'Risk', false]]); },
            tableRows: function (rows, card) {
                var bands = bandsOf(card);
                return rows.map(function (r) { return { d: r.d, ar: r.ar, band: RISK_NAMES[bandFor(r.ar, bands)] }; });
            },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal, card) {
                var bands = bandsOf(card);
                var colorOf = function (score) { return pal.risk[bandFor(score, bands)]; };
                var last = rows.length ? rows[rows.length - 1].ar : 0;
                var cfg = timeChart(rows, [lineDataset('Average Risk', series(rows, 'ar'), colorOf(last), {
                    segment: { borderColor: function (ctx) { return colorOf(ctx.p1.parsed.y); } },
                    backgroundColor: rgba(colorOf(last), 0.14),
                    pointBackgroundColor: rows.map(function (r) { return colorOf(r.ar); })
                })], {
                    legend: false,
                    y: { min: 0, max: 100, ticks: { display: false }, grid: { display: false } },
                    tooltip: { callbacks: {
                        title: function (items) { return 'Average Risk on ' + items[0].label; },
                        label: function (ctx) { return RISK_NAMES[bandFor(ctx.parsed.y, bands)]; }
                    } },
                    plugins: [bandGuides(bands)]
                });
                cfg.options.layout = { padding: { left: 80 } };
                return cfg;
            }
        },
        spark: {
            columns: function () { return cols([DATE, ['t', 'Total']]); },
            empty: function () { return false; },
            spark: true,
            chart: function (rows, tk, pal) {
                var cfg = timeChart(rows, [lineDataset('Total', series(rows, 't'), pal.cyan, { pointRadius: rows.length === 1 ? 3 : 0 })], { legend: false });
                cfg.options.scales = { x: { display: false }, y: { display: false, beginAtZero: true } };
                cfg.options.layout = { padding: 2 };
                return cfg;
            }
        },
        age_severity: {
            columns: function () { return [{ key: 'severity', label: 'Severity' }, { key: 'avg', label: 'Average Age (days)', num: true, format: function (x) { return num(x, 2); } }]; },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) {
                return barChart(series(rows, 'severity'), series(rows, 'avg'), rows.map(function (r) { return pal.sev[SEV_NAMES.indexOf(r.severity)]; }), {
                    label: 'Average Age', yTicks: { callback: function (x) { return x + ' ' + t('days', 'days'); } },
                    tooltip: { callbacks: { label: function (ctx) { return dayLabel(ctx.parsed.y); } } }
                });
            }
        },
        age_risk: {
            columns: function () { return [{ key: 'risk', label: 'Risk' }, { key: 'avg', label: 'Average Age (days)', num: true, format: function (x) { return num(x, 2); } }]; },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) {
                return barChart(series(rows, 'risk'), series(rows, 'avg'), rows.map(function (r) { return pal.risk[RISK_NAMES.indexOf(r.risk)]; }), {
                    label: 'Average Age', yTicks: { callback: function (x) { return x + ' ' + t('days', 'days'); } },
                    tooltip: { callbacks: { label: function (ctx) { return dayLabel(ctx.parsed.y); } } }
                });
            }
        },
        age_risk_polar: {
            columns: function () { return [{ key: 'r', label: 'Risk' }, { key: 'age', label: 'Average Age (days)', num: true, format: function (x) { return num(x, 2); } }]; },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) {
                return {
                    type: 'polarArea',
                    data: { labels: series(rows, 'r'), datasets: [{ data: series(rows, 'age'), backgroundColor: rows.map(function (r) { return rgba(pal.risk[RISK_NAMES.indexOf(r.r)], 0.75); }), borderColor: tk.panel, borderWidth: 2 }] },
                    options: {
                        responsive: true, maintainAspectRatio: false,
                        plugins: { legend: { position: 'top' }, tooltip: { callbacks: { label: function (ctx) { return ctx.label + ': ' + num(ctx.parsed.r, 0) + ' ' + t('days', 'days'); } } } },
                        scales: { r: { beginAtZero: true, ticks: { backdropColor: 'transparent', callback: function (x) { return x + ' ' + t('days', 'days'); } }, title: { display: true, text: 'Average Age' } } }
                    }
                };
            }
        },
        epss: {
            columns: function () { return [{ key: 'dtt', label: 'Tool' }, { key: 'avg', label: 'Average EPSS', num: true, format: function (x) { return DDPro.fmt.pct(x, 2, { ratio: true }); } }, { key: 't', label: 'Findings', num: true }]; },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) {
                return barChart(series(rows, 'dtt'), series(rows, 'avg'), pal.cyan, {
                    label: 'Average EPSS',
                    format: function (x) { return DDPro.fmt.pct(x, 2, { ratio: true }); },
                    yTicks: { callback: function (x) { return DDPro.fmt.pct(x, 0, { ratio: true }); } },
                    tooltip: { callbacks: { label: function (ctx) { return DDPro.fmt.pct(ctx.parsed.y, 2, { ratio: true }) + ' (' + num(rows[ctx.dataIndex].t) + ' findings)'; } } }
                });
            }
        },
        priority_hist: {
            unwrap: function (data) { return data.bands || []; },
            columns: function () { return [{ key: 'band', label: 'Finding Priority (up to)' }, { key: 't', label: 'Number of Findings', num: true }]; },
            empty: function (rows) { return !rows.some(function (r) { return r.t; }); },
            chart: function (rows, tk, pal) {
                return barChart(series(rows, 'band'), series(rows, 't'), pal.cyan, {
                    label: 'Findings', xTitle: 'Finding Priority', yTitle: 'Number of Findings', noLabels: true,
                    yTicks: { precision: 0 }
                });
            }
        },
        risk_donut: donutRenderer('risk', 't', function (pal) { return pal.risk; }, 'Risk'),
        noise_donut: donutRenderer('category', 't', function (pal) { return pal.noise; }, 'Category'),
        noise_combo: {
            columns: function () { return cols([DATE, ['act', 'Actionable Finding'], ['dup', 'Duplicate'], ['fp', 'False Positive'], ['ria', 'Reimport Automation'], ['s', 'Hours Saved (estimated)']]); },
            empty: function (rows) { return isEmptyRows(rows, ['act', 'dup', 'fp', 'ria']); },
            chart: function (rows, tk, pal) {
                var names = [['act', 'Actionable Finding'], ['dup', 'Duplicate'], ['fp', 'False Positive'], ['ria', 'Reimport Automation']];
                var datasets = names.map(function (n, i) {
                    return { type: 'bar', label: n[1], data: series(rows, n[0]), backgroundColor: pal.noise[i], stack: 'noise', yAxisID: 'y', order: 2, maxBarThickness: 48 };
                });
                datasets.push({ type: 'line', label: 'Hours Saved', data: series(rows, 's'), borderColor: pal.hours, backgroundColor: pal.hours, tension: 0.4, cubicInterpolationMode: 'monotone', yAxisID: 'y1', order: 1, pointRadius: 2, borderWidth: 2 });
                return {
                    type: 'bar',
                    data: { labels: series(rows, 'd'), datasets: datasets },
                    options: {
                        responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
                        plugins: { legend: { position: 'top' } },
                        scales: {
                            x: { stacked: true, grid: { display: false } },
                            y: { stacked: true, beginAtZero: true, title: { display: true, text: 'Findings' }, ticks: { precision: 0 } },
                            y1: { position: 'right', beginAtZero: true, grid: { display: false }, title: { display: true, text: 'Hours Saved' } }
                        }
                    }
                };
            }
        },
        cost_area: {
            columns: function () { return cols([DATE, ['dup', 'Duplicate'], ['fp', 'False Positive'], ['ria', 'Reimport Automation']]); },
            empty: function (rows) { return isEmptyRows(rows, ['dup', 'fp', 'ria']); },
            chart: function (rows, tk, pal) {
                var cur = currency();
                var names = [['dup', 'Duplicate', 1], ['fp', 'False Positive', 2], ['ria', 'Reimport Automation', 3]];
                var cfg = timeChart(rows, names.map(function (n, i) {
                    return lineDataset(n[1], series(rows, n[0]), pal.noise[n[2]], { fill: i === 0 ? 'origin' : '-1', stack: 'cost' });
                }), {
                    y: { stacked: true, ticks: { callback: function (x) { return cur + num(x); } } },
                    tooltip: { callbacks: { label: function (ctx) { return ctx.dataset.label + ': ' + cur + num(ctx.parsed.y, 2); } } }
                });
                return cfg;
            }
        },
        radar_product: {
            columns: function () { return cols([['dp', 'Asset', false], ['t', 'Total'], ['c', 'Critical'], ['h', 'High'], ['m', 'Medium'], ['l', 'Low']]); },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) { return radarConfig(rows, 'dp', [['t', 'Total'], ['c', 'Critical'], ['h', 'High'], ['m', 'Medium'], ['l', 'Low']], pal); }
        },
        radar_tool: {
            columns: function () { return cols([['dtt', 'Tool', false], ['t', 'Total'], ['c', 'Critical'], ['h', 'High'], ['m', 'Medium'], ['l', 'Low'], ['i', 'Info']]); },
            empty: function (rows) { return !rows || !rows.length; },
            chart: function (rows, tk, pal) { return radarConfig(rows, 'dtt', [['t', 'Total'], ['c', 'Critical'], ['h', 'High'], ['m', 'Medium'], ['l', 'Low'], ['i', 'Info']], pal); }
        },
        treemap_product: {
            columns: function () { return cols([['dp', 'Asset', false], ['pm', 'Asset Manager', false], ['t', 'Findings']]); },
            empty: function (rows) { return !rows || !rows.length; },
            dom: function (container, rows) {
                var total = sum(rows, 't');
                treemapWithHeader(container, 'Total Findings: ' + num(total) + ' Findings', rows.map(function (r) {
                    var name = r.pm ? r.dp + ' (' + r.pm + ')' : r.dp;
                    return { label: r.dp, value: r.t, href: r.href, title: name + ': ' + num(r.t) + ' Findings' };
                }), false);
            }
        },
        treemap_org: {
            columns: function () { return cols([['dpt', 'Organization', false], ['dp', 'Asset', false], ['t', 'Findings']]); },
            empty: function (rows) { return !rows || !rows.length; },
            dom: function (container, rows) {
                var groups = {}, order = [];
                rows.forEach(function (r) {
                    if (!groups[r.dpt]) { groups[r.dpt] = { label: r.dpt, value: 0, children: [] }; order.push(r.dpt); }
                    groups[r.dpt].value += r.t;
                    groups[r.dpt].children.push({ label: r.dp, value: r.t, href: r.href, title: r.dp + ': ' + num(r.t) + ' Findings' });
                });
                var items = order.map(function (k) { var g = groups[k]; g.label = g.label + ': ' + num(g.value) + ' Findings'; return g; });
                treemapWithHeader(container, 'Total Findings: ' + num(sum(rows, 't')) + ' Findings', items, true);
            }
        },
        fp_treemap: {
            columns: function () { return cols([['dtt', 'Tool', false], ['t', 'False Positive Findings']]); },
            empty: function (rows) { return !rows || !rows.length; },
            dom: function (container, rows) {
                treemapWithHeader(container, 'Total False Positive Findings: ' + num(sum(rows, 't')) + ' False Positive Findings', rows.map(function (r) {
                    return { label: r.dtt, value: r.t, title: r.dtt + ': ' + num(r.t) + ' False Positive Findings' };
                }), false);
            }
        },
        risk_table_assets: riskTable('Asset', true),
        risk_table_components: riskTable('Component', false),
        tool_table: {
            columns: function () {
                return cols([['dtt', 'Test Type', false], ['d', 'Date', false], ['t', 'Total'], ['c', 'Critical Severity'], ['h', 'High Severity'], ['m', 'Medium Severity'], ['l', 'Low Severity'], ['i', 'Info Severity'], ['ur', 'Urgent Risk'], ['nr', 'Needs Action Risk'], ['mr', 'Medium Risk'], ['lr', 'Low Risk']]);
            },
            empty: function (rows) { return !rows || !rows.length; },
            dom: function (container, rows, card) { toolTable(container, rows, card); }
        }
    };

    function donutRenderer(nameKey, valueKey, colors, nameLabel) {
        return {
            columns: function () { return [{ key: nameKey, label: nameLabel }, { key: valueKey, label: 'Findings', num: true }]; },
            empty: function (rows) { return !rows || !rows.some(function (r) { return r[valueKey]; }); },
            chart: function (rows, tk, pal) {
                var total = sum(rows, valueKey);
                return {
                    type: 'doughnut',
                    data: { labels: series(rows, nameKey), datasets: [{ data: series(rows, valueKey), backgroundColor: colors(pal), borderColor: tk.panel, borderWidth: 2 }] },
                    options: {
                        responsive: true, maintainAspectRatio: false, cutout: '58%',
                        plugins: {
                            legend: { position: 'top' }, insCentreText: { text: 'Total: ' + compact(total) },
                            tooltip: { callbacks: { label: function (ctx) { return ctx.label + ': ' + num(ctx.parsed) + ' (' + DDPro.fmt.pct(total ? 100 * ctx.parsed / total : 0, 1) + ')'; } } }
                        }
                    },
                    plugins: [centreText]
                };
            }
        };
    }

    function riskTable(label, isAsset) {
        return {
            columns: function () { return [{ key: 'l', label: label }, { key: 'u', label: 'Urgent', num: true }, { key: 'na', label: 'Needs Action', num: true }]; },
            empty: function (rows) { return !rows || !rows.length; },
            dom: function (container, rows) {
                container.textContent = '';
                container.style.height = 'auto';
                container.appendChild(tableEl([
                    { key: 'l', label: label, render: function (r) { return isAsset ? link(r.href, r.l) : document.createTextNode(r.l); } },
                    { key: 'u', label: 'Urgent', num: true, render: function (r) { return link(r.u_href, num(r.u)); } },
                    { key: 'na', label: 'Needs Action', num: true, render: function (r) { return link(r.na_href, num(r.na)); } }
                ], rows));
            }
        };
    }

    function treemapWithHeader(container, header, items, nested) {
        container.textContent = '';
        var head = el('div', 'dd-ins-treemap__header', header);
        var area = el('div', 'dd-ins-plot');
        area.style.height = Math.max(160, container.clientHeight - 28) + 'px';
        container.appendChild(head);
        container.appendChild(area);
        drawTreemapDom(area, items, nested);
        container._insTreemapArea = area;
    }

    /* ---------------- Severity by Tool table ---------------- */

    function toolTable(container, rows, card) {
        container.textContent = '';
        container.style.height = 'auto';
        var columns = RENDERERS.tool_table.columns();
        var state = { q: '', page: 0, size: 10 };
        var toolbar = el('div', 'dd-ins-tool-toolbar');
        var search = el('span', 'dd-input-icon');
        search.appendChild(el('i', 'fa-solid fa-magnifying-glass'));
        var input = el('input', 'dd-input');
        input.type = 'search';
        input.placeholder = t('keyword', 'Keyword Search');
        input.setAttribute('aria-label', t('keyword', 'Keyword Search'));
        search.appendChild(input);
        toolbar.appendChild(search);
        var csv = el('a', 'dd-btn dd-btn--outlined dd-btn--sm', t('csv', 'Export as CSV'));
        csv.href = card.getAttribute('data-src') + (card.getAttribute('data-src').indexOf('?') >= 0 ? '&' : '?') + 'format=csv';
        csv.setAttribute('download', '');
        toolbar.appendChild(csv);
        var clear = el('button', 'dd-btn dd-btn--outlined dd-btn--sm', t('clear', 'Clear Filters'));
        clear.type = 'button';
        toolbar.appendChild(clear);
        container.appendChild(toolbar);
        var holder = el('div');
        container.appendChild(holder);
        var pager = el('div', 'dd-ins-pager');
        container.appendChild(pager);
        var totals = null;
        var totalsSrc = card.getAttribute('data-totals-src');
        function filtered() {
            var q = state.q.toLowerCase();
            return q ? rows.filter(function (r) { return (r.dtt || '').toLowerCase().indexOf(q) >= 0 || (r.d || '').indexOf(q) >= 0; }) : rows;
        }
        function render() {
            var list = filtered();
            var pages = Math.max(1, Math.ceil(list.length / state.size));
            state.page = Math.min(state.page, pages - 1);
            var slice = list.slice(state.page * state.size, (state.page + 1) * state.size);
            holder.textContent = '';
            var display = columns.map(function (c) { return c.key === 'd' ? Object.assign({}, c, { format: formatDate }) : c; });
            holder.appendChild(tableEl(display, slice, { footer: state.q ? null : totals }));
            pager.textContent = '';
            pager.appendChild(el('span', null, list.length ? ('Showing ' + (state.page * state.size + 1) + ' to ' + (state.page * state.size + slice.length) + ' of ' + num(list.length)) : t('noData', 'No data to display.')));
            var buttons = el('span', 'dd-ins-pager__buttons');
            [['fa-angle-left', -1], ['fa-angle-right', 1]].forEach(function (b) {
                var btn = el('button', 'dd-btn dd-btn--secondary dd-btn--sm dd-btn--icon');
                btn.type = 'button';
                btn.appendChild(el('i', 'fa-solid ' + b[0]));
                btn.setAttribute('aria-label', b[1] < 0 ? 'Previous page' : 'Next page');
                btn.disabled = b[1] < 0 ? state.page === 0 : state.page >= pages - 1;
                btn.addEventListener('click', function () { state.page += b[1]; render(); });
                buttons.appendChild(btn);
            });
            pager.appendChild(buttons);
        }
        input.addEventListener('input', function () { state.q = input.value.trim(); state.page = 0; render(); });
        clear.addEventListener('click', function () { input.value = ''; state.q = ''; state.page = 0; render(); });
        render();
        if (totalsSrc) {
            load(totalsSrc).then(function (payload) { totals = payload.data; render(); }).catch(function () { /* footer stays empty */ });
        }
    }
    function formatDate(iso) {
        var d = new Date(iso + 'T00:00:00');
        return isNaN(d) ? iso : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    }

    /* ---------------- card lifecycle ---------------- */

    function plotOf(card) { return card.querySelector('[data-ins-plot]'); }

    function showEmpty(plot) {
        plot.textContent = '';
        var box = el('div', 'dd-empty');
        box.appendChild(el('i', 'fa-solid fa-chart-column dd-empty__icon'));
        box.appendChild(el('p', 'dd-empty__text', t('noData', 'No data to display.')));
        plot.appendChild(box);
    }
    function showError(plot, err) {
        plot.textContent = '';
        var box = el('div', 'dd-alert dd-alert--danger');
        box.appendChild(el('i', 'fa-solid fa-triangle-exclamation'));
        box.appendChild(el('span', null, t('loadError', 'This chart could not be loaded.') + (err && err.status ? ' (' + err.status + ')' : '')));
        plot.appendChild(box);
    }

    function render(card, payload) {
        var renderer = RENDERERS[card.getAttribute('data-renderer')];
        var plot = plotOf(card);
        if (card._insChart) { card._insChart.destroy(); card._insChart = null; }
        var rows = renderer.unwrap ? renderer.unwrap(payload.data) : payload.data;
        card._insRows = renderer.tableRows ? renderer.tableRows(rows, card) : rows;
        card._insPayload = payload;
        if (renderer.spark) {
            var current = (rows || []).filter(function (r) { return r.d === payload.current_bucket; })[0];
            var value = card.querySelector('[data-ins-spark-value]');
            value.textContent = num(current ? current.t : 0);
        }
        if (renderer.empty(rows)) { showEmpty(plot); return; }
        if (renderer.dom) { renderer.dom(plot, rows, card); return; }
        plot.textContent = '';
        var canvas = document.createElement('canvas');
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label', card.getAttribute('data-title') || '');
        plot.appendChild(canvas);
        card._insChart = DDPro.chart(canvas, function (tk) { return renderer.chart(rows, tk, palette(tk), card); });
    }

    function initCard(card, force) {
        var src = card.getAttribute('data-src');
        var renderer = RENDERERS[card.getAttribute('data-renderer')];
        if (!src || !renderer) { return; }
        load(src, force).then(function (payload) { render(card, payload); }).catch(function (err) { showError(plotOf(card), err); });
    }

    /* ---------------- menus and dialogs ---------------- */

    var dialog = document.querySelector('[data-ins-dialog]');
    var dialogChart = null;
    function openDialog(title, body) {
        if (!dialog) { return; }
        dialog.querySelector('[data-ins-dialog-title]').textContent = title;
        var holder = dialog.querySelector('[data-ins-dialog-body]');
        holder.textContent = '';
        holder.appendChild(body);
        if (typeof dialog.showModal === 'function') { dialog.showModal(); } else { dialog.setAttribute('open', ''); }
    }
    if (dialog) {
        dialog.addEventListener('close', function () {
            if (dialogChart) { dialogChart.destroy(); dialogChart = null; }
            dialog.querySelector('[data-ins-dialog-body]').textContent = '';
        });
        dialog.querySelector('[data-ins-dialog-close]').addEventListener('click', function () { dialog.close(); });
        dialog.addEventListener('click', function (e) { if (e.target === dialog) { dialog.close(); } });
    }

    function expand(card) {
        var renderer = RENDERERS[card.getAttribute('data-renderer')];
        var rows = renderer.unwrap ? renderer.unwrap(card._insPayload.data) : card._insPayload.data;
        var box = el('div', 'dd-ins-dialog__plot');
        openDialog(card.getAttribute('data-title'), box);
        if (renderer.empty(rows)) { showEmpty(box); return; }
        if (renderer.dom) { box.style.height = renderer === RENDERERS.tool_table ? 'auto' : box.style.height; renderer.dom(box, rows, card); return; }
        var canvas = document.createElement('canvas');
        box.appendChild(canvas);
        dialogChart = DDPro.chart(canvas, function (tk) {
            var cfg = renderer.chart(rows, tk, palette(tk), card);
            if (renderer.spark) { cfg.options.scales = { x: { display: true }, y: { display: true, beginAtZero: true } }; }
            return cfg;
        });
    }

    function viewTable(card) {
        var renderer = RENDERERS[card.getAttribute('data-renderer')];
        var rows = card._insRows || [];
        var body = rows.length ? tableEl(renderer.columns(), rows) : el('p', 'dd-empty__text', t('noData', 'No data to display.'));
        openDialog(card.getAttribute('data-title'), body);
    }

    function slug(text) { return (text || 'chart').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''); }

    function downloadPng(card) {
        var source = card._insChart && card._insChart.chart ? card._insChart.chart.canvas : null;
        if (!source) {
            var area = plotOf(card)._insTreemapArea;
            source = area ? treemapCanvas(area) : null;
        }
        if (!source) { DDPro.toast(t('noPlot', 'There is no plot to download.'), 'warn'); return; }
        var out = document.createElement('canvas');
        out.width = source.width; out.height = source.height;
        var ctx = out.getContext('2d');
        ctx.fillStyle = DDPro.tokens().panel;
        ctx.fillRect(0, 0, out.width, out.height);
        ctx.drawImage(source, 0, 0);
        var a = document.createElement('a');
        a.href = out.toDataURL('image/png');
        a.download = slug(card.getAttribute('data-title')) + '.png';
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    function closeMenus(except) {
        document.querySelectorAll('details[data-ins-menu][open], details[data-ins-multi][open]').forEach(function (d) {
            if (d !== except && !d.contains(except)) { d.open = false; }
        });
    }
    document.addEventListener('click', function (e) {
        var inside = e.target.closest ? e.target.closest('details[data-ins-menu], details[data-ins-multi]') : null;
        closeMenus(inside);
        var action = e.target.closest ? e.target.closest('[data-ins-action]') : null;
        if (!action) { return; }
        var card = action.closest('[data-ins-card]');
        var menu = action.closest('details');
        if (menu) { menu.open = false; }
        var kind = action.getAttribute('data-ins-action');
        if (kind === 'refresh') { initCard(card, true); return; }
        if (!card._insPayload) { DDPro.toast(t('loading', 'This chart is still loading.'), 'info'); return; }
        if (kind === 'expand') { expand(card); }
        else if (kind === 'png') { downloadPng(card); }
        else if (kind === 'table') { viewTable(card); }
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { closeMenus(null); } });

    /* ---------------- filter bar ---------------- */

    var form = document.querySelector('[data-ins-filters]');
    if (form) {
        form.querySelectorAll('[data-ins-multi]').forEach(function (multi) {
            var label = multi.querySelector('[data-ins-multi-label]');
            var search = multi.querySelector('[data-ins-multi-search]');
            var none = multi.querySelector('[data-ins-multi-none]');
            function update() {
                var checked = Array.prototype.slice.call(multi.querySelectorAll('input[type=checkbox]:checked'));
                multi.classList.toggle('has-value', checked.length > 0);
                if (!checked.length) { label.textContent = multi.getAttribute('data-placeholder'); }
                else if (checked.length === 1) { label.textContent = checked[0].parentNode.textContent.trim(); }
                else { label.textContent = checked.length + ' ' + multi.getAttribute('data-noun') + ' ' + t('selected', 'selected'); }
            }
            multi.addEventListener('change', update);
            if (search) {
                search.addEventListener('input', function () {
                    var q = search.value.trim().toLowerCase();
                    var shown = 0;
                    multi.querySelectorAll('[data-ins-multi-option]').forEach(function (opt) {
                        var match = !q || opt.textContent.toLowerCase().indexOf(q) >= 0;
                        opt.hidden = !match;
                        if (match) { shown++; }
                    });
                    if (none) { none.hidden = shown > 0; }
                });
            }
            update();
        });

        var tags = form.querySelector('[data-ins-tags]');
        var tagInput = form.querySelector('[data-ins-tag-input]');
        function addTag(value) {
            value = value.trim();
            if (!value || value.indexOf(',') >= 0) { return; }
            var exists = Array.prototype.some.call(tags.querySelectorAll('input[name=tags]'), function (i) { return i.value === value; });
            if (exists) { return; }
            var chip = el('span', 'dd-ins-chip');
            chip.setAttribute('data-ins-chip', '');
            chip.appendChild(el('span', null, value));
            var hidden = el('input');
            hidden.type = 'hidden'; hidden.name = 'tags'; hidden.value = value;
            chip.appendChild(hidden);
            var remove = el('button');
            remove.type = 'button';
            remove.setAttribute('data-ins-chip-remove', '');
            remove.setAttribute('aria-label', 'Remove tag ' + value);
            remove.appendChild(el('i', 'fa-solid fa-xmark'));
            chip.appendChild(remove);
            tags.insertBefore(chip, tagInput);
        }
        if (tags && tagInput) {
            tagInput.addEventListener('keydown', function (e) {
                if (e.key === 'Enter') { e.preventDefault(); addTag(tagInput.value); tagInput.value = ''; }
                else if (e.key === 'Backspace' && !tagInput.value) {
                    var chips = tags.querySelectorAll('[data-ins-chip]');
                    if (chips.length) { chips[chips.length - 1].remove(); }
                }
            });
            tags.addEventListener('click', function (e) {
                var remove = e.target.closest('[data-ins-chip-remove]');
                if (remove) { remove.closest('[data-ins-chip]').remove(); return; }
                tagInput.focus();
            });
        }

        var date = form.querySelector('[data-ins-date]');
        var dateClear = form.querySelector('[data-ins-date-clear]');
        if (date && dateClear) {
            date.addEventListener('change', function () { dateClear.hidden = !date.value; });
            dateClear.addEventListener('click', function () { date.value = ''; dateClear.hidden = true; });
        }

        form.addEventListener('submit', function () {
            if (tagInput && tagInput.value.trim()) { addTag(tagInput.value); tagInput.value = ''; }
            // Leave empty values out of the URL (?date_range= means all time anyway).
            form.querySelectorAll('select, input').forEach(function (input) {
                if (!input.value || input.type === 'search' || input === tagInput) { input.disabled = true; }
            });
        });
        window.addEventListener('pageshow', function () {
            form.querySelectorAll('[disabled]').forEach(function (input) { input.disabled = false; });
        });

        var print = form.querySelector('[data-ins-print]');
        if (print) { print.addEventListener('click', function () { window.print(); }); }
    }

    // Charts drawn for the screen keep their pixel size on paper; resize them for the page.
    window.addEventListener('beforeprint', function () {
        if (!window.Chart) { return; }
        Object.values(window.Chart.instances || {}).forEach(function (chart) { chart.resize(); });
    });

    document.querySelectorAll('[data-ins-card]').forEach(function (card) { initCard(card, false); });
}());
