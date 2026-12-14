/*
 * Dashboards (Pro dashboard-v2): renders a layout's 12-column widget grid, loads each widget's data
 * from the server (computed for the viewer), keeps a real "updated N sec ago", and drives the
 * toolbar, the layout dialogs, edit mode (drag, resize, add, remove) and the TV kiosk.
 *
 * DOM is built with textContent only; data never goes through innerHTML. Charts use DDPro.chart
 * (Chart.js with theme-aware colours, rebuilt on theme change).
 *
 * window.DDDashboards
 *   .mount(gridEl, layout, { dataUrl, widgetTypes, staticTypes }) -> Dashboard
 *   .kiosk()   used by the kiosk page
 */
(function () {
    'use strict';

    var DD = window.DDPro;
    var EM_DASH = '—';
    var ROW_HEIGHT = 60;
    var GAP = 12;
    var COLUMNS = 12;
    var MAX_IN_FLIGHT = 4;

    /* ---------------- small DOM helpers ---------------- */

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

    function link(url, cls) {
        var node = el(url ? 'a' : 'div', cls);
        if (url) { node.href = url; }
        return node;
    }

    function num(n, opts) { return DD.fmt.number(n, opts); }

    function sevTag(severity) {
        return el('span', 'dd-tag dd-tag--sm dd-tag--' + String(severity || 'info').toLowerCase(), severity || 'Info');
    }

    function chip(text, tone, extra) {
        return el('span', 'dd-tag dd-tag--sm dd-tag--' + (tone || 'neutral') + (extra ? ' ' + extra : ''), text);
    }

    function emptyState(iconCls, title, text) {
        var box = el('div', 'dd-empty');
        box.appendChild(icon(iconCls + ' dd-empty__icon'));
        box.appendChild(el('p', 'dd-empty__title', title));
        if (text) { box.appendChild(el('p', 'dd-empty__text', text)); }
        return box;
    }

    function unavailable(reason) {
        var span = el('span', 'dd-unavailable');
        span.title = reason || 'Not available in this installation';
        span.setAttribute('aria-label', 'Not available: ' + span.title);
        return span;
    }

    function plural(n, one, many) { return num(n) + ' ' + (n === 1 ? one : many); }

    function ageText(iso) {
        if (!iso) { return EM_DASH; }
        var then = new Date(iso.length === 10 ? iso + 'T00:00:00' : iso);
        if (isNaN(then.getTime())) { return EM_DASH; }
        var days = (Date.now() - then.getTime()) / 86400000;
        if (days < 1) { return DD.fmt.relative(then); }
        if (days < 31) { var d = Math.floor(days); return d === 1 ? '1 day ago' : d + ' days ago'; }
        var months = Math.floor(days / 30.44);
        if (months < 12) { return months + 'mo ago'; }
        var years = Math.floor(months / 12);
        var rest = months % 12;
        return years + 'y' + (rest ? ' ' + rest + 'mo' : '') + ' ago';
    }

    function slaPill(days) {
        if (days === null || days === undefined) { return null; }
        if (days < 0) { return chip(Math.abs(days) + 'd Overdue', 'danger'); }
        if (days === 0) { return chip('Due today', 'warn'); }
        return chip('Due in ' + days + 'd', 'warn');
    }

    function freshText(seconds) {
        if (seconds < 10) { return 'updated just now'; }
        if (seconds < 60) { return 'updated ' + Math.floor(seconds) + ' sec ago'; }
        if (seconds < 3600) { return 'updated ' + Math.floor(seconds / 60) + ' min ago'; }
        return 'updated ' + Math.floor(seconds / 3600) + ' hr ago';
    }

    function csvCell(v) {
        var s = v === null || v === undefined ? '' : String(v);
        if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; } // no spreadsheet formulas
        return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    }

    function download(filename, rows) {
        var blob = new Blob([rows.map(function (r) { return r.map(csvCell).join(','); }).join('\n')], { type: 'text/csv;charset=utf-8' });
        var a = el('a');
        a.href = URL.createObjectURL(blob);
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
    }

    function uuid() {
        if (window.crypto && window.crypto.randomUUID) { return window.crypto.randomUUID(); }
        return 'w-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 10);
    }

    /* ---------------- colours ---------------- */

    var RISK_KEYS = { 'Urgent': 'urgent', 'Needs Action': 'needsAction', 'Medium': 'medium', 'Low': 'low' };

    function labelColor(tk, palette, label, index) {
        if (palette === 'severity' && tk.sev[String(label).toLowerCase()]) { return tk.sev[String(label).toLowerCase()]; }
        if (palette === 'risk' && RISK_KEYS[label]) { return tk.risk[RISK_KEYS[label]]; }
        if (palette === 'risk' || palette === 'severity') { return tk.faint; }
        return tk.chart[index % tk.chart.length];
    }

    function axis(title, tk, extra) {
        return Object.assign({ title: { display: !!title, text: title, color: tk.muted }, grid: { color: tk.line }, ticks: { color: tk.faint } }, extra || {});
    }

    /* ---------------- widget renderers ---------------- */
    // Each renderer fills `body` from `data` and returns rows for the CSV export.

    var R = {};
    var UNITS = { finding: 'findings', product: 'assets', engagement: 'engagements', test: 'tests' };

    R.count = function (body, data, widget) {
        var cfg = widget.config || {};
        var box = link(data.drill, 'dd-dash-count');
        if (data.drill) { box.title = 'Open the matching list'; }
        var slot = el('span', 'dd-dash-count__icon');
        slot.appendChild(icon(cfg.icon || 'fas fa-hashtag'));
        box.appendChild(slot);
        var main = el('div', 'dd-dash-count__main');
        var value = el('div', 'dd-dash-count__value dd-tone-' + (cfg.color || 'secondary'));
        if (data.availability === 'unavailable') { value.appendChild(unavailable(data.reason)); } else { value.textContent = num(data.count); }
        main.appendChild(value);
        main.appendChild(el('div', 'dd-dash-count__unit', data.unit || UNITS[cfg.model || 'finding'] || ''));
        box.appendChild(main);
        body.appendChild(box);
        return [['count', 'unit'], [data.count, data.unit]];
    };

    R.graph = function (body, data, widget, w) {
        var labels = data.labels || [];
        var values = (data.series && data.series[0] && data.series[0].data) || [];
        if (!labels.length) {
            body.appendChild(emptyState('fas fa-chart-column', 'No data', 'Nothing matches this widget’s filters.'));
            return [[data.group_by_label || 'label', 'count']];
        }
        var type = data.chart_type || 'bar';
        var round = type === 'pie' || type === 'doughnut';
        var wrap = el('div', 'dd-dash-chart');
        var canvas = el('canvas');
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label', (widget.title || 'Chart') + ': ' + labels.map(function (l, i) { return l + ' ' + values[i]; }).join(', '));
        wrap.appendChild(canvas);
        body.appendChild(wrap);
        if (data.truncated) {
            body.appendChild(el('p', 'dd-dash-foot', data.time_bucket
                ? 'Showing the most recent ' + plural(labels.length, data.time_bucket, data.time_bucket + 's') + (data.omitted ? '; ' + plural(data.omitted, 'older finding is', 'older findings are') + ' not shown.' : '.')
                : 'Showing the top ' + plural(labels.length, 'group', 'groups') + ' only.'));
        }
        w.chart = DD.chart(canvas, function (tk) {
            var colors = labels.map(function (l, i) { return round || data.palette ? labelColor(tk, data.palette, l, i) : tk.chart[2]; });
            return {
                type: type,
                data: { labels: labels, datasets: [{ label: data.model_label || 'Findings', data: values, backgroundColor: colors, borderColor: round ? tk.panel : colors, borderWidth: round ? 2 : 0, borderRadius: round ? 0 : 3, tension: 0.3 }] },
                options: {
                    responsive: true, maintainAspectRatio: false, animation: false,
                    plugins: { legend: { display: round, position: 'bottom' } },
                    scales: round ? {} : { x: axis(data.group_by_label, tk, { stacked: !!data.stacked }), y: axis(data.model_label, tk, { beginAtZero: true, stacked: !!data.stacked, ticks: { color: tk.faint, precision: 0 } }) },
                    onClick: function (evt, items) {
                        var drill = items && items.length && data.drills ? data.drills[items[0].index] : null;
                        if (drill) { window.location.href = drill; }
                    },
                    onHover: function (evt, items) {
                        var drill = items && items.length && data.drills ? data.drills[items[0].index] : null;
                        evt.native.target.style.cursor = drill ? 'pointer' : 'default';
                    }
                }
            };
        });
        return [[data.group_by_label || 'label', 'count']].concat(labels.map(function (l, i) { return [l, values[i]]; }));
    };

    function rankList(body, columns, rows, trailing) {
        var box = el('div', 'dd-dash-rank' + (trailing ? '' : ' no-trailing'));
        var head = el('div', 'dd-dash-rank__head');
        head.setAttribute('aria-hidden', 'true');
        [columns.rank || 'Rank', columns.label, columns.value].concat(trailing ? [columns.trailing] : []).forEach(function (c) { head.appendChild(el('span', null, c)); });
        box.appendChild(head);
        var list = el('ol', 'dd-dash-rank__list');
        rows.forEach(function (row, i) {
            var li = el('li');
            var item = link(row.url, 'dd-dash-rank__row');
            item.title = row.label;
            item.appendChild(el('span', 'dd-dash-rank__n', i + 1));
            item.appendChild(el('span', 'dd-dash-rank__label', row.label));
            var cell = el('span', 'dd-dash-rank__value');
            if (row.bar !== null && row.bar !== undefined) {
                var bar = el('span', 'dd-dash-bar');
                bar.title = row.barTitle || '';
                var fill = el('span', row.tone ? 'is-' + row.tone : '');
                fill.style.width = Math.max(0, Math.min(100, row.bar)) + '%';
                bar.appendChild(fill);
                cell.appendChild(bar);
            }
            cell.appendChild(el('span', null, row.valueText));
            item.appendChild(cell);
            if (trailing) {
                if (row.trailingNode) { item.appendChild(row.trailingNode); } else { item.appendChild(el('span', 'dd-dash-rank__trail', row.trailingText || '')); }
            }
            li.appendChild(item);
            list.appendChild(li);
        });
        box.appendChild(list);
        body.appendChild(box);
    }

    R.top_n = function (body, data) {
        var rows = data.rows || [];
        if (!rows.length) {
            body.appendChild(emptyState('fas fa-ranking-star', 'No data', 'Nothing matches this widget’s filters.'));
            return [];
        }
        var max = 0;
        var csv = [[data.columns.label, data.columns.value].concat(data.columns.trailing ? [data.columns.trailing] : [])];
        if (data.mode === 'aggregate') {
            rows.forEach(function (r) { max = Math.max(max, r.value); });
            rankList(body, data.columns, rows.map(function (r, i) {
                csv.push([r.label, r.value, r.pct === null ? '' : (r.pct * 100).toFixed(1) + '%']);
                return { label: r.label, url: r.url, valueText: num(r.value), bar: max ? 100 * r.value / max : 0,
                    barTitle: i === 0 ? num(r.value) + ' (top of leaderboard)' : num(r.value) + ' of ' + num(max) + ' (leader)',
                    trailingText: r.pct === null ? EM_DASH : DD.fmt.pct(r.pct, 0, { ratio: true }) };
            }), data.show_pct !== false);
            return csv;
        }
        var fmt = data.formatter;
        var ages = fmt === 'age' ? rows.map(function (r) { return Date.now() - new Date(r.value).getTime(); }) : null;
        rows.forEach(function (r, i) { max = Math.max(max, ages ? ages[i] : Number(r.value) || 0); });
        rankList(body, data.columns, rows.map(function (r, i) {
            var text = fmt === 'age' ? ageText(r.value) : fmt === 'pct' ? DD.fmt.pct(r.value, 1, { ratio: true }) : fmt === 'grade' ? num(r.value) : num(r.value, { digits: 2 });
            csv.push([r.label, r.value].concat(fmt === 'grade' ? [r.grade || ''] : []));
            var row = { label: r.label, url: r.url, valueText: text };
            if (fmt === 'grade') {
                row.bar = r.value; row.barTitle = r.value + '%';
                var badge = el('span', 'dd-dash-grade dd-dash-grade--' + String(r.grade || 'f').toLowerCase(), r.grade || EM_DASH);
                row.trailingNode = badge;
            } else {
                var v = ages ? ages[i] : Number(r.value) || 0;
                row.bar = max ? 100 * v / max : 0;
                row.barTitle = i === 0 ? text + ' (top of leaderboard)' : text;
            }
            return row;
        }), fmt === 'grade');
        if (data.ungraded) { body.appendChild(el('p', 'dd-dash-foot', plural(data.ungraded, 'asset has', 'assets have') + ' no grade yet and are not ranked.')); }
        return csv;
    };

    R.risk_matrix = function (body, data) {
        var box = el('div', 'dd-dash-matrix');
        box.appendChild(el('div', 'dd-dash-matrix__ytitle', '↑ ' + (data.y_label || 'EPSS Probability')));
        var grid = el('div', 'dd-dash-matrix__grid');
        grid.setAttribute('role', 'table');
        grid.style.gridTemplateRows = 'repeat(' + data.rows.length + ', minmax(0, 1fr)) auto';
        var csv = [['EPSS'].concat(data.x_labels)];
        data.rows.forEach(function (row) {
            grid.appendChild(el('span', 'dd-dash-matrix__y', row.label));
            var line = [row.label];
            row.cells.forEach(function (cell) {
                var c = link(cell.url, 'dd-dash-matrix__cell is-' + cell.tone + (cell.count ? '' : ' is-empty'));
                c.textContent = num(cell.count);
                c.title = row.label + ', ' + cell.severity + ': ' + plural(cell.count, 'Finding', 'Findings');
                grid.appendChild(c);
                line.push(cell.count);
            });
            csv.push(line);
        });
        grid.appendChild(el('span'));
        data.x_labels.forEach(function (x) { grid.appendChild(el('span', 'dd-dash-matrix__x', x)); });
        box.appendChild(grid);
        body.appendChild(box);
        if (data.no_epss) {
            body.appendChild(el('p', 'dd-dash-foot', plural(data.no_epss, 'finding has', 'findings have') + ' no EPSS score and ' + (data.no_epss === 1 ? 'is' : 'are') + ' not shown.'));
        }
        return csv;
    };

    function barChart(body, w, title, labels, datasets, xTitle, yTitle, stacked) {
        var wrap = el('div', 'dd-dash-chart');
        var canvas = el('canvas');
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label', title);
        wrap.appendChild(canvas);
        body.appendChild(wrap);
        w.chart = DD.chart(canvas, function (tk) {
            return {
                type: 'bar',
                data: { labels: labels, datasets: datasets(tk) },
                options: {
                    responsive: true, maintainAspectRatio: false, animation: false,
                    plugins: { legend: { display: datasets(tk).length > 1, position: 'top' } },
                    scales: { x: axis(xTitle, tk, { stacked: !!stacked }), y: axis(yTitle, tk, { stacked: !!stacked, beginAtZero: true, ticks: { color: tk.faint, precision: 0 } }) }
                }
            };
        });
    }

    R.priority_histogram = function (body, data, widget, w) {
        var bins = data.bins || [];
        if (!data.total) {
            body.appendChild(emptyState('fas fa-chart-simple', 'No scored findings', 'No finding with a priority score matches this widget’s filters.'));
            return [];
        }
        barChart(body, w, widget.title, bins.map(function (b) { return b.label; }), function (tk) {
            return [{ label: data.y_label || 'Findings', data: bins.map(function (b) { return b.count; }), backgroundColor: tk.chart[2], borderRadius: 3 }];
        }, data.x_label, data.y_label);
        return [['priority range', 'findings']].concat(bins.map(function (b) { return [b.label, b.count]; }));
    };

    function findingRow(r, opts) {
        var a = link(r.url, 'dd-dash-list__row');
        var main = el('div', 'dd-dash-list__main');
        var title = el('span', 'dd-dash-list__title', r.title);
        title.title = r.title;
        main.appendChild(title);
        var meta = el('div', 'dd-dash-list__meta');
        if (opts && opts.metaInline) {
            if (r.severity) { meta.appendChild(sevTag(r.severity)); }
            var pill = slaPill(r.sla_days_remaining);
            if (pill) { meta.appendChild(pill); }
        }
        if (r.product_name) {
            var p = el('span', 'dd-dash-trunc', r.product_name);
            p.title = r.product_name;
            meta.appendChild(p);
        }
        main.appendChild(meta);
        a.appendChild(main);
        if (!(opts && opts.metaInline)) {
            var side = el('div', 'dd-dash-list__side');
            if (r.severity) { side.appendChild(sevTag(r.severity)); }
            var pill2 = slaPill(r.sla_days_remaining);
            if (pill2) { side.appendChild(pill2); }
            a.appendChild(side);
        }
        var li = el('li');
        li.appendChild(a);
        return li;
    }

    R.sla_burndown = function (body, data) {
        var s = data.summary || {};
        var chips = el('div', 'dd-dash-chips');
        chips.appendChild(chip(num(s.overdue) + ' Overdue', 'danger'));
        chips.appendChild(chip(num(s.due_soon) + ' Due Soon', 'warn'));
        chips.appendChild(el('span', 'is-end dd-dash-foot', num(s.total) + ' total'));
        body.appendChild(chips);
        var rows = data.rows || [];
        if (!rows.length) {
            body.appendChild(emptyState('fas fa-circle-check', 'Nothing approaching its SLA', 'No active finding is due within ' + data.days_threshold + ' days.'));
            return [];
        }
        var list = el('ul', 'dd-dash-list');
        rows.forEach(function (r) { list.appendChild(findingRow(r)); });
        body.appendChild(list);
        return [['id', 'title', 'severity', 'sla_days_remaining', 'sla_expiration_date', 'asset']].concat(rows.map(function (r) {
            return [r.id, r.title, r.severity, r.sla_days_remaining, r.sla_expiration_date, r.product_name];
        }));
    };

    R.aging = function (body, data, widget, w) {
        var chips = el('div', 'dd-dash-chips');
        chips.appendChild(chip(num(data.total) + ' Total', 'neutral'));
        chips.appendChild(chip(num(data.critical_total) + ' Critical', 'critical'));
        chips.appendChild(chip(num(data.oldest_bucket) + ' in Oldest Bucket', 'warn', 'is-end'));
        body.appendChild(chips);
        if (!data.total) {
            body.appendChild(emptyState('fas fa-clock-rotate-left', 'No findings', 'Nothing matches this widget’s filters.'));
            return [];
        }
        barChart(body, w, widget.title, data.labels, function (tk) {
            return data.series.map(function (s) { return { label: s.name, data: s.data, backgroundColor: labelColor(tk, 'severity', s.name, 0) }; });
        }, null, null, true);
        return [['bucket'].concat(data.series.map(function (s) { return s.name; }))].concat(data.labels.map(function (l, i) {
            return [l].concat(data.series.map(function (s) { return s.data[i]; }));
        }));
    };

    R.gauge = function (body, data) {
        var box = el('div', 'dd-dash-gauge');
        var ns = 'http://www.w3.org/2000/svg';
        var svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('viewBox', '0 0 200 110');
        svg.setAttribute('aria-hidden', 'true');
        var d = 'M 15 100 A 85 85 0 0 1 185 100';
        var track = document.createElementNS(ns, 'path');
        track.setAttribute('d', d);
        track.setAttribute('fill', 'none');
        track.setAttribute('stroke', 'var(--dd-elev)');
        track.setAttribute('stroke-width', '16');
        track.setAttribute('stroke-linecap', 'round');
        svg.appendChild(track);
        if (data.value !== null && data.value !== undefined) {
            var arc = document.createElementNS(ns, 'path');
            arc.setAttribute('d', d);
            arc.setAttribute('fill', 'none');
            arc.setAttribute('pathLength', '100');
            arc.setAttribute('stroke', data.tone === 'ok' ? 'var(--dd-ok)' : data.tone === 'warn' ? 'var(--dd-sev-medium)' : 'var(--dd-sev-critical)');
            arc.setAttribute('stroke-width', '16');
            arc.setAttribute('stroke-linecap', 'round');
            arc.setAttribute('stroke-dasharray', Math.max(0.5, Math.min(100, data.value)) + ' 100');
            svg.appendChild(arc);
        }
        box.appendChild(svg);
        var value = el('div', 'dd-dash-gauge__value');
        if (data.value === null || data.value === undefined) {
            value.appendChild(unavailable('Nothing to measure: no ' + (data.unit || 'items') + ' match this widget’s filters.'));
        } else {
            value.textContent = DD.fmt.pct(data.value, data.value % 1 ? 1 : 0).replace('.0%', '%');
        }
        box.appendChild(value);
        box.appendChild(el('div', 'dd-dash-gauge__label', data.label));
        box.appendChild(el('div', 'dd-dash-gauge__count', num(data.numerator) + ' of ' + num(data.denominator)));
        box.title = 'Target: ' + data.thresholds.ok + '% or more is healthy, below ' + data.thresholds.warning + '% needs attention.';
        body.appendChild(box);
        return [['value_pct', 'numerator', 'denominator'], [data.value, data.numerator, data.denominator]];
    };

    function lineChart(wrap, w, title, labels, datasets, opts) {
        var canvas = el('canvas');
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label', title);
        wrap.appendChild(canvas);
        w.charts = w.charts || [];
        w.charts.push(DD.chart(canvas, function (tk) {
            return {
                type: 'line',
                data: { labels: labels, datasets: datasets(tk) },
                options: Object.assign({
                    responsive: true, maintainAspectRatio: false, animation: false,
                    interaction: { mode: 'index', intersect: false },
                    plugins: { legend: { display: true, position: 'bottom' } },
                    scales: { x: axis(null, tk), y: axis(null, tk, { beginAtZero: true, ticks: { color: tk.faint, precision: 0 } }) }
                }, opts ? opts(tk) : {})
            };
        }));
    }

    R.velocity = function (body, data, widget, w) {
        var chips = el('div', 'dd-dash-chips');
        chips.appendChild(chip(num(data.created_total) + ' Created', 'neutral'));
        chips.appendChild(chip(num(data.closed_total) + ' Closed', 'ok'));
        var net = data.net;
        chips.appendChild(net > 0 ? chip('+' + num(net) + ' (Backlog Growing)', 'danger') : net < 0 ? chip('−' + num(-net) + ' (Backlog Shrinking)', 'ok') : chip('±0 (Backlog Flat)', 'neutral'));
        body.appendChild(chips);
        var wrap = el('div', 'dd-dash-chart');
        body.appendChild(wrap);
        lineChart(wrap, w, widget.title, data.periods, function (tk) {
            return [
                { label: 'Created', data: data.created, borderColor: tk.sev.high, backgroundColor: tk.sev.high, pointRadius: 2, tension: 0.25 },
                { label: 'Closed', data: data.closed, borderColor: tk.ok, backgroundColor: tk.ok, pointRadius: 2, tension: 0.25 }
            ];
        });
        return [['period', 'created', 'closed']].concat(data.periods.map(function (p, i) { return [p, data.created[i], data.closed[i]]; }));
    };

    function stat(label, count, days, help) {
        var box = el('div', 'dd-dash-stat');
        var head = el('div', 'dd-dash-stat__head');
        head.appendChild(el('span', null, label));
        head.appendChild(el('span', null, count));
        box.appendChild(head);
        var value = el('div', 'dd-dash-stat__value');
        if (days === null || days === undefined) { value.appendChild(unavailable('No ' + label + ' samples in this window yet.')); } else { value.textContent = num(days, { digits: days < 10 && days % 1 ? 1 : 0 }); }
        value.appendChild(el('small', null, 'DAYS'));
        box.appendChild(value);
        box.appendChild(el('div', 'dd-dash-stat__help', help));
        return box;
    }

    R.mttr_mttd = function (body, data, widget, w) {
        var split = el('div', 'dd-dash-split');
        var metric = data.metric || 'both';
        var mttr = null;
        var csv = [['metric', 'days', 'samples']];
        if (data.mttr && (metric === 'both' || metric === 'mttr')) {
            mttr = stat('MTTR', num(data.mttr.count) + ' closed', data.mttr.days, data.mttr.help);
            split.appendChild(mttr);
            csv.push(['MTTR', data.mttr.days, data.mttr.count]);
        }
        if (data.mttd && (metric === 'both' || metric === 'mttd')) {
            split.appendChild(stat('MTTD', num(data.mttd.count) + ' touched', data.mttd.days, data.mttd.help));
            csv.push(['MTTD', data.mttd.days, data.mttd.count]);
        }
        body.appendChild(split);
        var series = data.series || {};
        if (mttr && (series.mttr || []).some(function (v) { return v !== null; })) {
            var wrap = el('div', 'dd-dash-chart');
            wrap.style.height = '3.5rem';
            wrap.style.flex = '0 0 auto';
            wrap.style.marginTop = '.35rem';
            mttr.appendChild(wrap);
            lineChart(wrap, w, 'MTTR by week', series.periods, function (tk) {
                return [{ label: 'MTTR (days)', data: series.mttr, borderColor: tk.chart[2], backgroundColor: tk.chart[2], pointRadius: 0, spanGaps: true, tension: 0.3 }];
            }, function () { return { plugins: { legend: { display: false } }, scales: { x: { display: false }, y: { display: false, beginAtZero: true } } }; });
        }
        return csv;
    };

    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    R.heatmap = function (body, data) {
        var box = el('div', 'dd-dash-heat');
        var top = el('div', 'dd-dash-heat__top');
        var verb = data.date_field === 'mitigated' ? 'mitigated' : data.date_field === 'date' ? 'discovered' : 'created';
        top.appendChild(el('span', null, plural(data.total, 'finding', 'findings') + ' ' + verb + ' in the last ' + (data.window_days >= 365 ? '12 months' : data.window_days + ' days')));
        var legend = el('span', 'dd-dash-heat__legend');
        legend.appendChild(el('span', null, 'Less'));
        ['', 'l1', 'l2', 'l3', 'l4'].forEach(function (l) { legend.appendChild(el('i', l)); });
        legend.appendChild(el('span', null, 'More'));
        top.appendChild(legend);
        box.appendChild(top);
        var scroll = el('div', 'dd-dash-heat__scroll');
        var cal = el('div', 'dd-dash-heat__cal');
        var start = new Date(data.start + 'T00:00:00');
        var end = new Date(data.end + 'T00:00:00');
        var first = new Date(start);
        first.setDate(first.getDate() - first.getDay()); // the Sunday on or before the start
        var weeks = Math.ceil(((end - first) / 86400000 + 1) / 7);
        cal.style.gridTemplateColumns = '1.9rem repeat(' + weeks + ', 11px)';
        var peak = data.peak ? data.peak.count : 0;
        [[1, 'Mon'], [3, 'Wed'], [5, 'Fri']].forEach(function (d) {
            var lbl = el('span', 'dd-dash-heat__day', d[1]);
            lbl.style.gridRow = String(d[0] + 2);
            cal.appendChild(lbl);
        });
        var lastMonth = -1;
        for (var wk = 0; wk < weeks; wk++) {
            for (var dow = 0; dow < 7; dow++) {
                var day = new Date(first);
                day.setDate(first.getDate() + wk * 7 + dow);
                var key = day.getFullYear() + '-' + String(day.getMonth() + 1).padStart(2, '0') + '-' + String(day.getDate()).padStart(2, '0');
                var count = data.days[key] || 0;
                var cell = el('span', 'dd-dash-heat__cell');
                if (day < start || day > end) { cell.classList.add('is-out'); } else {
                    if (count) { cell.classList.add('l' + Math.max(1, Math.min(4, Math.ceil(4 * count / peak)))); }
                    cell.title = key + ': ' + plural(count, 'finding', 'findings');
                    if (dow === 0 || day.getTime() === start.getTime()) {
                        if (day.getMonth() !== lastMonth && day.getDate() <= 7) {
                            var m = el('span', 'dd-dash-heat__month', MONTHS[day.getMonth()]);
                            m.style.gridColumn = String(wk + 2);
                            cal.appendChild(m);
                            lastMonth = day.getMonth();
                        }
                    }
                }
                cell.style.gridColumn = String(wk + 2);
                cell.style.gridRow = String(dow + 2);
                cal.appendChild(cell);
            }
        }
        scroll.appendChild(cal);
        box.appendChild(scroll);
        if (data.peak) { box.appendChild(el('p', 'dd-dash-foot', 'Peak day: ' + plural(data.peak.count, 'finding', 'findings') + ' (' + data.peak.date + ').')); }
        body.appendChild(box);
        requestAnimationFrame(function () { scroll.scrollLeft = scroll.scrollWidth; });
        return [['date', 'count']].concat(Object.keys(data.days).sort().map(function (k) { return [k, data.days[k]]; }));
    };

    R.rate_chart = function (body, data) {
        var rows = data.rows || [];
        if (!rows.length) {
            body.appendChild(emptyState('fas fa-percent', 'Not enough data', 'No test type has enough findings to compute a rate.'));
            return [];
        }
        var max = rows.reduce(function (m, r) { return Math.max(m, r.rate || 0); }, 0);
        var box = el('div', 'dd-dash-rank');
        var head = el('div', 'dd-dash-rank__head');
        head.setAttribute('aria-hidden', 'true');
        ['Rank', data.group_label || 'Test Type', data.metric_label, 'n / total'].forEach(function (c) { head.appendChild(el('span', null, c)); });
        box.appendChild(head);
        box.querySelectorAll('.dd-dash-rank__head').forEach(function (h) { h.style.gridTemplateColumns = '2.25rem minmax(0,1fr) minmax(5rem,38%) 5.5rem'; });
        var list = el('ol', 'dd-dash-rank__list');
        rows.forEach(function (r, i) {
            var li = el('li');
            var a = link(r.url, 'dd-dash-rank__row');
            a.style.gridTemplateColumns = '2.25rem minmax(0,1fr) minmax(5rem,38%) 5.5rem';
            a.appendChild(el('span', 'dd-dash-rank__n', i + 1));
            var label = el('span', 'dd-dash-rank__label', r.label);
            label.title = r.label;
            a.appendChild(label);
            var cell = el('span', 'dd-dash-rank__value');
            var bar = el('span', 'dd-dash-bar');
            var bad = data.invert ? r.rate : 1 - r.rate;
            var fill = el('span', bad >= 0.10 ? 'is-danger' : bad > 0 ? 'is-warn' : 'is-ok');
            fill.style.width = (max ? 100 * r.rate / max : 0) + '%';
            bar.appendChild(fill);
            cell.appendChild(bar);
            cell.appendChild(el('span', null, DD.fmt.pct(r.rate, 1, { ratio: true })));
            a.appendChild(cell);
            a.appendChild(el('span', 'dd-dash-rank__trail', num(r.numerator) + ' / ' + num(r.denominator)));
            li.appendChild(a);
            list.appendChild(li);
        });
        box.appendChild(list);
        body.appendChild(box);
        return [['test_type', 'rate', 'numerator', 'denominator']].concat(rows.map(function (r) { return [r.label, r.rate, r.numerator, r.denominator]; }));
    };

    R.recent_activity = function (body, data) {
        var items = data.items || [];
        if (!items.length) {
            body.appendChild(emptyState('fas fa-clock', 'No recent activity', 'Nothing has been recorded yet.'));
            return [];
        }
        var icons = { finding: 'fas fa-bug', test: 'fas fa-vial', engagement: 'fas fa-calendar-days' };
        var list = el('ul', 'dd-dash-list');
        items.forEach(function (it) {
            var li = el('li');
            var a = link(it.url, 'dd-dash-list__row');
            a.appendChild(icon((icons[it.kind] || 'fas fa-circle') + ' fa-fw dd-dash-list__icon'));
            var main = el('div', 'dd-dash-list__main');
            var title = el('span', 'dd-dash-list__title', it.title);
            title.title = it.title;
            main.appendChild(title);
            var meta = el('div', 'dd-dash-list__meta');
            if (it.severity) { meta.appendChild(sevTag(it.severity)); }
            if (it.subtitle) { var s = el('span', 'dd-dash-trunc', it.subtitle); s.title = it.subtitle; meta.appendChild(s); }
            main.appendChild(meta);
            a.appendChild(main);
            var when = el('time', 'dd-dash-list__side', ageText(it.when));
            when.dateTime = it.when || '';
            when.title = it.when ? new Date(it.when).toLocaleString() : '';
            a.appendChild(when);
            li.appendChild(a);
            list.appendChild(li);
        });
        body.appendChild(list);
        return [['kind', 'id', 'title', 'subtitle', 'when']].concat(items.map(function (i) { return [i.kind, i.id, i.title, i.subtitle, i.when]; }));
    };

    R.scan_coverage = function (body, data) {
        var rows = data.rows || [];
        if (!data.total) {
            body.appendChild(emptyState('fas fa-satellite-dish', 'No assets', 'There are no assets to measure.'));
            return [];
        }
        var list = el('ol', 'dd-dash-rank__list');
        rows.forEach(function (r) {
            var li = el('li');
            var row = el('div', 'dd-dash-rank__row');
            row.style.gridTemplateColumns = '5.5rem minmax(0,1fr) 3.5rem 4.5rem';
            row.appendChild(el('span', null, r.label));
            var bar = el('span', 'dd-dash-bar');
            var fill = el('span', 'is-' + (r.tone || 'ok'));
            fill.style.width = (r.pct || 0) + '%';
            bar.appendChild(fill);
            row.appendChild(bar);
            row.appendChild(el('span', 'dd-dash-rank__trail', r.pct === null ? EM_DASH : r.pct + '%'));
            row.appendChild(el('span', 'dd-dash-rank__trail', num(r.scanned) + ' / ' + num(r.total)));
            row.title = num(r.scanned) + ' of ' + num(r.total) + ' assets had a test created or a scan imported in the last ' + r.days + ' days';
            li.appendChild(row);
            list.appendChild(li);
        });
        body.appendChild(list);
        body.appendChild(el('p', 'dd-dash-foot', plural(data.total, 'asset', 'assets') + ' total'));
        return [['window_days', 'scanned', 'total', 'pct']].concat(rows.map(function (r) { return [r.days, r.scanned, r.total, r.pct]; }));
    };

    // Scan Cadence and Ingestion Health Status: one bar per status (worst first, each linking to the page filtered by
    // it), then the rows needing attention. The counts are the viewer's own; "unavailable" is drawn by the caller.
    function statusBars(body, rows, total, unit) {
        var list = el('ol', 'dd-dash-rank__list');
        rows.forEach(function (r) {
            var li = el('li');
            var row = link(r.url, 'dd-dash-rank__row');
            row.style.gridTemplateColumns = 'minmax(6.5rem,9rem) minmax(0,1fr) 3.5rem';
            row.appendChild(el('span', 'dd-dash-rank__label', r.label));
            var bar = el('span', 'dd-dash-bar');
            var fill = el('span', 'is-' + (r.tone === 'neutral' ? 'ok' : r.tone));
            if (r.tone === 'neutral') { fill.style.opacity = '0.45'; }
            fill.style.width = (total ? 100 * r.count / total : 0) + '%';
            bar.appendChild(fill);
            row.appendChild(bar);
            row.appendChild(el('span', 'dd-dash-rank__trail', num(r.count)));
            row.title = plural(r.count, unit, unit + 's') + ': ' + r.label;
            li.appendChild(row);
            list.appendChild(li);
        });
        body.appendChild(list);
    }

    function attentionList(body, items, render) {
        var list = el('ul', 'dd-dash-list');
        items.forEach(function (it) {
            var li = el('li');
            var a = link(it.url, 'dd-dash-list__row');
            render(a, it);
            li.appendChild(a);
            list.appendChild(li);
        });
        body.appendChild(list);
    }

    R.scan_cadence = function (body, data) {
        var csv = [['status', 'count']].concat((data.rows || []).map(function (r) { return [r.status, r.count]; }));
        if (!data.total) {
            body.appendChild(emptyState('fas fa-calendar-check', 'No asset statuses yet',
                'The enabled policies cover none of your assets, or have not been evaluated yet.'));
            return csv;
        }
        statusBars(body, data.rows || [], data.total, 'asset status');
        if ((data.items || []).length) {
            body.appendChild(el('p', 'dd-dash-foot', 'Most overdue'));
            attentionList(body, data.items, function (a, it) {
                var main = el('div', 'dd-dash-list__main');
                var title = el('span', 'dd-dash-list__title', it.product_name);
                title.title = it.product_name;
                main.appendChild(title);
                var meta = el('div', 'dd-dash-list__meta');
                meta.appendChild(chip('Overdue', 'danger'));
                var p = el('span', 'dd-dash-trunc', it.policy_name);
                p.title = it.policy_name;
                meta.appendChild(p);
                main.appendChild(meta);
                a.appendChild(main);
                var when = el('time', 'dd-dash-list__side', it.last_test_at ? ageText(it.last_test_at) : 'Never scanned');
                when.title = it.last_test_at ? 'Last qualifying scan: ' + new Date(it.last_test_at).toLocaleString() : '';
                a.appendChild(when);
            });
        }
        body.appendChild(el('p', 'dd-dash-foot', plural(data.assets, 'asset', 'assets') + ' under ' +
            plural(data.policies, 'enabled policy', 'enabled policies')));
        return csv;
    };

    R.ingestion_health = function (body, data) {
        var csv = [['status', 'count']].concat((data.rows || []).map(function (r) { return [r.status, r.count]; }));
        if (!data.total) {
            body.appendChild(emptyState('fas fa-heart-pulse', 'No sources yet',
                'No connector, scheduled rule or API import stream you can see has been checked.'));
            return csv;
        }
        statusBars(body, data.rows || [], data.total, 'source');
        if ((data.items || []).length) {
            body.appendChild(el('p', 'dd-dash-foot', 'Needs attention'));
            attentionList(body, data.items, function (a, it) {
                var main = el('div', 'dd-dash-list__main');
                var title = el('span', 'dd-dash-list__title', it.name);
                title.title = it.name;
                main.appendChild(title);
                var meta = el('div', 'dd-dash-list__meta');
                meta.appendChild(chip(it.status_label, it.status === 'stale' || it.status === 'auth_failed' ? 'danger' : 'warn'));
                meta.appendChild(el('span', 'dd-dash-trunc', it.kind_label));
                main.appendChild(meta);
                a.appendChild(main);
                a.appendChild(el('span', 'dd-dash-list__side', plural(it.open_anomalies, 'open anomaly', 'open anomalies')));
            });
        }
        body.appendChild(el('p', 'dd-dash-foot', plural(data.total, 'source', 'sources') + ', ' +
            plural(data.open_anomalies, 'open anomaly', 'open anomalies')));
        return csv;
    };

    R.treemap = function (body, data) {
        var box = el('div', 'dd-ins-treemap');
        body.appendChild(box);
        if (!data.rows || !data.rows.length) {
            body.appendChild(el('p', 'dd-dash-foot', 'No findings match this widget.'));
            return [];
        }
        var width = box.clientWidth || (body.clientWidth ? body.clientWidth - 24 : 600);
        var height = box.clientHeight || 280;
        var layout = DD.treemapLayout(width, height, data.rows, true);
        var tk = DD.tokens();
        var csv = [['Organization', 'Asset', 'Severity', 'Findings']];
        layout.groups.forEach(function (g) {
            var elGroup = el('div', 'dd-ins-treemap__group');
            elGroup.style.left = g.x + 'px';
            elGroup.style.top = g.y + 'px';
            elGroup.style.width = Math.max(0, g.w) + 'px';
            elGroup.style.height = Math.max(0, g.h) + 'px';
            var label = el('div', 'dd-ins-treemap__group-label', g.item.label);
            label.title = g.item.label;
            elGroup.appendChild(label);
            box.appendChild(elGroup);
        });
        layout.tiles.forEach(function (tile) {
            var it = tile.item;
            var elTile = el('div', 'dd-ins-treemap__tile');
            elTile.style.left = tile.x + 'px';
            elTile.style.top = tile.y + 'px';
            elTile.style.width = Math.max(0, tile.w) + 'px';
            elTile.style.height = Math.max(0, tile.h) + 'px';
            var sevKey = String(it.severity || 'info').toLowerCase();
            var fill = (tk.sev && tk.sev[sevKey]) || '#6B7280';
            elTile.style.background = fill;
            elTile.style.color = '#fff';
            var title = it.label + ': ' + it.value + ' findings (' + it.severity + ')';
            elTile.title = title;
            if (tile.w > 48 && tile.h > 22) {
                elTile.textContent = it.label;
            }
            box.appendChild(elTile);
            csv.push([tile.group ? tile.group.label : '', it.label, it.severity, it.value]);
        });
        return csv;
    };

    R.my_work = function (body, data) {
        var grid = el('div', 'dd-dash-work');
        var csv = [['bucket', 'id', 'title', 'severity', 'sla_days_remaining', 'asset']];
        (data.order || []).forEach(function (key) {
            var b = data.buckets[key];
            var col = el('section', 'dd-dash-work__col');
            var head = el('header', 'dd-dash-work__head');
            head.appendChild(icon(b.icon));
            head.appendChild(el('span', null, b.label));
            var count = el('span');
            if (b.availability === 'unavailable') { count.appendChild(unavailable(b.reason)); } else { count.textContent = num(b.total); }
            head.appendChild(count);
            col.appendChild(head);
            if (b.availability === 'unavailable') {
                var na = el('div', 'dd-dash-work__empty');
                na.appendChild(icon('fas fa-circle-info'));
                na.appendChild(el('span', null, b.reason));
                col.appendChild(na);
            } else if (!b.items.length) {
                var empty = el('div', 'dd-dash-work__empty');
                empty.appendChild(icon('fas fa-circle-check'));
                empty.appendChild(el('span', null, b.empty_text));
                col.appendChild(empty);
            } else {
                var list = el('ul', 'dd-dash-list');
                b.items.forEach(function (it) {
                    if (it.type === 'risk_acceptance') {
                        var li = el('li');
                        var a = link(it.url, 'dd-dash-list__row');
                        var main = el('div', 'dd-dash-list__main');
                        main.appendChild(el('span', 'dd-dash-list__title', it.title));
                        var meta = el('div', 'dd-dash-list__meta');
                        if (it.expires_in_days === null) { meta.appendChild(chip('Never expires', 'neutral')); } else { meta.appendChild(chip('Expires in ' + it.expires_in_days + 'd', it.expires_in_days <= 30 ? 'warn' : 'neutral')); }
                        if (it.product_name) { meta.appendChild(el('span', 'dd-dash-trunc', it.product_name)); }
                        main.appendChild(meta);
                        a.appendChild(main);
                        li.appendChild(a);
                        list.appendChild(li);
                        csv.push([key, it.id, it.title, '', it.expires_in_days, it.product_name]);
                    } else {
                        list.appendChild(findingRow(it, { metaInline: true }));
                        csv.push([key, it.id, it.title, it.severity, it.sla_days_remaining, it.product_name]);
                    }
                });
                col.appendChild(list);
            }
            grid.appendChild(col);
        });
        body.appendChild(grid);
        return csv;
    };

    R.section_break = function (body, data, widget) {
        var cfg = widget.config || {};
        var box = el('div', 'dd-dash-section dd-dash-section--' + (cfg.accent === 'secondary' ? 'secondary' : 'primary'));
        box.appendChild(el('div', 'dd-dash-section__accent'));
        var text = el('div');
        // The Title alone: a catalog row or copy may still carry config.header, which must not come back when the
        // Title is cleared (the settings dialog copies the old config), so a blank Title leaves the bar blank.
        text.appendChild(el('div', 'dd-dash-section__header', widget.title || ''));
        if (cfg.description) { text.appendChild(el('div', 'dd-dash-section__text', cfg.description)); }
        box.appendChild(text);
        body.appendChild(box);
        return null;
    };

    /* ---------------- request queue ---------------- */

    var queue = [];
    var inFlight = 0;

    function enqueue(job) {
        return new Promise(function (resolve, reject) {
            queue.push({ job: job, resolve: resolve, reject: reject });
            pump();
        });
    }

    function pump() {
        while (inFlight < MAX_IN_FLIGHT && queue.length) {
            var item = queue.shift();
            inFlight++;
            item.job().then(item.resolve, item.reject).finally(function () { inFlight--; pump(); });
        }
    }

    /* ---------------- widget ---------------- */

    function Widget(dash, def, pos) {
        this.dash = dash;
        this.def = def;
        this.pos = pos;
        this.loadedAt = null;
        this.renderedAt = null;  // last successful render; loadedAt (any outcome) paces tick()'s retries
        this.csv = null;
        this.chart = null;
        this.charts = [];
        this.build();
    }

    Widget.prototype.isStatic = function () { return this.dash.staticTypes.indexOf(this.def.type) !== -1; };

    Widget.prototype.build = function () {
        var self = this;
        var meta = this.dash.widgetTypes[this.def.type] || { icon: 'fas fa-square', label: this.def.type };
        var card = el('article', 'dd-card dd-dash-widget');
        card.setAttribute('aria-label', this.def.title || meta.label);
        card.dataset.widgetId = this.def.id;
        var header = el('header', 'dd-dash-widget__header');
        var title = el('h2', 'dd-dash-widget__title');
        title.appendChild(icon(meta.icon));
        title.appendChild(el('span', null, this.def.title || meta.label));
        title.title = this.def.title || meta.label;
        header.appendChild(title);
        this.fresh = el('span', 'dd-dash-widget__fresh');
        this.fresh.setAttribute('role', 'status');
        header.appendChild(this.fresh);
        if (!this.isStatic()) {
            this.refreshBtn = this.button('fas fa-rotate', 'Refresh Widget', function () { self.load(); });
            header.appendChild(this.refreshBtn);
            header.appendChild(this.button('fas fa-file-export', 'Download CSV', function () { self.exportCsv(); }));
        }
        this.gearBtn = this.button('fas fa-gear', 'Configure Widget', function () { self.dash.openSettings(self); });
        this.gearBtn.hidden = true;
        header.appendChild(this.gearBtn);
        this.copyBtn = this.button('fas fa-copy', 'Duplicate Widget', function () { self.dash.duplicateWidget(self); });
        this.copyBtn.hidden = true;
        header.appendChild(this.copyBtn);
        this.removeBtn = this.button('fas fa-trash', 'Remove Widget', function () { self.dash.removeWidget(self); });
        this.removeBtn.hidden = true;
        header.appendChild(this.removeBtn);
        card.appendChild(header);
        this.header = header;
        this.body = el('div', 'dd-dash-widget__body');
        card.appendChild(this.body);
        this.resizer = el('span', 'dd-dash-resize');
        this.resizer.hidden = true;
        this.resizer.setAttribute('aria-hidden', 'true');
        card.appendChild(this.resizer);
        this.el = card;
        this.place();
    };

    Widget.prototype.button = function (cls, label, onClick) {
        var b = el('button', 'dd-btn dd-btn--text dd-btn--icon dd-btn--sm');
        b.type = 'button';
        b.title = label;
        b.setAttribute('aria-label', label);
        b.appendChild(icon(cls));
        b.addEventListener('click', onClick);
        return b;
    };

    Widget.prototype.place = function () {
        var p = this.pos;
        this.el.style.setProperty('--dd-col', (p.x + 1) + ' / span ' + p.w);
        this.el.style.setProperty('--dd-row', (p.y + 1) + ' / span ' + p.h);
        this.el.style.setProperty('--dd-h', String(p.h));
    };

    Widget.prototype.destroyCharts = function () {
        if (this.chart) { this.chart.destroy(); this.chart = null; }
        (this.charts || []).forEach(function (c) { if (c) { c.destroy(); } });
        this.charts = [];
    };

    Widget.prototype.renderInto = function (data) {
        this.destroyCharts();
        this.body.replaceChildren();
        this.el.classList.remove('is-error');
        var renderer = R[this.def.type];
        if (data && data.availability === 'unavailable' && this.def.type !== 'count') {
            this.body.appendChild(emptyState('fas fa-circle-info', 'Not available', data.reason));
            this.csv = null;
            return;
        }
        this.csv = renderer ? renderer(this.body, data || {}, this.def, this) : null;
    };

    Widget.prototype.showError = function (message) {
        this.destroyCharts();
        this.el.classList.add('is-error');
        this.body.replaceChildren(emptyState('fas fa-triangle-exclamation', 'This widget could not load', message));
    };

    // A failed load shows the error tile, unless the dashboard keeps the last render (the wall) and this widget has
    // rendered data: then the data stays and only the wall's banner reports it. The promise resolves on failure
    // unless the caller asks for {rethrow: true}.
    Widget.prototype.loadFailed = function (err, opts) {
        this.loadedAt = Date.now();
        if (!(this.dash.keepLastRender && this.renderedAt)) {
            this.showError((err.data && err.data.error) || err.message);
        }
        if (opts && opts.rethrow) { throw err; }
    };

    Widget.prototype.load = function (opts) {
        var self = this;
        if (this.isStatic()) {
            this.renderInto({});
            return Promise.resolve();
        }
        if (this.unsaved) {
            if (!this.loadedAt) { this.body.replaceChildren(el('div', 'dd-skeleton', '')); this.body.firstChild.style.flex = '1 1 auto'; }
            if (this.refreshBtn) { this.refreshBtn.disabled = true; }
            var previewUrl = this.dash.previewUrl;
            if (!previewUrl) {
                this.renderInto({});
                return Promise.resolve();
            }
            return enqueue(function () {
                return DD.fetchJSON(previewUrl, {
                    method: 'POST',
                    body: { type: self.def.type, config: self.def.config || {} }
                });
            })
                .then(function (data) {
                    self.loadedAt = Date.now();
                    self.renderInto(data);
                    self.renderedAt = self.loadedAt;
                })
                .catch(function (err) { self.loadFailed(err, opts); })
                .finally(function () {
                    if (self.refreshBtn) { self.refreshBtn.disabled = false; }
                    self.tick();
                });
        }
        if (!this.loadedAt) { this.body.replaceChildren(el('div', 'dd-skeleton', '')); this.body.firstChild.style.flex = '1 1 auto'; }
        if (this.refreshBtn) { this.refreshBtn.disabled = true; }
        var url = this.dash.dataUrl.replace('/widgets/WIDGET/', '/widgets/' + encodeURIComponent(this.def.id) + '/');
        return enqueue(function () { return DD.fetchJSON(url); })
            .then(function (data) {
                self.loadedAt = Date.now();
                self.renderInto(data);
                self.renderedAt = self.loadedAt;
            })
            .catch(function (err) { self.loadFailed(err, opts); })
            .finally(function () {
                if (self.refreshBtn) { self.refreshBtn.disabled = false; }
                self.tick();
            });
    };

    Widget.prototype.tick = function () {
        if (!this.loadedAt) { this.fresh.textContent = this.isStatic() ? '' : 'loading…'; return; }
        // A kept render (wall) keeps its own age; the label does not reset on a failed refresh
        var shownAt = (this.dash.keepLastRender && this.renderedAt) || this.loadedAt;
        var text = freshText((Date.now() - shownAt) / 1000);
        if (this.fresh.textContent !== text) { this.fresh.textContent = text; }
        if (this.refreshBtn) { this.refreshBtn.title = 'Refresh (last ' + new Date(shownAt).toLocaleTimeString() + ')'; }
        var every = Number(this.def.refresh_interval) || 0;
        if (every >= 30 && !this.dash.editing && Date.now() - this.loadedAt >= every * 1000) { this.load(); }
    };

    Widget.prototype.exportCsv = function () {
        if (!this.csv || !this.csv.length) { DD.toast('Nothing to export yet.', 'info'); return; }
        var name = (this.def.title || this.def.type).replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase() || 'widget';
        download(name + '.csv', this.csv);
    };

    /* ---------------- dashboard (grid) ---------------- */

    function Dashboard(grid, layout, opts) {
        this.grid = grid;
        this.layout = layout;
        this.dataUrl = opts.dataUrl;
        this.saveUrl = opts.saveUrl;
        this.previewUrl = opts.previewUrl;
        this.widgetTypes = opts.widgetTypes || {};
        this.widgetSchemas = opts.widgetSchemas || {};
        this.staticTypes = opts.staticTypes || [];
        this.onChange = opts.onChange || function () {};
        this.save = opts.save || function () {};
        this.keepLastRender = !!opts.keepLastRender;
        this.widgets = [];
        this.editing = false;
        this.render();
        var self = this;
        this.timer = setInterval(function () { self.widgets.forEach(function (w) { w.tick(); }); }, 5000);
    }

    Dashboard.prototype.positions = function () {
        var out = {};
        this.widgets.forEach(function (w) { out[w.def.id] = Object.assign({}, w.pos); });
        return out;
    };

    Dashboard.prototype.render = function () {
        var self = this;
        this.widgets.forEach(function (w) { w.destroyCharts(); });
        this.grid.replaceChildren();
        var positions = this.layout.layout || {};
        this.widgets = (this.layout.widgets || []).map(function (def) {
            var pos = Object.assign({ x: 0, y: 0, w: 6, h: 4, min_w: 1, min_h: 1, max_w: COLUMNS, max_h: 20 }, positions[def.id] || {});
            return new Widget(self, def, pos);
        });
        this.sortDom();
    };

    Dashboard.prototype.sortDom = function () {
        var self = this;
        this.widgets.slice().sort(function (a, b) { return a.pos.y - b.pos.y || a.pos.x - b.pos.x; })
            .forEach(function (w) { self.grid.appendChild(w.el); });
    };

    Dashboard.prototype.loadAll = function (opts) {
        return Promise.all(this.widgets.map(function (w) { return w.load(opts); }));
    };

    Dashboard.prototype.destroy = function () {
        clearInterval(this.timer);
        this.widgets.forEach(function (w) { w.destroyCharts(); });
        this.grid.replaceChildren();
    };

    /* ---- edit mode ---- */

    function overlaps(a, b) {
        return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
    }

    Dashboard.prototype.settle = function (moved) {
        // Push widgets that collide with the moved one down, then float everything up (like gridstack).
        var others = this.widgets.filter(function (w) { return w !== moved; });
        var placed = moved ? [moved.pos] : [];
        others.sort(function (a, b) { return a.pos.y - b.pos.y || a.pos.x - b.pos.x; });
        others.forEach(function (w) {
            var p = w.pos;
            p.y = 0;
            while (placed.some(function (q) { return overlaps(p, q); })) { p.y++; }
            placed.push(p);
        });
        if (moved) {
            // the moved widget may also float up into a gap above it
            var mp = moved.pos;
            var rest = others.map(function (w) { return w.pos; });
            while (mp.y > 0 && !rest.some(function (q) { return overlaps({ x: mp.x, y: mp.y - 1, w: mp.w, h: mp.h }, q); })) { mp.y--; }
        }
        this.widgets.forEach(function (w) { w.place(); });
        this.sortDom();
    };

    Dashboard.prototype.cell = function () {
        var rect = this.grid.getBoundingClientRect();
        return { col: (rect.width + GAP) / COLUMNS, row: ROW_HEIGHT + GAP };
    };

    Dashboard.prototype.setEditing = function (on) {
        var self = this;
        this.editing = on;
        this.widgets.forEach(function (w) {
            if (w.gearBtn) { w.gearBtn.hidden = !on; }
            if (w.copyBtn) { w.copyBtn.hidden = !on; }
            if (w.removeBtn) { w.removeBtn.hidden = !on; }
            if (w.resizer) { w.resizer.hidden = !on; }
            if (on && !w.dragBound) { self.bindDrag(w); }
        });
    };

    Dashboard.prototype.bindDrag = function (w) {
        var self = this;
        w.dragBound = true;
        function start(evt, mode) {
            if (!self.editing || evt.button > 0 || window.matchMedia('(max-width: 767.98px)').matches) { return; }
            if (mode === 'move' && evt.target.closest('button')) { return; }
            evt.preventDefault();
            var origin = { x: evt.clientX, y: evt.clientY, pos: Object.assign({}, w.pos) };
            var cell = self.cell();
            w.el.classList.add('is-dragging');
            function move(e) {
                var dx = Math.round((e.clientX - origin.x) / cell.col);
                var dy = Math.round((e.clientY - origin.y) / cell.row);
                var p = w.pos;
                if (mode === 'move') {
                    p.x = Math.max(0, Math.min(COLUMNS - p.w, origin.pos.x + dx));
                    p.y = Math.max(0, origin.pos.y + dy);
                } else {
                    p.w = Math.max(p.min_w || 1, Math.min(p.max_w || COLUMNS, COLUMNS - p.x, origin.pos.w + dx));
                    p.h = Math.max(p.min_h || 1, Math.min(p.max_h || 20, origin.pos.h + dy));
                }
                w.place();
            }
            function end() {
                document.removeEventListener('pointermove', move);
                document.removeEventListener('pointerup', end);
                document.removeEventListener('pointercancel', end);
                w.el.classList.remove('is-dragging');
                self.settle(w);
                if (mode === 'resize') { w.destroyCharts(); w.load(); }
                self.onChange();
            }
            document.addEventListener('pointermove', move);
            document.addEventListener('pointerup', end);
            document.addEventListener('pointercancel', end);
        }
        w.header.addEventListener('pointerdown', function (e) { start(e, 'move'); });
        w.resizer.addEventListener('pointerdown', function (e) { start(e, 'resize'); });
        w.header.tabIndex = -1;
        w.el.addEventListener('keydown', function (e) {
            if (!self.editing || !e.altKey) { return; }
            var p = w.pos;
            var moves = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
            if (!moves[e.key]) { return; }
            e.preventDefault();
            if (e.shiftKey) {
                p.w = Math.max(p.min_w || 1, Math.min(p.max_w || COLUMNS, COLUMNS - p.x, p.w + moves[e.key][0]));
                p.h = Math.max(p.min_h || 1, Math.min(p.max_h || 20, p.h + moves[e.key][1]));
            } else {
                p.x = Math.max(0, Math.min(COLUMNS - p.w, p.x + moves[e.key][0]));
                p.y = Math.max(0, p.y + moves[e.key][1]);
            }
            self.settle(w);
            self.onChange();
        });
    };

    Dashboard.prototype.removeWidget = function (w) {
        w.destroyCharts();
        w.el.remove();
        this.widgets = this.widgets.filter(function (x) { return x !== w; });
        this.layout.widgets = this.layout.widgets.filter(function (d) { return d.id !== w.def.id; });
        this.settle(null);
        this.onChange();
    };

    Dashboard.prototype.duplicateWidget = function (w) {
        var size = Object.assign({}, w.pos);
        var bottom = this.widgets.reduce(function (m, item) { return Math.max(m, item.pos.y + item.pos.h); }, 0);
        var isBreak = w.def.type === 'section_break';
        var newTitle = isBreak ? (w.def.title || '') : ((w.def.title || '') + ' (Copy)');
        var def = {
            id: uuid(),
            type: w.def.type,
            title: newTitle,
            config: JSON.parse(JSON.stringify(w.def.config || {})),
            refresh_interval: w.def.refresh_interval || 0
        };
        var pos = {
            x: 0, y: bottom, w: size.w || 6, h: size.h || 4,
            min_w: size.min_w || 1, min_h: size.min_h || 1, max_w: size.max_w || COLUMNS, max_h: size.max_h || 20
        };
        this.layout.widgets.push(def);
        var copy = new Widget(this, def, pos);
        copy.unsaved = true;
        this.widgets.push(copy);
        this.grid.appendChild(copy.el);
        this.setEditing(true);
        copy.load();
        copy.el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        this.onChange();
    };

    function openWidgetSettingsModal(opts) {
        var dlg = document.getElementById('dd-dash-widget-settings');
        var form = document.getElementById('dd-dash-widget-settings-form');
        var container = document.getElementById('dd-dash-widget-settings-fields');
        if (!dlg || !form || !container) { return; }
        container.replaceChildren();

        var schema = (opts.schemas && opts.schemas[opts.type]) || [];
        var cfg = opts.config || {};

        schema.forEach(function (field) {
            var row = el('div', 'dd-form-group', null, { style: 'margin-bottom: 1rem;' });
            var label = el('label', 'dd-label', field.label);
            label.style.display = 'block';
            label.style.marginBottom = '0.25rem';
            label.style.fontWeight = '500';
            row.appendChild(label);

            var val;
            if (field.key === 'title') {
                val = opts.title !== undefined ? opts.title : '';
            } else if (field.key === 'refresh_interval') {
                val = opts.refresh_interval !== undefined ? opts.refresh_interval : (field.default || 0);
            } else {
                val = cfg[field.key] !== undefined ? cfg[field.key] : (field.default !== undefined ? field.default : '');
            }

            if (field.kind === 'text') {
                var input = el('input', 'dd-input dd-input--sm');
                input.type = 'text';
                input.name = field.key;
                input.value = val;
                input.style.width = '100%';
                row.appendChild(input);
            } else if (field.kind === 'number') {
                var numInput = el('input', 'dd-input dd-input--sm');
                numInput.type = 'number';
                numInput.name = field.key;
                if (val !== '' && val !== null && val !== undefined) { numInput.value = val; }
                if (field.min !== undefined && field.min !== null) { numInput.min = field.min; }
                if (field.max !== undefined && field.max !== null) { numInput.max = field.max; }
                numInput.style.width = '100%';
                row.appendChild(numInput);
            } else if (field.kind === 'select') {
                var sel = el('select', 'dd-select dd-select--sm');
                sel.name = field.key;
                sel.style.width = '100%';
                (field.choices || []).forEach(function (c) {
                    var opt = el('option', null, c[1]);
                    opt.value = c[0];
                    if (String(c[0]) === String(val)) { opt.selected = true; }
                    sel.appendChild(opt);
                });
                row.appendChild(sel);
            } else if (field.kind === 'bool') {
                var chkBox = el('input');
                chkBox.type = 'checkbox';
                chkBox.name = field.key;
                chkBox.checked = Boolean(val);
                chkBox.style.marginRight = '0.5rem';
                row.replaceChildren();
                var boolLabel = el('label', 'dd-label');
                boolLabel.appendChild(chkBox);
                boolLabel.appendChild(document.createTextNode(field.label));
                row.appendChild(boolLabel);
            } else if (field.kind === 'filters') {
                var filterArea = el('textarea', 'dd-input dd-input--sm');
                filterArea.name = field.key;
                filterArea.rows = 4;
                filterArea.style.width = '100%';
                filterArea.style.fontFamily = 'monospace';
                filterArea.style.fontSize = '0.85rem';
                filterArea.placeholder = 'e.g. {"severity": "Critical", "status_any": "Active"}';
                filterArea.value = (val && Object.keys(val).length > 0) ? JSON.stringify(val, null, 2) : '';
                row.appendChild(filterArea);
                var help = el('small', 'text-text-muted', 'Filter criteria as JSON object (e.g. status_any, severity, active, verified).');
                help.style.display = 'block';
                help.style.marginTop = '0.25rem';
                row.appendChild(help);
            }
            container.appendChild(row);
        });

        function cleanup() {
            form.removeEventListener('submit', onSubmit);
            dlg.removeEventListener('close', cleanup);
        }

        function onSubmit(e) {
            e.preventDefault();

            var formData = new FormData(form);
            var updatedConfig = Object.assign({}, cfg);
            var title = opts.title || '';
            var refresh_interval = opts.refresh_interval || 0;
            var hasError = false;

            for (var i = 0; i < schema.length; i++) {
                var field = schema[i];
                var key = field.key;
                if (key === 'title') {
                    title = formData.get('title') || '';
                } else if (key === 'refresh_interval') {
                    refresh_interval = Number(formData.get('refresh_interval')) || 0;
                } else if (field.kind === 'bool') {
                    updatedConfig[key] = formData.get(key) !== null;
                } else if (field.kind === 'number') {
                    var raw = formData.get(key);
                    if (raw !== null && raw !== '') {
                        updatedConfig[key] = Number(raw);
                    } else {
                        delete updatedConfig[key];
                    }
                } else if (field.kind === 'filters') {
                    var text = (formData.get(key) || '').trim();
                    if (text) {
                        try {
                            var parsed = JSON.parse(text);
                            if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
                                throw new Error('Filters must be a JSON object');
                            }
                            updatedConfig[key] = parsed;
                        } catch (err) {
                            DD.toast('Invalid JSON in ' + field.label + ': ' + err.message, 'error');
                            hasError = true;
                        }
                    } else {
                        updatedConfig[key] = {};
                    }
                } else {
                    var strVal = formData.get(key);
                    if (strVal !== null && strVal !== '') {
                        updatedConfig[key] = strVal;
                    } else {
                        delete updatedConfig[key];
                    }
                }
            }

            if (hasError) {
                return;
            }

            cleanup();
            dlg.close();
            if (typeof opts.onSave === 'function') {
                opts.onSave(updatedConfig, title, refresh_interval);
            }
        }

        cleanup();
        form.addEventListener('submit', onSubmit);
        dlg.addEventListener('close', cleanup);
        // Cancel and X: wireDialogs handles them only inside #dd-dash-root, and the report block page has none.
        // Bound once per dialog; closing an already closed dialog does nothing, so a page with both is safe.
        if (!dlg.hasAttribute('data-dash-close-wired')) {
            dlg.setAttribute('data-dash-close-wired', '');
            dlg.addEventListener('click', function (e) {
                if (e.target.closest('[data-dash-close]')) { dlg.close(); }
            });
        }
        dlg.showModal();
    }
    DD.openWidgetSettings = openWidgetSettingsModal;

    Dashboard.prototype.openSettings = function (w) {
        var self = this;
        openWidgetSettingsModal({
            type: w.def.type,
            title: w.def.title,
            refresh_interval: w.def.refresh_interval,
            config: w.def.config,
            schemas: this.widgetSchemas,
            onSave: function (updatedConfig, title, refresh_interval) {
                w.def.config = updatedConfig;
                w.def.title = title;
                w.def.refresh_interval = refresh_interval;
                var meta = self.widgetTypes[w.def.type] || { icon: 'fas fa-square', label: w.def.type };
                var titleSpan = w.header.querySelector('.dd-dash-widget__title span');
                if (titleSpan) {
                    titleSpan.textContent = w.def.title || meta.label;
                }
                w.el.setAttribute('aria-label', w.def.title || meta.label);

                w.unsaved = true;
                w.destroyCharts();
                w.load();
                self.onChange();

                if (typeof self.save === 'function') {
                    var saved = self.save();
                    // save() has already reported a failure in a toast
                    if (saved && saved.catch) { saved.catch(function () {}); }
                }
            }
        });
    };

    Dashboard.prototype.addWidget = function (item) {
        var size = item.size || {};
        var bottom = this.widgets.reduce(function (m, w) { return Math.max(m, w.pos.y + w.pos.h); }, 0);
        var def = { id: uuid(), type: item.type, title: item.title, config: JSON.parse(JSON.stringify(item.config || {})), refresh_interval: 0 };
        var pos = {
            x: 0, y: bottom, w: size.w || 6, h: size.h || 4,
            min_w: size.min_w || 1, min_h: size.min_h || 1, max_w: size.max_w || COLUMNS, max_h: size.max_h || 20
        };
        this.layout.widgets.push(def);
        var w = new Widget(this, def, pos);
        w.unsaved = true;
        this.widgets.push(w);
        this.grid.appendChild(w.el);
        this.setEditing(true);
        w.load();
        w.el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        this.onChange();
    };

    Dashboard.prototype.snapshot = function () {
        var self = this;
        return {
            widgets: this.widgets.map(function (w) { return w.def; }),
            layout: self.positions()
        };
    };

    /* ---------------- page wiring ---------------- */

    function readJSON(id) {
        var node = document.getElementById(id);
        if (!node) { return null; }
        try { return JSON.parse(node.textContent); } catch (e) { return null; }
    }

    function wireDialogs(root) {
        root.addEventListener('click', function (e) {
            var opener = e.target.closest('[data-dash-open]');
            if (opener) {
                var dlg = document.getElementById(opener.getAttribute('data-dash-open'));
                if (dlg && dlg.showModal && !dlg.open) {
                    closeMenu();
                    dlg.showModal();
                    var first = dlg.querySelector('input:not([type=hidden]):not([readonly]), select, button:not([data-dash-close])');
                    if (first && opener.getAttribute('data-dash-open') !== 'dd-dash-manage') { first.focus(); }
                    dlg.dispatchEvent(new CustomEvent('dd:dash-open'));
                }
                return;
            }
            var closer = e.target.closest('[data-dash-close]');
            if (closer) { closer.closest('dialog').close(); return; }
            var rename = e.target.closest('[data-dash-rename]');
            if (rename) {
                var form = document.getElementById(rename.getAttribute('data-dash-rename'));
                form.hidden = !form.hidden;
                if (!form.hidden) { form.querySelector('input[name=name]').select(); }
            }
        });
        root.querySelectorAll('dialog').forEach(function (dlg) {
            dlg.addEventListener('click', function (e) { if (e.target === dlg) { dlg.close(); } });
        });
        root.addEventListener('submit', function (e) {
            var msg = e.target.getAttribute('data-dash-confirm');
            if (msg && !window.confirm(msg)) { e.preventDefault(); }
        });
    }

    var menuBtn = null;
    var menu = null;

    function closeMenu() {
        if (menu && !menu.hidden) { menu.hidden = true; menuBtn.setAttribute('aria-expanded', 'false'); }
    }

    function wirePicker() {
        menuBtn = document.getElementById('dd-dash-picker');
        menu = document.getElementById('dd-dash-picker-menu');
        if (!menuBtn || !menu) { return; }
        function items() { return Array.prototype.slice.call(menu.querySelectorAll('.dd-menu__item')); }
        menuBtn.addEventListener('click', function () {
            var open = menu.hidden;
            menu.hidden = !open;
            menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
            if (open) { (menu.querySelector('.is-active') || items()[0]).focus(); }
        });
        menu.addEventListener('keydown', function (e) {
            var list = items();
            var i = list.indexOf(document.activeElement);
            if (e.key === 'ArrowDown') { e.preventDefault(); list[(i + 1) % list.length].focus(); }
            if (e.key === 'ArrowUp') { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
            if (e.key === 'Escape') { closeMenu(); menuBtn.focus(); }
        });
        document.addEventListener('click', function (e) {
            if (!menu.hidden && !menu.contains(e.target) && !menuBtn.contains(e.target)) { closeMenu(); }
        });
    }

    function wireTv(config) {
        var dlg = document.getElementById('dd-dash-tv') || document.getElementById('cc-tv');
        if (!dlg) { return; }
        var input = document.getElementById('dd-dash-tv-url');
        var open = document.getElementById('dd-dash-tv-open');
        function build() {
            var sceneChecked = dlg.querySelector('input[name=tv-scene]:checked');
            var layoutIds = Array.prototype.slice.call(dlg.querySelectorAll('input[name=tv-layout]:checked')).map(function (c) { return c.value; });
            var params = new URLSearchParams();
            if (sceneChecked) { params.set('scene', 'command-center'); }
            if (layoutIds.length) { params.set('layouts', layoutIds.join(',')); }
            var rotEl = document.getElementById('dd-dash-tv-rotate');
            var refEl = document.getElementById('dd-dash-tv-refresh');
            var thEl = document.getElementById('dd-dash-tv-theme');
            if (rotEl) { params.set('rotate', rotEl.value); }
            if (refEl) { params.set('refresh', refEl.value); }
            if (thEl) { params.set('theme', thEl.value); }
            var kioskUrl = config.kioskUrl || '/dashboard-v2/kiosk';
            var url = new URL(kioskUrl + '?' + params.toString(), window.location.href).href;
            if (input) { input.value = url; }
            if (open) { open.href = url; }
        }
        dlg.addEventListener('change', build);
        dlg.addEventListener('dd:dash-open', build);
        var copyBtn = document.getElementById('dd-dash-tv-copy');
        if (copyBtn) {
            copyBtn.addEventListener('click', function () {
                build();
                if (navigator.clipboard) {
                    navigator.clipboard.writeText(input.value).then(function () { DD.toast('Wall URL copied.', 'success'); }, function () { input.select(); });
                } else { input.select(); }
            });
        }
    }

    function wirePalette(config, dash) {
        var addDlg = document.getElementById('dd-dash-add');
        if (addDlg) {
            addDlg.querySelectorAll('[data-dash-add-tab]').forEach(function (tabBtn) {
                tabBtn.addEventListener('click', function () {
                    var target = tabBtn.getAttribute('data-dash-add-tab');
                    addDlg.querySelectorAll('[data-dash-add-tab]').forEach(function (b) { b.classList.remove('is-active'); });
                    tabBtn.classList.add('is-active');
                    addDlg.querySelectorAll('.dd-dash-add-panel').forEach(function (p) { p.hidden = true; });
                    var panel = document.getElementById('dd-dash-add-' + target);
                    if (panel) { panel.hidden = false; }
                });
            });
        }

        var typesGrid = document.getElementById('dd-dash-types-grid');
        if (typesGrid && config.widgetTypes) {
            typesGrid.replaceChildren();
            Object.keys(config.widgetTypes).forEach(function (type) {
                var meta = config.widgetTypes[type] || { icon: 'fas fa-square', label: type };
                var b = el('button');
                b.type = 'button';
                b.appendChild(icon(meta.icon));
                var text = el('span');
                text.appendChild(el('span', null, meta.label));
                text.appendChild(el('small', null, type));
                b.appendChild(text);
                b.addEventListener('click', function () {
                    if (addDlg) { addDlg.close(); }
                    dash.addWidget({
                        type: type,
                        title: meta.label,
                        config: {}
                    });
                });
                typesGrid.appendChild(b);
            });
        }

        var host = document.getElementById('dd-dash-palette');
        if (!host) { return; }
        host.replaceChildren();
        var groups = {};
        (config.palette || []).forEach(function (item) { (groups[item.template] = groups[item.template] || []).push(item); });
        Object.keys(groups).forEach(function (name) {
            host.appendChild(el('h3', 'dd-dash-manage__cat', name));
            var grid = el('div', 'dd-dash-palette');
            groups[name].forEach(function (item) {
                var b = el('button');
                b.type = 'button';
                var meta = config.widgetTypes[item.type] || { icon: 'fas fa-square', label: item.type };
                b.appendChild(icon(meta.icon));
                var text = el('span');
                text.appendChild(el('span', null, item.title || meta.label));
                text.appendChild(el('small', null, meta.label));
                b.appendChild(text);
                b.addEventListener('click', function () {
                    if (addDlg) { addDlg.close(); }
                    dash.addWidget(item);
                });
                grid.appendChild(b);
            });
            host.appendChild(grid);
        });
    }

    function page() {
        var root = document.getElementById('dd-dash-root');
        if (!root) { return; }
        var layout = readJSON('dd-dash-layout');
        var config = readJSON('dd-dash-config') || {};
        wireDialogs(root);
        wirePicker();
        wireTv(config);
        var grid = document.getElementById('dd-dash-grid');
        if (!layout || !grid) { return; }
        var empty = document.getElementById('dd-dash-empty');
        var editBtn = document.getElementById('dd-dash-edit');
        var editbar = document.getElementById('dd-dash-editbar');
        var dirty = false;
        var original = JSON.stringify({ widgets: layout.widgets, layout: layout.layout });
        var dash = new Dashboard(grid, layout, {
            dataUrl: config.dataUrl,
            saveUrl: config.saveUrl,
            previewUrl: config.previewUrl,
            widgetTypes: config.widgetTypes,
            widgetSchemas: config.widgetSchemas,
            staticTypes: config.staticTypes,
            onChange: function () { dirty = true; empty.hidden = dash.widgets.length > 0; },
            save: function () {
                var snap = dash.snapshot();
                return DD.fetchJSON(config.saveUrl, { method: 'POST', body: { widgets: snap.widgets, layout: snap.layout, updated: layout.updated } })
                    .then(function (res) {
                        Object.assign(layout, res.layout);
                        original = JSON.stringify({ widgets: layout.widgets, layout: layout.layout });
                        dirty = false;
                        dash.widgets.forEach(function (w) { w.unsaved = false; });
                        DD.toast(res.message || 'Layout saved.', 'success');
                    })
                    .catch(function (err) {
                        DD.toast((err.data && err.data.message) || err.message, 'error');
                        throw err;
                    });
            }
        });
        dash.loadAll();
        wirePalette(config, dash);

        document.getElementById('dd-dash-refresh-all').addEventListener('click', function () {
            dash.widgets.forEach(function (w) { w.load(); });
        });
        document.getElementById('dd-dash-print').addEventListener('click', function () { window.print(); });

        function setEditing(on) {
            dash.setEditing(on);
            root.classList.toggle('dd-dash-edit', on);
            editbar.hidden = !on;
            editBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
            if (on) { empty.hidden = true; } else { empty.hidden = dash.widgets.length > 0; }
        }
        function cancelEdit() {
            if (dirty && !window.confirm('Discard your unsaved layout changes?')) { return; }
            var saved = JSON.parse(original);
            layout.widgets = saved.widgets;
            layout.layout = saved.layout;
            dirty = false;
            setEditing(false);
            dash.render();
            dash.loadAll();
        }
        editBtn.addEventListener('click', function () { if (dash.editing) { cancelEdit(); } else { setEditing(true); } });
        root.querySelectorAll('[data-dash-edit-start]').forEach(function (b) { b.addEventListener('click', function () { setEditing(true); }); });
        document.getElementById('dd-dash-edit-cancel').addEventListener('click', cancelEdit);
        document.getElementById('dd-dash-edit-save').addEventListener('click', function () {
            var btn = this;
            btn.disabled = true;
            dash.save()
                .then(function () {
                    setEditing(false);
                    dash.render();
                    dash.loadAll();
                })
                .catch(function () { /* save() has already reported it in a toast; stay in edit mode */ })
                .finally(function () {
                    btn.disabled = false;
                });
        });
        window.addEventListener('beforeunload', function (e) { if (dash.editing && dirty) { e.preventDefault(); e.returnValue = ''; } });
        if (config.startEditing) { setEditing(true); }
        window.DDDashboards.current = dash;
    }

    /* ---------------- kiosk ---------------- */

    function kiosk() {
        var cfg = readJSON('dd-dash-kiosk');
        var grid = document.getElementById('dd-dash-grid');
        if (!cfg || !grid || cfg.wallManaged) { return; }
        var titleEl = document.getElementById('dd-kiosk-title');
        var updatedEl = document.getElementById('dd-kiosk-updated');
        var clockEl = document.getElementById('dd-kiosk-clock');
        var index = 0;
        var dash = null;
        function show(i) {
            var layout = cfg.layouts[i];
            if (!layout) { return; }
            if (dash) { dash.destroy(); }
            titleEl.textContent = layout.name;
            dash = new Dashboard(grid, JSON.parse(JSON.stringify(layout)), { dataUrl: cfg.dataUrls[layout.id], widgetTypes: cfg.widgetTypes, staticTypes: cfg.staticTypes });
            dash.loadAll().then(stamp);
        }
        function stamp() { updatedEl.textContent = 'updated ' + new Date().toLocaleTimeString(); }
        function clock() { clockEl.textContent = new Date().toLocaleTimeString(); }
        show(0);
        clock();
        setInterval(clock, 1000);
        if (cfg.rotate && cfg.layouts.length > 1) {
            setInterval(function () { index = (index + 1) % cfg.layouts.length; show(index); }, cfg.rotate * 1000);
        }
        if (cfg.refresh) {
            setInterval(function () { if (dash) { dash.loadAll().then(stamp); } }, cfg.refresh * 1000);
        }
    }

    window.DDDashboards = {
        mount: function (grid, layout, opts) { var d = new Dashboard(grid, layout, opts || {}); d.loadAll(); return d; },
        refresh: function (dash) {
            if (dash && dash.loadAll) { return dash.loadAll(); }
            if (window.DDDashboards.current) { return window.DDDashboards.current.loadAll(); }
            return Promise.resolve();
        },
        kiosk: kiosk,
        renderers: R
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { page(); kiosk(); });
    } else { page(); kiosk(); }
})();
