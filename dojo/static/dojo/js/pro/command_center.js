/*
 * Command Center (Home and the TV kiosk).
 *
 * Draws Pro's scene from the scene JSON (contract version 1): the header (updated time, history scrubber,
 * window, Present on TV), the brief, the stage (top sources, the posture-score ring around the
 * Processed / Unique / Actionable rings, outcomes, receipts), the KPI strip and the accessible numbers table.
 * The first scene is server-rendered into #cc-scene; window and history changes fetch config.sceneUrl.
 * Every node is built with createElement / textContent; nothing from the data is parsed as HTML.
 */
(function () {
    'use strict';

    var root = document.getElementById('cc-root');
    var DD = window.DDPro;
    if (!root || !DD) { return; }

    function readJSON(id) {
        var node = document.getElementById(id);
        if (!node) { return null; }
        try { return JSON.parse(node.textContent); } catch (e) { return null; }
    }

    var config = readJSON('cc-config') || {};
    var scene = readJSON('cc-scene');
    if (!scene) { return; }
    var kiosk = !!config.kiosk;
    var reduced = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    if (reduced) { document.documentElement.classList.add('cc-reduced-motion'); }

    var SVGNS = 'http://www.w3.org/2000/svg';
    var VW = 1108, VH = 518, CX = 554, CY = 259;
    var EM = '—';
    var SEV = ['Critical', 'High', 'Medium', 'Low', 'Info'];
    var SEV_SLUG = { Critical: 'critical', High: 'high', Medium: 'medium', Low: 'low', Info: 'info' };
    var SEV_LETTER = { Critical: 'C', High: 'H', Medium: 'M', Low: 'L', Info: 'I' };
    var WEIGHTS = [['severity_burden', 'Open severity burden', 300], ['sla_posture', 'SLA posture', 200],
        ['coverage_confidence', 'Coverage confidence', 200], ['exploit_pressure', 'Exploit pressure', 150],
        ['automation_health', 'Automation health', 150]];
    var state = { window: scene.window_days, asOf: scene.live ? null : scene.as_of, req: 0, first: true };

    /* ---------------- small helpers ---------------- */

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = text; }
        return node;
    }

    function svg(tag, attrs, cls) {
        var node = document.createElementNS(SVGNS, tag);
        if (attrs) { Object.keys(attrs).forEach(function (k) { node.setAttribute(k, attrs[k]); }); }
        if (cls) { node.setAttribute('class', cls); }
        return node;
    }

    function isNum(v) { return typeof v === 'number' && isFinite(v); }
    function num(v) { return DD.fmt.number(v); }
    function q(sel) { return root.querySelector(sel); }
    function clear(node) { while (node && node.firstChild) { node.removeChild(node.firstChild); } }
    function r2(v) { return Math.round(v * 100) / 100; }

    function place(node, x, y, w) {
        node.style.left = (x / VW * 100) + '%';
        node.style.top = (y / VH * 100) + '%';
        if (w !== undefined) { node.style.width = (w / VW * 100) + '%'; }
        return node;
    }

    function sourceLabel(m) {
        if (!m) { return 'Unavailable'; }
        return m.availability === 'live' ? 'Live' : (m.availability === 'ledger' ? 'From the ledger' : 'Unavailable');
    }

    function changeText(m) {
        if (!m || m.availability === 'unavailable') { return 'unavailable'; }
        if (m.delta === null || m.delta === undefined) { return 'no baseline yet'; }
        if (m.delta === 0) { return 'unchanged'; }
        return (m.delta > 0 ? 'up ' : 'down ') + num(Math.abs(m.delta));
    }

    function ago(iso) {
        if (!iso) { return EM; }
        var sec = (Date.now() - new Date(iso).getTime()) / 1000;
        if (!isFinite(sec)) { return EM; }
        if (sec < 3600) { return Math.max(1, Math.round(sec / 60)) + 'm ago'; }
        if (sec < 86400) { return Math.round(sec / 3600) + 'h ago'; }
        return Math.round(sec / 86400) + 'd ago';
    }

    function clock(iso) {
        var d = iso ? new Date(iso) : new Date();
        try { return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true }); } catch (e) { return d.toTimeString().slice(0, 8); }
    }

    /* A metric's value as a node: the number, or an em dash carrying the reason. */
    function valueNode(m, format, cls) {
        if (!m || m.value === null || m.value === undefined) {
            var dash = el('span', 'dd-unavailable' + (cls ? ' ' + cls : ''));
            dash.title = (m && m.reason) || 'Not available';
            return dash;
        }
        return el('span', cls || '', (format || num)(m.value));
    }

    function countUp(node, target, format) {
        format = format || num;
        if (!isNum(target) || reduced || !state.first || target === 0) { node.textContent = format(target); return; }
        var start = performance.now(), duration = 750;
        var integer = Math.round(target) === target;
        function frame(now) {
            var t = Math.min(1, (now - start) / duration);
            var eased = 1 - Math.pow(1 - t, 3);
            var v = target * eased;
            node.textContent = format(t < 1 ? (integer ? Math.round(v) : Math.round(v * 10) / 10) : target);
            if (t < 1) { requestAnimationFrame(frame); }
        }
        node.textContent = format(0);
        requestAnimationFrame(frame);
    }

    /* ---------------- drills ---------------- */

    function openDrill(drill) {
        if (!drill || kiosk) { return; }
        if (drill.kind === 'list' && drill.url) { window.location.href = drill.url; return; }
        if ((drill.kind === 'drawer' || drill.kind === 'posture_why') && drill.url) {
            DD.drawer.open(drill.url, { title: drill.label || '', width: drill.kind === 'posture_why' ? '30rem' : '' });
        }
    }

    function door(cls, drill, label) {
        var node = el('button', 'cc-door' + (cls ? ' ' + cls : ''));
        node.type = 'button';
        if (label) { node.setAttribute('aria-label', label); }
        if (kiosk) { node.tabIndex = -1; node.setAttribute('aria-disabled', 'true'); return node; }
        if (drill) {
            node.addEventListener('click', function () { openDrill(drill); });
        } else {
            node.setAttribute('aria-disabled', 'true');
        }
        return node;
    }

    function svgDoor(group, drill, label) {
        if (kiosk) { return group; }
        group.setAttribute('role', 'button');
        group.setAttribute('tabindex', '0');
        if (label) { group.setAttribute('aria-label', label); }
        if (!drill) { group.setAttribute('aria-disabled', 'true'); return group; }
        group.addEventListener('click', function () { openDrill(drill); });
        group.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDrill(drill); }
        });
        return group;
    }

    /* ---------------- hover cards ---------------- */

    var card = el('div', 'dd-hovercard cc-card');
    card.id = 'cc-card';
    card.setAttribute('role', 'tooltip');
    card.hidden = true;
    document.body.appendChild(card);
    var hideTimer = null;

    function hideCard() { card.hidden = true; }
    function scheduleHide() { clearTimeout(hideTimer); hideTimer = setTimeout(hideCard, 180); }
    card.addEventListener('mouseenter', function () { clearTimeout(hideTimer); });
    card.addEventListener('mouseleave', scheduleHide);
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') { hideCard(); } });

    function spark(points) {
        var values = (points || []).filter(isNum);
        if (values.length < 2) { return null; }
        var min = Math.min.apply(null, values), max = Math.max.apply(null, values);
        var n = points.length, node = svg('svg', { viewBox: '0 0 120 30', width: '120', height: '30', 'aria-hidden': 'true' }, 'cc-spark');
        var seg = [];
        function flush() { if (seg.length > 1) { node.appendChild(svg('polyline', { points: seg.join(' ') })); } seg = []; }
        points.forEach(function (v, i) {
            if (!isNum(v)) { flush(); return; }
            var x = 2 + i * (116 / Math.max(1, n - 1));
            var y = max === min ? 15 : 28 - (v - min) / (max - min) * 26;
            seg.push(r2(x) + ',' + r2(y));
        });
        flush();
        return node;
    }

    function renderCard(spec) {
        clear(card);
        card.appendChild(el('div', 'cc-card__title', spec.title));
        var dl = el('dl', 'cc-card__rows');
        (spec.rows || []).forEach(function (row) {
            dl.appendChild(el('dt', '', row.label));
            var dd = el('dd', row.cls ? 'cc-val--' + row.cls : '');
            var unavailable = row.value === null || row.value === undefined;
            if (unavailable) {
                var dash = el('span', 'dd-unavailable');
                dash.title = row.reason || 'Not available';
                dd.appendChild(dash);
            } else if (row.drill && !kiosk) {
                var b = el('button', 'cc-card__door', String(row.value));
                b.type = 'button';
                b.setAttribute('aria-label', row.label + ': ' + row.value + ', open the list');
                b.addEventListener('click', function () { hideCard(); openDrill(row.drill); });
                dd.appendChild(b);
            } else {
                dd.textContent = String(row.value);
            }
            dl.appendChild(dd);
        });
        card.appendChild(dl);
        if (spec.note) { card.appendChild(el('p', 'cc-card__note', spec.note)); }
        var line = spec.spark ? spark(spec.spark) : null;
        if (line) { card.appendChild(line); }
    }

    function positionCard(target, align) {
        var rect = target.getBoundingClientRect();
        card.style.left = '0px';
        card.style.top = '0px';
        var cw = card.offsetWidth, ch = card.offsetHeight;
        var left = align === 'end' ? rect.right - cw : rect.left;
        left = Math.max(8, Math.min(left, document.documentElement.clientWidth - cw - 8));
        var top = rect.bottom + 8;
        if (top + ch > window.innerHeight - 8 && rect.top - ch - 8 > 0) { top = rect.top - ch - 8; }
        card.style.left = (left + window.scrollX) + 'px';
        card.style.top = (top + window.scrollY) + 'px';
    }

    function attachCard(target, build, align) {
        function show() {
            clearTimeout(hideTimer);
            var spec = build();
            if (!spec) { return; }
            renderCard(spec);
            card.hidden = false;
            positionCard(target, align);
        }
        target.addEventListener('mouseenter', show);
        target.addEventListener('mouseleave', scheduleHide);
        target.addEventListener('focus', show);
        target.addEventListener('blur', scheduleHide);
        if (!target.getAttribute('aria-describedby')) { target.setAttribute('aria-describedby', 'cc-card'); }
    }

    function sevChips(bySeverity, levels) {
        var wrap = el('span', 'cc-sevs');
        var label = [];
        (levels || ['Critical', 'High', 'Medium', 'Low']).forEach(function (sev) {
            var m = bySeverity && bySeverity[sev];
            var item = el('span', 'cc-sev');
            item.appendChild(el('b', 'cc-sev__tag cc-sev__tag--' + SEV_SLUG[sev], SEV_LETTER[sev])).setAttribute('aria-hidden', 'true');
            item.appendChild(valueNode(m));
            wrap.appendChild(item);
            label.push(sev + ' ' + (m && isNum(m.value) ? num(m.value) : EM));
        });
        wrap.setAttribute('role', 'img');
        wrap.setAttribute('aria-label', label.join(', '));
        return wrap;
    }

    /* ---------------- geometry ---------------- */

    function polar(r, deg) {
        var a = (deg - 90) * Math.PI / 180;
        return [r2(CX + r * Math.cos(a)), r2(CY + r * Math.sin(a))];
    }

    /* An annular sector with rounded ends, clockwise from a0 to a1 (degrees, 0 = top). */
    function annular(rOut, rIn, a0, a1) {
        var cap = r2((rOut - rIn) / 2);
        var large = (a1 - a0) > 180 ? 1 : 0;
        var p0 = polar(rOut, a0), p1 = polar(rOut, a1), p2 = polar(rIn, a1), p3 = polar(rIn, a0);
        return 'M ' + p0.join(' ') + ' A ' + rOut + ' ' + rOut + ' 0 ' + large + ' 1 ' + p1.join(' ') +
            ' A ' + cap + ' ' + cap + ' 0 0 1 ' + p2.join(' ') +
            ' A ' + rIn + ' ' + rIn + ' 0 ' + large + ' 0 ' + p3.join(' ') +
            ' A ' + cap + ' ' + cap + ' 0 0 1 ' + p0.join(' ') + ' Z';
    }

    function arc(r, a0, a1, reverse) {
        var large = (a1 - a0) > 180 ? 1 : 0;
        var p0 = polar(r, a0), p1 = polar(r, a1);
        return reverse
            ? 'M ' + p1.join(' ') + ' A ' + r + ' ' + r + ' 0 ' + large + ' 0 ' + p0.join(' ')
            : 'M ' + p0.join(' ') + ' A ' + r + ' ' + r + ' 0 ' + large + ' 1 ' + p1.join(' ');
    }

    function curve(x0, y0, x1, y1) {
        var dx = (x1 - x0) * 0.3;
        return 'M ' + r2(x0) + ' ' + r2(y0) + ' C ' + r2(x0 + dx) + ' ' + r2(y0) + ' ' + r2(x1 - dx) + ' ' + r2(y1) + ' ' + r2(x1) + ' ' + r2(y1);
    }

    /* ---------------- header ---------------- */

    var scrub = q('[data-cc-scrub]');
    var historyDays = config.historyDays || 365;

    function isoDaysAgo(days) {
        var d = new Date(config.today + 'T00:00:00');
        d.setDate(d.getDate() - days);
        var m = String(d.getMonth() + 1).padStart(2, '0'), day = String(d.getDate()).padStart(2, '0');
        return d.getFullYear() + '-' + m + '-' + day;
    }

    function daysBetween(iso) {
        var a = new Date(config.today + 'T00:00:00'), b = new Date(iso + 'T00:00:00');
        return Math.round((a - b) / 86400000);
    }

    function renderHeader(s) {
        var updated = q('[data-cc-updated]');
        if (updated) { updated.textContent = (kiosk ? 'updated ' : 'Updated ') + clock(s.generated_at); }
        var pill = q('[data-cc-asof]');
        if (pill) {
            pill.hidden = !!s.live;
            pill.classList.toggle('cc-pill--missing', s.availability === 'unavailable');
            var text = q('[data-cc-asof-text]');
            if (text && !s.live) {
                var what = s.availability === 'unavailable' ? 'no ledger for this day'
                    : (s.score && s.score.reconstructed ? 'reconstructed, no live state' : 'from the ledger');
                text.textContent = 'as of ' + s.as_of + ': ' + what;
            }
        }
        if (scrub) {
            var back = s.live ? 0 : daysBetween(s.as_of);
            scrub.value = String(historyDays - back);
            var label = s.live ? 'Today, Live' : s.as_of;
            scrub.setAttribute('aria-valuetext', label);
            scrub.title = label;
            scrub.setAttribute('aria-label', 'History: ' + label);
            var today = q('[data-cc-today]');
            if (today) { today.classList.toggle('is-live', !!s.live); }
        }
        root.querySelectorAll('[data-cc-window]').forEach(function (a) {
            var on = Number(a.getAttribute('data-cc-window')) === s.window_days;
            a.classList.toggle('is-active', on);
            a.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
        updateWallUrl();
    }

    /* ---------------- brief ---------------- */

    function renderBrief(s) {
        var box = q('[data-cc-brief]');
        if (!box) { return; }
        clear(box);
        box.classList.toggle('cc-brief--single', !s.brief || !s.brief.length);
        if (!s.brief || !s.brief.length) {
            if (kiosk) { box.hidden = true; return; }
            var only = el('div', 'dd-card cc-brief__card cc-brief__card--static');
            only.appendChild(el('span', 'cc-brief__text', 'Replaying a past day; the brief describes now.'));
            box.appendChild(only);
            return;
        }
        box.hidden = false;
        s.brief.forEach(function (item) {
            var node;
            if (kiosk) {
                node = el('div', 'dd-card cc-brief__card cc-brief__card--static');
            } else if (!item.drill) {
                node = el('div', 'dd-card cc-brief__card cc-brief__card--static');
            } else if (item.drill.kind === 'list') {
                node = el('a', 'dd-card cc-brief__card');
                node.href = item.drill.url;
            } else {
                node = el('button', 'dd-card cc-brief__card');
                node.type = 'button';
                node.addEventListener('click', function () { openDrill(item.drill); });
            }
            node.title = item.text;
            var door = !kiosk && item.drill;
            if (door) { node.setAttribute('aria-label', item.text + ' Open the evidence.'); }
            node.appendChild(el('span', 'cc-brief__text', item.text));
            if (door) { node.appendChild(el('span', 'cc-brief__more', 'Open the evidence')).setAttribute('aria-hidden', 'true'); }
            box.appendChild(node);
        });
    }

    /* ---------------- stage ---------------- */

    var SRC_TOP = 62.97, SRC_STEP = 52.72, SRC_X = 207.53, RING_X = 387.06;
    var OUT_X0 = 720.94, OUT_X1 = 901.16;
    var OUTCOME_ROWS = [
        ['needs_attention', 'Needs Attention', 117.33], ['in_progress', 'In Progress', 168.9],
        ['mitigated_with_controls', 'Mitigated With Controls', 289.77], ['resolved', 'Resolved', 341.35],
        ['accepted_risk', 'Accepted Risk', 392.92]
    ];
    var RINGS = [
        { key: 'ingested', r: 137.19, size: 15.57, label: 'Processed', sub: 'All Sources', halo: [50.86, 38.7], numY: 253.82 },
        { key: 'unique', r: 87.36, size: 17.3, label: 'Unique', sub: 'After Dedupe', halo: [53.28, 40.17], numY: 254.44 },
        { key: 'actionable', r: 28.55, size: 23.36, label: 'Actionable', sub: 'Ready to Work', halo: [71.94, 45.32], numY: 256.62 }
    ];
    var RING_TH = 6.92, SEG_GAP_PX = 11;
    var beamCount = 0;

    function gradient(defs, id, x0, x1, cls, fromOpacity, toOpacity) {
        var g = svg('linearGradient', { id: id, gradientUnits: 'userSpaceOnUse', x1: x0, y1: 0, x2: x1, y2: 0 });
        g.appendChild(svg('stop', { offset: '0', 'stop-opacity': fromOpacity }, cls));
        g.appendChild(svg('stop', { offset: '1', 'stop-opacity': toOpacity }, cls));
        defs.appendChild(g);
    }

    function ribbon(layer, defs, d, id, x0, x1, cls, fromOpacity, toOpacity) {
        gradient(defs, id, x0, x1, 'cc-ribbon-stop--' + cls, fromOpacity, toOpacity);
        layer.appendChild(svg('path', { d: d, stroke: 'url(#' + id + ')' }, 'cc-ribbon cc-ribbon--' + cls));
        if (!reduced) {
            var beam = svg('path', { d: d }, 'cc-beam');
            beam.style.animationDelay = (-(beamCount * 0.61) % 4.2).toFixed(2) + 's';
            beamCount += 1;
            layer.appendChild(beam);
        }
    }

    function drawScore(g, s) {
        var score = s.score || {};
        var comps = (score.components && score.components.length) ? score.components
            : WEIGHTS.map(function (w) { return { key: w[0], label: w[1], weight: w[2], points: null }; });
        var rOut = 173, rIn = 155.7, start = 25.2, span = 309.6, gap = 8;
        var avail = span - gap * (comps.length - 1);
        var tracks = svg('g', null, 'cc-score__tracks'), fills = svg('g', null, 'cc-score__fills');
        var caps = svg('g', null, 'cc-score__captions'), defs = svg('defs');
        var a = start;
        comps.forEach(function (c) {
            var sweep = avail * c.weight / 1000;
            tracks.appendChild(svg('path', { d: annular(rOut, rIn, a, a + sweep) }, 'cc-track'));
            if (isNum(c.points) && c.points > 0) {
                var ratio = Math.min(1, c.points / c.weight);
                var tone = ratio >= 0.8 ? 'ok' : (ratio >= 0.6 ? 'warn' : 'danger');
                fills.appendChild(svg('path', { d: annular(rOut, rIn, a, a + sweep * ratio) }, 'cc-fill cc-fill--' + tone + ' cc-glow'));
            }
            var mid = a + sweep / 2, bottom = mid > 90 && mid < 270;
            var id = 'cc-cap-' + c.key;
            defs.appendChild(svg('path', { id: id, d: arc(bottom ? 183.03 : 178.19, a, a + sweep, bottom), fill: 'none' }));
            var text = svg('text', null, 'cc-caption');
            var tp = svg('textPath', { href: '#' + id, startOffset: '50%', 'text-anchor': 'middle' });
            tp.textContent = (isNum(c.points) ? Math.round(c.points) : EM) + '/' + c.weight + ' ' + c.label.toLowerCase();
            text.appendChild(tp);
            caps.appendChild(text);
            a += sweep + gap;
        });
        g.appendChild(defs);
        g.appendChild(tracks);
        g.appendChild(fills);
        g.appendChild(caps);

        var label = svg('g', null, 'cc-score__label');
        if (score.most_lost) {
            var r1 = svg('text', { x: CX, y: 71.58, 'text-anchor': 'middle' }, 'cc-reason');
            r1.textContent = 'Most points lost to ' + score.most_lost.label.toLowerCase();
            var r2t = svg('text', { x: CX, y: 82.61, 'text-anchor': 'middle' }, 'cc-reason');
            r2t.textContent = score.most_lost.lost + ' of ' + score.most_lost.weight;
            label.appendChild(r1);
            label.appendChild(r2t);
        } else if (score.availability === 'unavailable') {
            var miss = svg('text', { x: CX, y: 82.61, 'text-anchor': 'middle' }, 'cc-reason');
            miss.textContent = score.reason || 'No ledger for this day';
            label.appendChild(miss);
        }
        var big = svg('text', { x: CX, y: 102.12, 'text-anchor': 'middle' });
        var n = svg('tspan', null, 'cc-score__num');
        var of = svg('tspan', null, 'cc-score__of');
        of.textContent = ' /1000';
        big.appendChild(n);
        big.appendChild(of);
        if (score.band) {
            var band = svg('tspan', null, 'cc-score__band cc-score__band--' + score.band);
            band.textContent = ' · ' + score.band_label;
            big.appendChild(band);
        }
        label.appendChild(big);
        if (isNum(score.value)) { countUp(n, score.value, String); } else { n.textContent = EM; }
        g.appendChild(svg('circle', { cx: CX, cy: CY, r: 164.35 }, 'cc-hit'));
        g.appendChild(label);
        var aria = isNum(score.value)
            ? 'Posture score ' + score.value + ' of 1000, ' + score.band_label + '. Open the score breakdown.'
            : 'Posture score unavailable.';
        svgDoor(g, score.drill, aria);
        g.setAttribute('class', 'cc-score cc-score-door');
    }

    function ringSegments(s, key) {
        if (key === 'ingested') {
            return (s.sources || []).map(function (src) { return { value: src.volume, cls: 'source', label: src.label }; });
        }
        if (key === 'unique') {
            var by = (s.flow.unique && s.flow.unique.by_severity) || {};
            return SEV.map(function (sev) { return { value: by[sev] ? by[sev].value : 0, cls: SEV_SLUG[sev], label: sev }; });
        }
        var risk = (s.flow.actionable && s.flow.actionable.by_risk) || {};
        return [['Urgent', 'urgent'], ['Needs Action', 'needs-action']].map(function (pair) {
            return { value: risk[pair[0]] ? risk[pair[0]].value : 0, cls: pair[1], label: pair[0] };
        });
    }

    function ringCard(s, key) {
        var f = s.flow, m = f[key];
        if (key === 'ingested') {
            return { title: 'Processed', rows: [
                { label: 'Discovered in Window', value: isNum(m.value) ? num(m.value) : null, drill: m.drill },
                { label: 'Change', value: changeText(m) },
                { label: 'Sources', value: num((s.sources || []).length) },
                { label: 'Source', value: sourceLabel(m) }
            ], note: 'Every finding discovered in the window, from every scanner, before deduplication.' };
        }
        if (key === 'unique') {
            var rows = SEV.map(function (sev) {
                var x = m.by_severity && m.by_severity[sev];
                return { label: sev, value: x && isNum(x.value) ? num(x.value) : null, drill: x && x.drill };
            });
            rows.push({ label: 'Change', value: changeText(m) }, { label: 'Source', value: sourceLabel(m) });
            return { title: 'Unique', rows: rows, note: 'Discovered in the window and not a duplicate of another finding.' };
        }
        var risk = m.by_risk || {};
        var spec = { title: 'Actionable', rows: [
            { label: 'Urgent', value: risk.Urgent && isNum(risk.Urgent.value) ? num(risk.Urgent.value) : null, drill: risk.Urgent && risk.Urgent.drill, reason: m.reason },
            { label: 'Needs Action', value: risk['Needs Action'] && isNum(risk['Needs Action'].value) ? num(risk['Needs Action'].value) : null, drill: risk['Needs Action'] && risk['Needs Action'].drill, reason: m.reason },
            { label: 'Source', value: sourceLabel(m) }
        ], note: m.definition || m.reason || '', spark: m.sparkline };
        return spec;
    }

    function drawRings(g, s) {
        RINGS.forEach(function (ring) {
            var m = s.flow[ring.key] || {};
            var group = svg('g', null, 'cc-ring cc-ring--' + ring.key);
            var gapHalf = Math.asin(Math.min(1, (ring.halo[1] / 2 + 3) / ring.r)) * 180 / Math.PI;
            var capDeg = (RING_TH / 2) / ring.r * 180 / Math.PI;
            var start = 270 + gapHalf + capDeg, end = 630 - gapHalf - capDeg;
            var rOut = r2(ring.r + RING_TH / 2), rIn = r2(ring.r - RING_TH / 2);
            group.appendChild(svg('path', { d: annular(rOut, rIn, start, end) }, 'cc-ring-track'));
            var segs = ringSegments(s, ring.key).filter(function (x) { return isNum(x.value) && x.value > 0; });
            var total = segs.reduce(function (t, x) { return t + x.value; }, 0);
            if (total > 0 && m.availability !== 'unavailable') {
                var gapDeg = SEG_GAP_PX / ring.r * 180 / Math.PI;
                var room = (end - start) - gapDeg * (segs.length - 1);
                var a = start;
                segs.forEach(function (seg) {
                    var sweep = Math.max(0.0001, room * seg.value / total);
                    var p = svg('path', { d: annular(rOut, rIn, a, a + sweep) }, 'cc-arc cc-arc--' + seg.cls + ' cc-glow');
                    var t = svg('title');
                    t.textContent = seg.label + ': ' + num(seg.value);
                    p.appendChild(t);
                    group.appendChild(p);
                    a += sweep + gapDeg;
                });
            }
            var x = r2(CX - ring.r);
            var d = svg('g', null, 'cc-ring-door');
            d.appendChild(svg('rect', { x: r2(x - ring.halo[0] / 2), y: r2(CY + 0.6 - ring.halo[1] / 2), width: ring.halo[0], height: ring.halo[1], rx: 4 }, 'cc-ring__halo'));
            var number = svg('text', { x: x, y: ring.numY, 'text-anchor': 'middle', 'font-size': ring.size }, 'cc-ring__num');
            d.appendChild(number);
            var lab = svg('text', { x: x, y: ring.numY + 12.54, 'text-anchor': 'middle' }, 'cc-ring__label');
            lab.textContent = ring.label;
            d.appendChild(lab);
            var sub = svg('text', { x: x, y: ring.numY + 20.6, 'text-anchor': 'middle' }, 'cc-ring__sub');
            sub.textContent = ring.sub;
            d.appendChild(sub);
            if (isNum(m.value)) { countUp(number, m.value); } else { number.textContent = EM; }
            var aria = ring.label + ', ' + ring.sub + ': ' + (isNum(m.value) ? num(m.value) + ' findings, ' + changeText(m) : 'unavailable');
            svgDoor(d, m.drill, aria);
            if (!kiosk) { attachCard(d, function () { return ringCard(scene, ring.key); }); }
            group.appendChild(d);
            g.appendChild(group);
        });
    }

    function sourceCard(src) {
        var rows = [
            { label: 'State', value: src.state === 'ok' ? 'reporting' : (src.state === 'warn' ? 'failed imports in the window' : (src.detail || 'silent')),
              cls: src.state === 'ok' ? 'ok' : (src.state === 'warn' ? 'warn' : 'down') },
            { label: 'Last Import', value: src.last_seen ? ago(src.last_seen) : 'never' },
            { label: 'Imports in Window', value: num(src.records) },
            { label: 'Failed Imports', value: src.errors, reason: src.errors_reason },
            { label: 'Share of Volume', value: DD.fmt.pct(src.share, 1, { ratio: true }) }
        ];
        return { title: src.label, rows: rows, note: src.folded ? src.folded.join(', ') : null };
    }

    function drawSources(layer, ribbons, defs, s) {
        var title = place(el('div', 'cc-zone'), 16, 29, 182);
        title.appendChild(el('span', '', 'Top Sources'));
        layer.appendChild(title);
        var sources = s.sources || [];
        if (!sources.length) {
            var empty = place(el('div', 'cc-zone'), 16, 240, 182);
            empty.style.textTransform = 'none';
            empty.style.letterSpacing = '0';
            empty.textContent = 'No imports in this window';
            layer.appendChild(empty);
            return;
        }
        var n = sources.length;
        sources.forEach(function (src, i) {
            var y = SRC_TOP + i * SRC_STEP;
            var host = place(el('div', 'cc-src'), 16, y - 21, 182);
            var b = door('', src.drill, src.label + ': ' + num(src.volume) + ' findings, ' + (src.state === 'ok' ? 'reporting' : (src.detail || src.state)));
            var numNode = el('span', 'cc-src__num');
            countUp(numNode, src.volume);
            b.appendChild(numNode);
            var cap = el('span', 'cc-src__cap');
            cap.appendChild(el('span', 'cc-dot cc-dot--' + src.state)).setAttribute('aria-hidden', 'true');
            cap.appendChild(el('span', 'cc-src__label', src.label));
            b.appendChild(cap);
            host.appendChild(b);
            if (!kiosk) { attachCard(b, function () { return sourceCard(src); }); }
            layer.appendChild(host);
            var yEnd = CY + (i - (n - 1) / 2) * 14.2;
            ribbon(ribbons, defs, curve(SRC_X, y, RING_X, yEnd), 'cc-fade-src-' + i, SRC_X, RING_X, src.state, 0.95, 0.2);
        });
    }

    function outcomeCard(s, key) {
        var o = s.outcomes[key] || {};
        var source = { label: 'Source', value: sourceLabel(o) };
        function v(m) { return m && isNum(m.value) ? num(m.value) : null; }
        if (key === 'needs_attention') {
            var parts = o.parts || {};
            return { title: 'Needs Attention', rows: [
                { label: 'Past SLA, Critical or High', value: v(parts.past_sla_critical_high), drill: parts.past_sla_critical_high && parts.past_sla_critical_high.drill, reason: o.reason },
                { label: 'Known Exploited', value: v(parts.known_exploited), drill: parts.known_exploited && parts.known_exploited.drill, reason: o.reason },
                source], spark: parts.past_sla_critical_high && parts.past_sla_critical_high.sparkline };
        }
        if (key === 'in_progress') {
            var p = o.parts || {};
            return { title: 'In Progress', rows: [
                { label: 'Under Review', value: v(p.under_review), drill: p.under_review && p.under_review.drill, reason: o.reason },
                { label: 'Review Claimed', value: v(p.claimed), reason: (p.claimed && p.claimed.reason) || o.reason },
                { label: 'With a Ticket', value: v(p.ticketed), drill: p.ticketed && p.ticketed.drill, reason: (p.ticketed && p.ticketed.reason) || o.reason },
                source] };
        }
        if (key === 'mitigated_with_controls') {
            return { title: 'Mitigated With Controls', rows: [
                { label: 'Findings Covered', value: isNum(o.findings) ? num(o.findings) : null, reason: o.reason }, source],
                note: 'Risk acceptances whose decision is Mitigate: compensating controls reduce the risk.' };
        }
        if (key === 'resolved') {
            return { title: 'Resolved', rows: [
                { label: 'Verified Closes', value: isNum(o.verified) ? num(o.verified) : null, reason: o.reason },
                { label: 'Change', value: changeText(o) }, source], spark: o.sparkline };
        }
        return { title: 'Accepted Risk', rows: [
            { label: 'Findings Covered', value: isNum(o.findings) ? num(o.findings) : null, reason: o.reason },
            { label: 'Expire Within 30 Days', value: v(o.expiring_30d), drill: o.expiring_30d && o.expiring_30d.drill, reason: o.reason },
            { label: 'Past Expiration, Unhandled', value: v(o.overdue), drill: o.overdue && o.overdue.drill, reason: o.reason },
            source] };
    }

    function drawOutcomes(layer, ribbons, defs, s) {
        var title = place(el('div', 'cc-zone'), 911, 45, 182);
        title.appendChild(el('span', '', 'Outcomes'));
        layer.appendChild(title);
        layer.appendChild(place(el('div', 'cc-group', 'Active'), 911, 75));
        layer.appendChild(place(el('div', 'cc-group', 'Mitigated'), 911, 248));
        OUTCOME_ROWS.forEach(function (row, i) {
            var key = row[0], m = s.outcomes[key] || {};
            var host = place(el('div', 'cc-out'), 911, row[2] - 26.3, 173);
            var b = door('', m.drill, row[1] + ': ' + (isNum(m.value) ? num(m.value) : 'unavailable') + ', ' + changeText(m));
            var line = el('span', '');
            if (isNum(m.value)) {
                var n = el('span', 'cc-out__num');
                n.style.display = 'inline';
                countUp(n, m.value);
                line.appendChild(n);
            } else {
                var dash = valueNode(m, null, 'cc-out__num');
                dash.style.display = 'inline';
                line.appendChild(dash);
            }
            if (key === 'resolved' && isNum(m.delta) && m.delta !== 0) {
                line.appendChild(el('span', 'cc-out__delta' + (m.delta < 0 ? ' cc-out__delta--down' : ''),
                    (m.delta > 0 ? '▲ ' : '▼ ') + num(Math.abs(m.delta)) + ', ' + s.window_days + 'd'));
            }
            line.style.display = 'block';
            b.appendChild(line);
            b.appendChild(el('span', 'cc-out__label', row[1]));
            host.appendChild(b);
            if (!kiosk) { attachCard(b, function () { return outcomeCard(scene, key); }, 'end'); }
            layer.appendChild(host);
            var yStart = 252 + i * 6;
            ribbon(ribbons, defs, curve(OUT_X0, yStart, OUT_X1, row[2]), 'cc-fade-out-' + key, OUT_X0, OUT_X1, 'outcome', 0.2, 0.9);
        });
        var fam = s.families || {};
        [['active', 206], ['mitigated', 430]].forEach(function (pair) {
            var by = fam[pair[0]] && fam[pair[0]].by_severity;
            if (!by || !Object.keys(by).length) { return; }
            var host = place(el('div', ''), 911, pair[1], 173);
            host.appendChild(sevChips(by));
            layer.appendChild(host);
        });
    }

    function drawReceipts(layer, s) {
        var gaps = s.flow.gaps || {};
        var row = place(el('div', 'cc-receipts'), 0, 454);
        row.style.width = '100%';
        var matched = gaps.matched_existing || {};
        var a = door('', matched.drill, 'Matched existing findings on import: ' + (isNum(matched.value) ? num(matched.value) : 'unavailable') + '. Open the receipts.');
        a.appendChild(el('span', 'cc-receipts__mark', '↳'));
        var t = el('span', '');
        t.appendChild(valueNode(matched, null, 'cc-strong'));
        t.lastChild.style.fontWeight = '700';
        t.appendChild(document.createTextNode(' matched existing on import'));
        a.appendChild(t);
        if (!kiosk) { a.appendChild(el('span', 'cc-receipts__tag', 'receipts')); }
        row.appendChild(a);
        var rules = gaps.rules_removed || {};
        var b = door('', rules.drill, 'Removed by rules: ' + (isNum(rules.value) ? num(rules.value) : 'unavailable') + '.');
        b.appendChild(el('span', 'cc-receipts__mark', '↳'));
        var t2 = el('span', '');
        t2.appendChild(valueNode(rules));
        t2.appendChild(document.createTextNode(' removed by rules, the rest unattributed'));
        b.appendChild(t2);
        if (!kiosk && rules.drill) { b.appendChild(el('span', 'cc-receipts__tag', 'receipts')); }
        if (rules.reason) { b.title = rules.reason; }
        row.appendChild(b);
        layer.appendChild(row);
    }

    function renderStage(s) {
        var svgRoot = q('[data-cc-svg]');
        var srcLayer = q('[data-cc-sources]'), outLayer = q('[data-cc-outcomes]'), recLayer = q('[data-cc-receipts-layer]');
        if (!svgRoot) { return; }
        [svgRoot, srcLayer, outLayer, recLayer].forEach(clear);
        beamCount = 0;
        var defs = svg('defs');
        var ground = svg('radialGradient', { id: 'cc-ground', cx: '50%', cy: '50%', r: '55%' });
        ground.appendChild(svg('stop', { offset: '0' }, 'cc-ground-glow'));
        ground.appendChild(svg('stop', { offset: '1', 'stop-opacity': '0' }, 'cc-ground-mid'));
        defs.appendChild(ground);
        svgRoot.appendChild(defs);
        svgRoot.appendChild(svg('rect', { x: 0, y: 0, width: VW, height: VH, fill: 'url(#cc-ground)' }));
        svgRoot.appendChild(svg('rect', { x: 15.54, y: 37.98, width: 190.99, height: 420.58, rx: 6 }, 'cc-family'));
        svgRoot.appendChild(svg('rect', { x: 902.16, y: 65.1, width: 190.3, height: 163.79, rx: 6 }, 'cc-family'));
        svgRoot.appendChild(svg('rect', { x: 902.16, y: 237.54, width: 190.3, height: 215.37, rx: 6 }, 'cc-family'));
        var ribbons = svg('g', null, 'cc-ribbons');
        svgRoot.appendChild(ribbons);
        var scoreGroup = svg('g', null, 'cc-score');
        svgRoot.appendChild(scoreGroup);
        drawScore(scoreGroup, s);
        var rings = svg('g', null, 'cc-rings');
        svgRoot.appendChild(rings);
        drawRings(rings, s);
        drawSources(srcLayer, ribbons, defs, s);
        drawOutcomes(outLayer, ribbons, defs, s);
        drawReceipts(recLayer, s);
    }

    /* ---------------- strip ---------------- */

    function stripCard(s, key) {
        var m = s.strip[key] || {};
        var assets = (s.labels && s.labels.assets) || 'Assets';
        var change = { label: 'Change', value: changeText(m) };
        var source = { label: 'Source', value: sourceLabel(m) };
        if (key === 'vulnerable_assets') {
            var never = m.never_scanned || {};
            return { title: 'Vulnerable ' + assets, rows: [
                { label: assets + ' Total', value: isNum(m.total) ? num(m.total) : null, reason: m.reason },
                { label: 'Never Scanned', value: isNum(never.value) ? num(never.value) : null, drill: never.drill, cls: never.value ? 'warn' : '', reason: never.reason },
                change, source], spark: m.sparkline };
        }
        if (key === 'active') {
            var rows = SEV.map(function (sev) {
                var x = m.by_severity && m.by_severity[sev];
                return { label: sev, value: x && isNum(x.value) ? num(x.value) : null, drill: x && x.drill, reason: m.reason };
            });
            rows.push(change, source);
            return { title: 'Active Findings', rows: rows, spark: m.sparkline };
        }
        if (key === 'mttr') {
            var mr = SEV.map(function (sev) {
                var d = m.by_severity ? m.by_severity[sev] : null;
                return { label: sev, value: isNum(d) ? DD.fmt.number(d, { digits: 1 }) + ' days' : null, reason: 'Nothing at this severity was resolved in the window' };
            });
            mr.push({ label: 'Resolved in Window', value: isNum(m.resolved) ? num(m.resolved) : null }, source);
            return { title: 'MTTR', rows: mr, note: 'Mean time from discovery to mitigation for findings resolved in the window.' };
        }
        if (key === 'auto_handled') {
            var actions = (s.automation && s.automation.actions) || [];
            function action(k) { return actions.filter(function (x) { return x.key === k; })[0] || {}; }
            var total = s.automation ? s.automation.total : {};
            return { title: 'Automation', rows: [
                { label: 'Rules Closed', value: isNum(action('closed').value) ? num(action('closed').value) : null, reason: action('closed').reason },
                { label: 'Rules Marked Duplicate', value: isNum(action('duplicate').value) ? num(action('duplicate').value) : null, reason: action('duplicate').reason },
                { label: 'Rules Notified', value: isNum(action('notified').value) ? num(action('notified').value) : null, reason: action('notified').reason },
                { label: 'Total by Rules', value: total && isNum(total.value) ? num(total.value) : null, reason: total && total.reason },
                { label: 'Manual Closures', value: isNum(m.manual_closures) ? num(m.manual_closures) : null },
                source], note: m.reason || null };
        }
        return { title: 'Scanned Within 30d', rows: [
            { label: assets + ' Total', value: isNum(m.total) ? num(m.total) : null, reason: m.reason }, change, source], spark: m.sparkline };
    }

    function renderStrip(s) {
        var box = q('[data-cc-strip]');
        if (!box) { return; }
        clear(box);
        var assets = (s.labels && s.labels.assets) || 'Assets';
        var defs = [
            ['vulnerable_assets', 'Vulnerable ' + assets], ['active', 'Active Findings'], ['mttr', 'MTTR'],
            ['auto_handled', 'Automation'], ['scanned_30d', 'Scanned Within 30d']
        ];
        defs.forEach(function (pair) {
            var key = pair[0], m = s.strip[key] || {};
            var host = el('div', 'dd-card cc-stat');
            host.setAttribute('data-stat', key);
            var aria = pair[1] + ': ' + (isNum(m.value) ? num(m.value) : 'unavailable') + ', ' + changeText(m);
            var b = door('', m.drill, aria);
            b.appendChild(el('span', 'cc-stat__label', pair[1]));
            var line = el('span', 'cc-stat__num');
            if (!isNum(m.value)) {
                line.appendChild(valueNode(m));
            } else if (key === 'vulnerable_assets' || key === 'scanned_30d') {
                var v = el('span', '');
                countUp(v, m.value);
                line.appendChild(v);
                line.appendChild(document.createTextNode(' of ' + (isNum(m.total) ? num(m.total) : EM)));
            } else if (key === 'mttr') {
                line.appendChild(document.createTextNode(DD.fmt.number(m.value, { digits: 1 })));
                line.appendChild(el('span', 'cc-stat__unit', 'days'));
            } else if (key === 'auto_handled') {
                line.appendChild(document.createTextNode(num(m.value) + '%'));
                line.appendChild(el('span', 'cc-stat__unit', 'auto-handled'));
            } else {
                var a = el('span', '');
                countUp(a, m.value);
                line.appendChild(a);
            }
            b.appendChild(line);
            var extra = el('span', 'cc-stat__extra');
            if (key === 'vulnerable_assets' && m.never_scanned && isNum(m.never_scanned.value) && m.never_scanned.value > 0) {
                extra.appendChild(el('span', 'cc-stat__hollow')).setAttribute('aria-hidden', 'true');
                extra.appendChild(el('span', '', num(m.never_scanned.value) + ' never scanned'));
            } else if (key === 'active' && m.by_severity) {
                extra.appendChild(sevChips(m.by_severity));
            } else if (key === 'auto_handled') {
                if (!isNum(m.value)) {
                    extra.textContent = 'no rules ledger';
                } else {
                    var bar = el('span', 'cc-bar');
                    var fill = el('span', '');
                    fill.style.width = Math.max(0, Math.min(100, m.value)) + '%';
                    bar.appendChild(fill);
                    extra.appendChild(bar);
                }
            }
            b.appendChild(extra);
            host.appendChild(b);
            if (!kiosk) { attachCard(b, function () { return stripCard(scene, key); }); }
            box.appendChild(host);
        });
    }

    /* ---------------- accessible table ---------------- */

    function renderTable(s) {
        var body = q('[data-cc-table-body]');
        if (!body) { return; }
        clear(body);
        function add(section, number, m, suffix) {
            var tr = el('tr', '');
            tr.appendChild(el('td', '', section));
            tr.appendChild(el('td', '', number));
            var td = el('td', 'num');
            if (!m || m.value === null || m.value === undefined) {
                var dash = el('span', 'dd-unavailable', EM);
                dash.title = (m && m.reason) || 'Not available';
                td.appendChild(dash);
            } else {
                td.textContent = (isNum(m.value) ? num(m.value) : String(m.value)) + (suffix || '');
            }
            tr.appendChild(td);
            tr.appendChild(el('td', '', changeText(m)));
            tr.appendChild(el('td', '', sourceLabel(m)));
            body.appendChild(tr);
        }
        (s.sources || []).forEach(function (src) { add('Sources', src.label, { value: src.volume, availability: src.availability }); });
        add('Flow', 'Processed', s.flow.ingested);
        add('Flow', 'Unique', s.flow.unique);
        add('Flow', 'Actionable', s.flow.actionable);
        add('Flow', 'Matched existing on import', s.flow.gaps.matched_existing);
        add('Flow', 'Removed by rules', s.flow.gaps.rules_removed);
        add('Score', 'Posture score', s.score, ' / 1000');
        (s.score.components || []).forEach(function (c) {
            add('Score', c.label, { value: Math.round(c.points), availability: s.score.availability }, ' / ' + c.weight);
        });
        add('Automation', 'Rule actions', s.automation.total);
        OUTCOME_ROWS.forEach(function (row) { add('Outcomes', row[1], s.outcomes[row[0]]); });
        var assets = (s.labels && s.labels.assets) || 'Assets';
        add('Strip', 'Vulnerable ' + assets, s.strip.vulnerable_assets);
        add('Strip', 'Active Findings', s.strip.active);
        add('Strip', 'MTTR', s.strip.mttr, ' days');
        add('Strip', 'Automation', s.strip.auto_handled, '%');
        add('Strip', 'Scanned Within 30d', s.strip.scanned_30d);
    }

    /* ---------------- render + data ---------------- */

    function render(s) {
        scene = s;
        hideCard();
        renderHeader(s);
        renderBrief(s);
        renderStage(s);
        renderStrip(s);
        renderTable(s);
        state.first = false;
    }

    function updateUrl() {
        if (kiosk || !window.history || !window.history.replaceState) { return; }
        var params = new URLSearchParams(window.location.search);
        params.set('window', String(state.window));
        if (state.asOf) { params.set('as_of', state.asOf); } else { params.delete('as_of'); }
        window.history.replaceState(null, '', window.location.pathname + '?' + params.toString());
    }

    // Resolves on failure (the toast reports it) unless called with {rethrow: true}, as the wall's refresh does.
    function load(opts) {
        var id = ++state.req;
        var params = new URLSearchParams();
        params.set('window', String(state.window));
        if (state.asOf) { params.set('as_of', state.asOf); }
        root.setAttribute('aria-busy', 'true');
        return DD.fetchJSON(config.sceneUrl + '?' + params.toString()).then(function (s) {
            if (id !== state.req) { return; }
            render(s);
            updateUrl();
        }).catch(function (err) {
            if (DD.toast) { DD.toast('The Command Center could not be refreshed. ' + (err && err.message ? err.message : ''), 'error'); }
            if (opts && opts.rethrow) { throw err; }
        }).finally(function () { if (id === state.req) { root.removeAttribute('aria-busy'); } });
    }

    /* ---------------- controls ---------------- */

    root.querySelectorAll('[data-cc-window]').forEach(function (a) {
        a.addEventListener('click', function (e) {
            e.preventDefault();
            state.window = Number(a.getAttribute('data-cc-window'));
            load();
        });
    });

    function goLive(e) {
        if (e) { e.preventDefault(); }
        state.asOf = null;
        if (scrub) { scrub.value = String(historyDays); }
        load();
    }

    if (scrub) {
        scrub.addEventListener('input', function () {
            var back = historyDays - Number(scrub.value);
            var label = back === 0 ? 'Today, Live' : isoDaysAgo(back);
            scrub.setAttribute('aria-valuetext', label);
            scrub.title = label;
        });
        scrub.addEventListener('change', function () {
            var back = historyDays - Number(scrub.value);
            state.asOf = back === 0 ? null : isoDaysAgo(back);
            load();
        });
    }
    var todayBtn = q('[data-cc-today]');
    if (todayBtn) { todayBtn.addEventListener('click', goLive); }
    var backLink = q('[data-cc-back]');
    if (backLink) { backLink.addEventListener('click', goLive); }

    /* Present on TV */
    var dialog = document.getElementById('dd-dash-tv') || document.getElementById('cc-tv');
    function wallUrl() {
        if (!config.kioskUrl) { return ''; }
        var params = new URLSearchParams();
        ['rotate', 'refresh', 'theme'].forEach(function (name) {
            var field = dialog && dialog.querySelector('[data-cc-tv-field="' + name + '"]');
            if (field) { params.set(name, field.value); }
        });
        if (dialog) {
            var sceneChecked = dialog.querySelector('input[name=tv-scene]:checked');
            if (sceneChecked) { params.set('scene', 'command-center'); }
            var layoutIds = Array.prototype.slice.call(dialog.querySelectorAll('input[name=tv-layout]:checked')).map(function (c) { return c.value; });
            if (layoutIds.length) { params.set('layouts', layoutIds.join(',')); }
        } else {
            params.set('scene', 'command-center');
        }
        return config.kioskUrl + '?' + params.toString();
    }
    function updateWallUrl() {
        if (!dialog) { return; }
        var url = wallUrl();
        var input = dialog.querySelector('[data-cc-tv-url]');
        if (input) { input.value = url; }
        var open = dialog.querySelector('[data-cc-tv-open]');
        if (open) { open.href = url; }
    }
    if (dialog) {
        dialog.querySelectorAll('[data-cc-tv-field], input[type=checkbox]').forEach(function (f) { f.addEventListener('change', updateWallUrl); });
        var copy = dialog.querySelector('[data-cc-tv-copy]');
        if (copy) {
            copy.addEventListener('click', function () {
                var url = wallUrl();
                var done = function () { if (DD.toast) { DD.toast('Wall link copied', 'success'); } };
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(url).then(done, function () {
                        var input = dialog.querySelector('[data-cc-tv-url]');
                        if (input) { input.select(); }
                    });
                } else {
                    var input = dialog.querySelector('[data-cc-tv-url]');
                    if (input) { input.select(); }
                }
            });
        }
        var opener = q('[data-cc-tv-open-dialog]');
        if (opener) {
            opener.addEventListener('click', function () {
                updateWallUrl();
                if (dialog.showModal) { dialog.showModal(); } else { dialog.setAttribute('open', ''); }
            });
        }
    }

    /* Kiosk: clock and periodic refresh */
    if (kiosk && !config.wallManaged) {
        var clockNode = q('[data-cc-clock]');
        var tick = function () {
            if (!clockNode) { return; }
            try { clockNode.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true }); } catch (e) { /* ignore */ }
        };
        tick();
        setInterval(tick, 1000);
        var every = Math.max(60, Number(config.refresh) || 300) * 1000;
        setInterval(function () { if (!document.hidden) { load(); } }, every);
    }

    render(scene);

    window.DDCommandCenter = {
        refresh: function () { return load({ rethrow: true }); },
        render: render
    };
})();
