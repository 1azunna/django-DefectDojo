/*
 * Threat model page: the data-flow diagram (one column per trust boundary, component boxes, arrows labelled with
 * the protocol; boundary-crossing flows dashed in var(--dd-danger)), the component filter on the Threats table,
 * the version select, the Regenerate dialog and progress polling while a run is in progress.
 * Data arrives through json_script and is rendered with textContent only.
 */
(function () {
    "use strict";
    var SVG = "http://www.w3.org/2000/svg";
    var BOX_W = 170, BOX_H = 44, COL_GAP = 80, ROW_GAP = 28, PAD = 24, HEAD = 34;

    function el(name, attrs, text) {
        var node = document.createElementNS(SVG, name);
        Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
        if (text !== undefined) { node.textContent = text; }
        return node;
    }

    function truncate(text, max) {
        text = String(text || "");
        return text.length > max ? text.slice(0, max - 1) + "…" : text;
    }

    function filterThreats(componentId) {
        var rows = document.querySelectorAll("#pro-tm-threat-table tbody tr[data-tm-targets]");
        rows.forEach(function (row) {
            var targets = (row.getAttribute("data-tm-targets") || "").split(" ");
            row.hidden = componentId !== null && targets.indexOf(componentId) === -1;
        });
        var clear = document.querySelector("[data-tm-clear-filter]");
        if (clear) { clear.hidden = componentId === null; }
    }

    function drawDiagram(host, data) {
        var boundaries = (data.boundaries || []).slice();
        var columns = boundaries.map(function (b) { return {id: b.id, name: b.name, items: []}; });
        var byBoundary = {};
        columns.forEach(function (c) { byBoundary[c.id] = c; });
        (data.components || []).forEach(function (component) {
            var column = byBoundary[component.trust_boundary];
            if (column) { column.items.push(component); }
        });
        var rows = Math.max(1, Math.max.apply(null, columns.map(function (c) { return c.items.length; }).concat([1])));
        var width = PAD * 2 + Math.max(1, columns.length) * BOX_W + Math.max(0, columns.length - 1) * COL_GAP;
        var height = PAD * 2 + HEAD + rows * BOX_H + (rows - 1) * ROW_GAP;
        var svg = el("svg", {width: width, height: height, viewBox: "0 0 " + width + " " + height});
        var defs = el("defs");
        ["dfd-arrow", "dfd-arrow-cross"].forEach(function (id) {
            var marker = el("marker", {id: id, viewBox: "0 0 10 10", refX: 10, refY: 5, markerWidth: 7, markerHeight: 7,
                                        orient: "auto-start-reverse"});
            marker.appendChild(el("path", {d: "M 0 0 L 10 5 L 0 10 z",
                                           fill: id === "dfd-arrow" ? "var(--dd-muted)" : "var(--dd-danger)"}));
            defs.appendChild(marker);
        });
        svg.appendChild(defs);
        var centres = {};
        columns.forEach(function (column, index) {
            var x = PAD + index * (BOX_W + COL_GAP);
            svg.appendChild(el("rect", {x: x - 10, y: PAD - 8, width: BOX_W + 20, height: height - PAD * 2 + 16, rx: 8,
                                        fill: "none", stroke: "var(--dd-line)", "stroke-dasharray": "4 3"}));
            svg.appendChild(el("text", {x: x + BOX_W / 2, y: PAD + 12, "text-anchor": "middle", "font-size": 12,
                                        "font-weight": 600, fill: "var(--dd-muted)"}, truncate(column.name, 26)));
            column.items.forEach(function (component, row) {
                var y = PAD + HEAD + row * (BOX_H + ROW_GAP);
                var group = el("g", {tabindex: 0, role: "button", "data-component": component.id, style: "cursor: pointer"});
                group.appendChild(el("title", {}, component.name + " (" + component.kind + ")"));
                group.appendChild(el("rect", {x: x, y: y, width: BOX_W, height: BOX_H, rx: 6, fill: "var(--dd-card-bg)",
                                              stroke: "var(--dd-accent)"}));
                group.appendChild(el("text", {x: x + BOX_W / 2, y: y + 19, "text-anchor": "middle", "font-size": 12,
                                              fill: "var(--dd-text)"}, truncate(component.name, 24)));
                group.appendChild(el("text", {x: x + BOX_W / 2, y: y + 34, "text-anchor": "middle", "font-size": 10,
                                              fill: "var(--dd-muted)"}, truncate(component.kind, 26)));
                var select = function () { filterThreats(component.id); };
                group.addEventListener("click", select);
                group.addEventListener("keydown", function (event) {
                    if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); }
                });
                svg.appendChild(group);
                centres[component.id] = {x: x, y: y};
            });
        });
        (data.flows || []).forEach(function (flow) {
            var a = centres[flow.source], b = centres[flow.target];
            if (!a || !b) { return; }
            var leftToRight = a.x <= b.x;
            var x1 = a.x === b.x ? a.x + BOX_W : (leftToRight ? a.x + BOX_W : a.x);
            var x2 = a.x === b.x ? b.x + BOX_W : (leftToRight ? b.x : b.x + BOX_W);
            var y1 = a.y + BOX_H / 2, y2 = b.y + BOX_H / 2;
            var cross = Boolean(flow.crosses_boundary);
            var path = a.x === b.x
                ? "M " + x1 + " " + y1 + " C " + (x1 + 40) + " " + y1 + ", " + (x2 + 40) + " " + y2 + ", " + x2 + " " + y2
                : "M " + x1 + " " + y1 + " L " + x2 + " " + y2;
            svg.appendChild(el("path", {d: path, fill: "none", "stroke-width": 1.5,
                                        stroke: cross ? "var(--dd-danger)" : "var(--dd-muted)",
                                        "stroke-dasharray": cross ? "6 4" : "none",
                                        "marker-end": "url(#" + (cross ? "dfd-arrow-cross" : "dfd-arrow") + ")"}));
            svg.appendChild(el("text", {x: (x1 + x2) / 2 + (a.x === b.x ? 44 : 0), y: (y1 + y2) / 2 - 4,
                                        "text-anchor": "middle", "font-size": 10,
                                        fill: cross ? "var(--dd-danger)" : "var(--dd-muted)"},
                               truncate(flow.protocol, 18)));
        });
        host.appendChild(svg);
    }

    document.addEventListener("DOMContentLoaded", function () {
        var source = document.getElementById("pro-tm-dfd-data");
        var host = document.querySelector("[data-tm-dfd]");
        if (source && host) {
            try { drawDiagram(host, JSON.parse(source.textContent)); } catch (error) { host.textContent = ""; }
        }
        var clear = document.querySelector("[data-tm-clear-filter]");
        if (clear) { clear.addEventListener("click", function () { filterThreats(null); }); }
        var select = document.querySelector("[data-tm-version]");
        if (select) {
            select.addEventListener("change", function () {
                var url = new URL(window.location.href);
                url.searchParams.set("version", select.value);
                window.location.assign(url.toString());
            });
        }
        document.querySelectorAll("[data-dialog-open]").forEach(function (button) {
            button.addEventListener("click", function () {
                var dialog = document.getElementById(button.getAttribute("data-dialog-open"));
                if (dialog && dialog.showModal) { dialog.showModal(); }
            });
        });
        document.querySelectorAll("[data-dialog-close]").forEach(function (button) {
            button.addEventListener("click", function () {
                var dialog = button.closest("dialog");
                if (dialog) { dialog.close(); }
            });
        });
        if (document.querySelector("[data-tm-poll]")) {
            window.setTimeout(function () { window.location.reload(); }, 5000);
        }
    });
}());
