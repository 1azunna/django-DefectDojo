/*
 * Attack Surface pages: progressive enhancements over the server-rendered pages.
 *
 * Location detail page:
 *  - Open Findings Severity Breakdown (doughnut, "Total: N" in the centre) and Open Findings Monthly (one line per
 *    severity), drawn with DDPro.chart from the page's #pro-as-metrics json_script.
 *  - Affected Open Findings: row selection ("N Selected" bar), select-all on the page, and the Bulk Edit
 *    "Reference Status" form, which refuses to submit without a status.
 *  - A table loaded into a card that ran past the statement timeout answers 503 with a message: it is swapped in
 *    (htmx leaves error responses out by default).
 *
 * All Dependencies:
 *  - Row selection ("N Selected" bar) and select-all over the rows the viewer may change.
 *  - "Set Support Metadata" opens #pro-dep-support-template's form in the right drawer (DDPro.drawer), carrying the
 *    selected rows as hidden "dependency" inputs. Without this file the list still works; only the bulk action needs it.
 * DOM text is set with textContent only.
 */
(function () {
    "use strict";

    var SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"];

    function sevColors(tk) {
        return [tk.sev.critical, tk.sev.high, tk.sev.medium, tk.sev.low, tk.sev.info];
    }

    var centreText = {
        id: "asCentreText",
        afterDraw: function (chart, args, opts) {
            if (!opts || !opts.text) { return; }
            var meta = chart.getDatasetMeta(0);
            if (!meta || !meta.data.length) { return; }
            var arc = meta.data[0];
            var tk = DDPro.tokens();
            var ctx = chart.ctx;
            ctx.save();
            ctx.font = "500 18px " + tk.fontSans;
            ctx.fillStyle = tk.text;
            ctx.textAlign = "center";
            ctx.textBaseline = "middle";
            ctx.fillText(opts.text, arc.x, arc.y);
            ctx.restore();
        }
    };

    function charts() {
        var node = document.getElementById("pro-as-metrics");
        if (!node || !window.DDPro || !window.Chart) { return; }
        var metrics = JSON.parse(node.textContent);
        var severity = metrics.severity;
        if (document.getElementById("pro-as-severity-chart") && severity.total) {
            DDPro.chart("pro-as-severity-chart", function (tk) {
                return {
                    type: "doughnut",
                    data: {
                        labels: SEVERITIES,
                        datasets: [{
                            data: severity.rows.map(function (row) { return row.count; }),
                            backgroundColor: sevColors(tk), borderColor: tk.panel, borderWidth: 2
                        }]
                    },
                    options: {
                        responsive: true, maintainAspectRatio: false, cutout: "78%",
                        plugins: {
                            legend: { position: "top", labels: { boxWidth: 24, boxHeight: 12 } },
                            asCentreText: { text: "Total: " + DDPro.fmt.number(severity.total) }
                        }
                    },
                    plugins: [centreText]
                };
            });
        }
        var monthly = metrics.monthly;
        if (document.getElementById("pro-as-monthly-chart") && monthly.labels.length) {
            DDPro.chart("pro-as-monthly-chart", function (tk) {
                var colors = sevColors(tk);
                return {
                    type: "line",
                    data: {
                        labels: monthly.labels,
                        datasets: SEVERITIES.map(function (name, i) {
                            return {
                                label: name, data: monthly.series[name], borderColor: colors[i], backgroundColor: colors[i],
                                pointRadius: 3, borderWidth: 2, tension: 0.3
                            };
                        })
                    },
                    options: {
                        responsive: true, maintainAspectRatio: false,
                        plugins: { legend: { position: "top" } },
                        scales: { x: { grid: { display: false } }, y: { beginAtZero: true, ticks: { precision: 0 } } }
                    }
                };
            });
        }
    }

    /* ---------- Affected Open Findings: selection and the bulk Reference Status form ---------- */

    function panel(node) { return node && node.closest ? node.closest("[data-pro-as-findings]") : null; }

    function refresh(root) {
        if (!root) { return; }
        var rows = Array.prototype.slice.call(root.querySelectorAll("[data-pro-as-row]"));
        var chosen = rows.filter(function (box) { return box.checked; }).length;
        var bar = root.querySelector("[data-pro-as-selbar]");
        var count = root.querySelector("[data-pro-as-selcount]");
        var all = root.querySelector("[data-pro-as-all]");
        if (bar) { bar.hidden = chosen === 0; }
        if (count) { count.textContent = (count.getAttribute("data-label") || "%(count)s Selected").replace("%(count)s", String(chosen)); }
        if (all) {
            all.checked = rows.length > 0 && chosen === rows.length;
            all.indeterminate = chosen > 0 && chosen < rows.length;
        }
    }

    document.addEventListener("change", function (e) {
        var t = e.target;
        if (!t || !t.matches) { return; }
        if (t.matches("[data-pro-as-all]")) {
            var root = panel(t);
            root.querySelectorAll("[data-pro-as-row]").forEach(function (box) { box.checked = t.checked; });
            refresh(root);
        } else if (t.matches("[data-pro-as-row]")) {
            refresh(panel(t));
        }
    });

    document.addEventListener("submit", function (e) {
        var form = e.target;
        if (!form.matches || !form.matches("[data-pro-as-bulk]")) { return; }
        var status = document.querySelector('select[name="status"][form="' + form.id + '"]');
        if (!status || !status.value) {
            e.preventDefault();
            if (window.DDPro && DDPro.toast) { DDPro.toast(form.getAttribute("data-missing") || "", "warn"); }
        }
    });

    document.addEventListener("htmx:afterSwap", function (e) {
        refresh(e.target && e.target.querySelector ? e.target.querySelector("[data-pro-as-findings]") : null);
    });

    document.addEventListener("htmx:beforeSwap", function (e) {
        var detail = e.detail || {};
        if (detail.xhr && detail.xhr.status === 503 && detail.target && detail.target.matches("[data-pro-swap]")) {
            detail.shouldSwap = true;
            detail.isError = false;
        }
    });

    /* ---------- All Dependencies: selection and the Set Support Metadata drawer ---------- */

    function depRoot(node) { return node && node.closest ? node.closest("[data-pro-dependencies]") : null; }

    function depChosen(root) {
        return Array.prototype.slice.call(root.querySelectorAll("[data-pro-dep-row]")).filter(function (box) { return box.checked; });
    }

    function depRefresh(root) {
        if (!root) { return; }
        var rows = root.querySelectorAll("[data-pro-dep-row]");
        var chosen = depChosen(root).length;
        var bar = root.querySelector("[data-pro-dep-selbar]");
        var count = root.querySelector("[data-pro-dep-selcount]");
        var all = root.querySelector("[data-pro-dep-all]");
        if (bar) { bar.hidden = chosen === 0; }
        if (count) { count.textContent = (count.getAttribute("data-label") || "%(count)s Selected").replace("%(count)s", String(chosen)); }
        if (all) {
            all.checked = rows.length > 0 && chosen === rows.length;
            all.indeterminate = chosen > 0 && chosen < rows.length;
        }
    }

    document.addEventListener("change", function (e) {
        var t = e.target;
        if (!t || !t.matches) { return; }
        if (t.matches("[data-pro-dep-all]")) {
            var root = depRoot(t);
            root.querySelectorAll("[data-pro-dep-row]").forEach(function (box) { box.checked = t.checked; });
            depRefresh(root);
        } else if (t.matches("[data-pro-dep-row]")) {
            depRefresh(depRoot(t));
        }
    });

    document.addEventListener("click", function (e) {
        var open = e.target.closest && e.target.closest("[data-pro-dep-support-open]");
        if (!open) { return; }
        var root = depRoot(open);
        var template = document.getElementById("pro-dep-support-template");
        var chosen = root ? depChosen(root) : [];
        if (!template || !chosen.length || !window.DDPro || !DDPro.drawer) { return; }
        var form = template.content.firstElementChild.cloneNode(true);
        chosen.forEach(function (box) {
            var input = document.createElement("input");
            input.type = "hidden";
            input.name = "dependency";
            input.value = box.value;
            form.appendChild(input);
        });
        var count = form.querySelector("[data-pro-dep-support-count]");
        if (count) {
            var label = chosen.length === 1 ? count.getAttribute("data-label-one") : count.getAttribute("data-label");
            count.textContent = (label || "").replace("%(count)s", String(chosen.length));
        }
        DDPro.drawer.open(form, { title: open.getAttribute("data-title") || "", width: "28rem" });
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", charts);
    } else {
        charts();
    }
})();
