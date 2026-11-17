/*
 * Location detail page (Attack Surface): progressive enhancements over the server-rendered page.
 *
 *  - Open Findings Severity Breakdown (doughnut, "Total: N" in the centre) and Open Findings Monthly (one line per
 *    severity), drawn with DDPro.chart from the page's #pro-as-metrics json_script.
 *  - Affected Open Findings: row selection ("N Selected" bar), select-all on the page, and the Bulk Edit
 *    "Reference Status" form, which refuses to submit without a status.
 *  - A table loaded into a card that ran past the statement timeout answers 503 with a message: it is swapped in
 *    (htmx leaves error responses out by default).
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

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", charts);
    } else {
        charts();
    }
})();
