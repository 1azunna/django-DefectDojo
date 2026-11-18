/*
 * Governance pages (Audit Logs, Usage Log, Login Settings, Email Settings, Authorization Providers).
 * Every value shown comes from server-rendered, auto-escaped markup or a json_script block;
 * this script only toggles visibility, positions popovers and draws the usage chart.
 */
(function () {
    "use strict";

    function storageGet(key) {
        try { return window.localStorage.getItem(key); } catch (e) { return null; }
    }
    function storageSet(key, value) {
        try { window.localStorage.setItem(key, value); } catch (e) { /* private mode: ignore */ }
    }

    /* ---------- auto-submitting selects (page size, bucket) ---------- */
    document.addEventListener("change", function (event) {
        var el = event.target;
        if (el.matches && el.matches("[data-pro-gov-autosubmit]") && el.form) {
            el.form.submit();
        }
    });

    /* ---------- write-only secrets: show / hide what is being typed (a saved one is never rendered) ---------- */
    document.addEventListener("click", function (event) {
        var reveal = event.target.closest && event.target.closest("[data-pro-gov-reveal]");
        if (!reveal) { return; }
        var input = document.getElementById(reveal.getAttribute("data-pro-gov-reveal"));
        if (input) { input.type = input.type === "password" ? "text" : "password"; }
    });

    /* ---------- forms that ask before they submit ---------- */
    document.addEventListener("submit", function (event) {
        var form = event.target;
        var question = form.getAttribute && form.getAttribute("data-pro-gov-confirm");
        if (question && !window.confirm(question)) { event.preventDefault(); }
    });

    /* ---------- header filter / column popovers (<details>) ---------- */
    function panelOf(details) {
        return details.querySelector("[data-pro-gov-panel]");
    }
    function place(details) {
        var panel = panelOf(details);
        var summary = details.querySelector("summary");
        if (!panel || !summary) { return; }
        var rect = summary.getBoundingClientRect();
        panel.style.position = "fixed";
        panel.style.zIndex = "1100";
        panel.style.top = Math.round(rect.bottom + 4) + "px";
        var width = panel.offsetWidth || 260;
        var left = Math.min(rect.left, window.innerWidth - width - 12);
        panel.style.left = Math.max(8, Math.round(left)) + "px";
        var maxHeight = window.innerHeight - rect.bottom - 16;
        panel.style.maxHeight = Math.max(160, maxHeight) + "px";
        panel.style.overflowY = "auto";
    }
    function closeAll(except) {
        document.querySelectorAll("details[data-pro-gov-popover][open]").forEach(function (d) {
            if (d !== except) { d.removeAttribute("open"); }
        });
    }
    document.querySelectorAll("details[data-pro-gov-popover]").forEach(function (details) {
        details.addEventListener("toggle", function () {
            if (!details.open) { return; }
            closeAll(details);
            place(details);
            var first = panelOf(details) && panelOf(details).querySelector("input:not([type=hidden]), select");
            if (first) { first.focus({ preventScroll: true }); }
        });
    });
    document.addEventListener("click", function (event) {
        if (!event.target.closest || !event.target.closest("details[data-pro-gov-popover]")) {
            closeAll(null);
        }
    });
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            var open = document.querySelector("details[data-pro-gov-popover][open]");
            if (open) {
                open.removeAttribute("open");
                var summary = open.querySelector("summary");
                if (summary) { summary.focus(); }
            }
        }
    });
    window.addEventListener("resize", function () { closeAll(null); });
    document.addEventListener("scroll", function (event) {
        var open = document.querySelector("details[data-pro-gov-popover][open]");
        if (open && !(event.target.closest && event.target.closest && event.target.closest("[data-pro-gov-panel]"))) {
            place(open);
        }
    }, true);

    /* ---------- in-popover list search ---------- */
    document.addEventListener("input", function (event) {
        var input = event.target;
        if (!input.matches || !input.matches("[data-pro-gov-list-filter]")) { return; }
        var scope = input.closest("[data-pro-gov-panel]") || document;
        var needle = input.value.trim().toLowerCase();
        scope.querySelectorAll("[data-pro-gov-list-item]").forEach(function (item) {
            item.hidden = needle !== "" && item.getAttribute("data-pro-gov-list-item").indexOf(needle) === -1;
        });
    });

    /* ---------- column chooser ---------- */
    document.querySelectorAll("[data-pro-gov-columns]").forEach(function (chooser) {
        var key = chooser.getAttribute("data-pro-gov-columns");
        var table = document.querySelector('[data-pro-gov-table="' + key + '"]');
        if (!table) { return; }
        var hidden = [];
        try { hidden = JSON.parse(storageGet(key) || "[]") || []; } catch (e) { hidden = []; }
        function apply() {
            table.querySelectorAll("[data-col]").forEach(function (cell) {
                cell.hidden = hidden.indexOf(cell.getAttribute("data-col")) !== -1;
            });
        }
        chooser.querySelectorAll("[data-pro-gov-col]").forEach(function (box) {
            box.checked = hidden.indexOf(box.value) === -1;
            box.addEventListener("change", function () {
                hidden = hidden.filter(function (c) { return c !== box.value; });
                if (!box.checked) { hidden.push(box.value); }
                storageSet(key, JSON.stringify(hidden));
                apply();
            });
        });
        apply();
    });

    /* ---------- detail drawer ---------- */
    document.addEventListener("click", function (event) {
        var link = event.target.closest ? event.target.closest("[data-pro-gov-drawer]") : null;
        if (!link || !window.DDPro || !window.DDPro.drawer || event.metaKey || event.ctrlKey || event.shiftKey) { return; }
        event.preventDefault();
        window.DDPro.drawer.open(link.getAttribute("href"), {
            title: link.getAttribute("data-drawer-title") || "",
            width: "min(46rem, 100vw)"
        });
    });

    /* ---------- provider search (Authorization Connectors) ---------- */
    document.querySelectorAll("[data-pro-gov-provider-search]").forEach(function (input) {
        var card = input.closest("[data-pro-gov-provider-card]");
        if (!card) { return; }
        var count = card.querySelector("[data-pro-gov-provider-count]");
        var none = card.querySelector("[data-pro-gov-provider-none]");
        input.addEventListener("input", function () {
            var needle = input.value.trim().toLowerCase();
            var shown = 0;
            card.querySelectorAll("[data-pro-gov-provider]").forEach(function (tile) {
                var match = needle === "" || tile.getAttribute("data-pro-gov-provider").indexOf(needle) !== -1;
                tile.hidden = !match;
                if (match) { shown += 1; }
            });
            if (count) { count.textContent = String(shown); }
            if (none) { none.hidden = shown !== 0; }
        });
    });

    /* ---------- usage chart (grouped bars) ---------- */
    var summaryEl = document.getElementById("pro-usage-summary");
    var labelsEl = document.getElementById("pro-usage-series-labels");
    var canvas = document.getElementById("pro-usage-chart");
    if (summaryEl && canvas && window.DDPro && window.DDPro.chart) {
        var summary = JSON.parse(summaryEl.textContent);
        var seriesLabels = labelsEl ? JSON.parse(labelsEl.textContent) : {};
        var handle = window.DDPro.chart(canvas, function (t) {
            var palette = {
                created: t.ok, closed: t.warn, reactivated: t.chart[2] || t.link, untouched: t.faint,
                "import": t.chart[0], reimport: t.chart[1]
            };
            return {
                type: "bar",
                data: {
                    labels: summary.buckets.map(function (b) { return b.bucket_start; }),
                    datasets: summary.series_keys.map(function (key, i) {
                        return {
                            label: seriesLabels[key] || key,
                            data: summary.buckets.map(function (b) { return b.series[key] || 0; }),
                            backgroundColor: palette[key] || t.chart[i % t.chart.length],
                            borderRadius: 2,
                            maxBarThickness: 48
                        };
                    })
                },
                options: {
                    maintainAspectRatio: false,
                    interaction: { mode: "index", intersect: false },
                    plugins: { legend: { position: "top" } },
                    scales: {
                        x: { grid: { display: false } },
                        y: { beginAtZero: true, ticks: { precision: 0 }, title: { display: true, text: canvas.getAttribute("data-y-title") || "Count" } }
                    }
                }
            };
        });
        var download = document.querySelector("[data-pro-usage-download]");
        if (download && handle && handle.chart) {
            download.addEventListener("click", function () {
                var a = document.createElement("a");
                a.href = handle.chart.toBase64Image();
                a.download = "usage-activity.png";
                document.body.appendChild(a);
                a.click();
                a.remove();
                var menu = download.closest("details");
                if (menu) { menu.removeAttribute("open"); }
            });
        }
    }
})();
