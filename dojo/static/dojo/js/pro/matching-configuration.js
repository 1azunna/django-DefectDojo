/*
 * Matching Configuration (Settings > Finding Workflow > Matching Configuration).
 *  - [data-mc-filter] and [data-mc-changed] filter the tool rows ([data-mc-row]) by name and by "Changed From
 *    Defaults"; [data-mc-empty] shows when nothing matches.
 *  - a[data-mc-open] opens the tool's editor in the right-hand drawer (DDPro.drawer, a server-rendered fragment that
 *    htmx swaps in place after Review Impact); without the drawer the link opens the editor on the page.
 *  - form[data-mc-save]: Save stays disabled until its acknowledgment box is ticked (Pro's confirm step); the box is
 *    also required, so the form cannot be sent without it.
 * All text is written with textContent, never as HTML.
 */
(function () {
    "use strict";

    function initFilter(table) {
        var input = table.querySelector("[data-mc-filter]");
        var changed = table.querySelector("[data-mc-changed]");
        var empty = table.querySelector("[data-mc-empty]");
        var rows = Array.prototype.slice.call(table.querySelectorAll("[data-mc-row]"));

        function apply() {
            var needle = (input.value || "").trim().toLowerCase();
            var onlyChanged = changed.checked;
            var shown = 0;
            rows.forEach(function (row) {
                var match = (!needle || row.getAttribute("data-mc-name").indexOf(needle) !== -1)
                    && (!onlyChanged || row.hasAttribute("data-mc-customized"));
                row.hidden = !match;
                if (match) { shown += 1; }
            });
            empty.hidden = shown !== 0;
        }

        input.addEventListener("input", apply);
        changed.addEventListener("change", apply);
    }

    function syncSave(form) {
        var box = form.querySelector("[data-mc-ack]");
        var button = form.querySelector("[data-mc-save-button]");
        if (box && button) { button.disabled = !box.checked; }
    }

    function syncAll(root) {
        Array.prototype.forEach.call(root.querySelectorAll("form[data-mc-save]"), syncSave);
    }

    document.addEventListener("click", function (event) {
        var link = event.target.closest ? event.target.closest("a[data-mc-open]") : null;
        if (!link || !window.DDPro || !window.DDPro.drawer) { return; }
        event.preventDefault();
        window.DDPro.drawer.open(link.getAttribute("data-mc-open"), { title: link.getAttribute("data-mc-title") || "" })
            .then(function (body) { syncAll(body); });
    });

    document.addEventListener("change", function (event) {
        if (event.target.hasAttribute && event.target.hasAttribute("data-mc-ack")) {
            syncSave(event.target.closest("form"));
        }
    });

    document.addEventListener("htmx:afterSettle", function () { syncAll(document); });

    var table = document.querySelector("[data-mc-table]");
    if (table) { initFilter(table); }
    syncAll(document);
}());
