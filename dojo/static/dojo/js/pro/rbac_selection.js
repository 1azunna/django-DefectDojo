/*
 * Row selection for the RBAC bulk actions (R5a): Unowned Content's Transfer and the Permission Audit's Add To / Remove
 * From. A [data-pro-select-all] box checks the [data-pro-select-row] boxes of its [data-pro-selection] table; buttons
 * marked [data-pro-needs-selection] are enabled while a row is checked, and [data-pro-selected-count] shows how many.
 * A form marked [data-pro-selection-form="<name>"] posts the checked rows of that table as "ids" inputs (created with
 * createElement, never markup). [data-pro-autosubmit] selects inside [data-pro-unowned] submit their form on change.
 * The server checks every id and every rule again. Safe to load more than once.
 */
(function () {
    "use strict";

    if (window.__ddRbacSelection) { return; }
    window.__ddRbacSelection = true;

    function rows(table) { return Array.prototype.slice.call(table.querySelectorAll("[data-pro-select-row]")); }

    function checked(table) { return rows(table).filter(function (box) { return box.checked; }); }

    function refresh() {
        document.querySelectorAll("[data-pro-selection]").forEach(function (table) {
            var n = checked(table).length;
            var all = table.querySelector("[data-pro-select-all]");
            if (all) {
                var total = rows(table).length;
                all.checked = total > 0 && n === total;
                all.indeterminate = n > 0 && n < total;
            }
            document.querySelectorAll("[data-pro-needs-selection]").forEach(function (button) { button.disabled = n === 0; });
            document.querySelectorAll("[data-pro-selected-count]").forEach(function (label) {
                label.textContent = n ? (label.getAttribute("data-template") || "%(n)s").replace("%(n)s", String(n)) : "";
            });
        });
    }

    document.addEventListener("change", function (e) {
        var target = e.target;
        if (target.matches("[data-pro-select-all]")) {
            var table = target.closest("[data-pro-selection]");
            if (table) { rows(table).forEach(function (box) { box.checked = target.checked; }); }
            refresh();
        } else if (target.matches("[data-pro-select-row]")) {
            refresh();
        } else if (target.matches("[data-pro-unowned] [data-pro-autosubmit]") && target.form) {
            target.form.submit();
        }
    });

    document.addEventListener("submit", function (e) {
        var form = e.target;
        var name = form.getAttribute && form.getAttribute("data-pro-selection-form");
        if (!name) { return; }
        var table = document.querySelector('[data-pro-selection="' + name + '"]');
        form.querySelectorAll("input[data-pro-selected-id]").forEach(function (input) { input.remove(); });
        if (!table) { return; }
        checked(table).forEach(function (box) {
            var input = document.createElement("input");
            input.type = "hidden";
            input.name = "ids";
            input.value = box.value;
            input.setAttribute("data-pro-selected-id", "");
            form.appendChild(input);
        });
    });

    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", refresh); } else { refresh(); }
}());
