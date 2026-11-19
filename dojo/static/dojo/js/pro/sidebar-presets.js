/*
 * Sidebar Presets (Settings > UI Defaults > Sidebar Presets).
 *  - [data-sp-picker]: choosing a preset opens it (each option's value is its URL).
 *  - form[data-sp-confirm] asks in the page's [data-sp-confirm-box] dialog before it submits (Delete).
 *  - The entry tree: carets fold a section or group; the search box filters by label and keeps each match's
 *    section and groups; a switch that is off hides its entry, and a hidden section or group hides everything
 *    under it (their own switches are kept but cannot be changed until it is shown again, as in Pro). Counts and
 *    "Hidden with ..." tags follow every change. The form posts the switches; nothing here saves.
 * All text is written with textContent, never as HTML.
 */
(function () {
    "use strict";

    function fill(template, values) {
        return template.replace(/%\((\w+)\)s/g, function (_m, name) { return String(values[name]); });
    }

    function initConfirm(box) {
        var pending = null;
        document.addEventListener("submit", function (event) {
            var form = event.target;
            if (!form.hasAttribute || !form.hasAttribute("data-sp-confirm") || form === pending) { return; }
            event.preventDefault();
            pending = form;
            box.querySelector("[data-sp-confirm-heading]").textContent = form.getAttribute("data-sp-confirm-title") || "";
            box.querySelector("[data-sp-confirm-message]").textContent = form.getAttribute("data-sp-confirm");
            box.querySelector("[data-sp-dialog-ok]").textContent = form.getAttribute("data-sp-confirm-ok") || "OK";
            box.showModal();
        }, true);
        box.querySelector("[data-sp-dialog-cancel]").addEventListener("click", function () { pending = null; box.close(); });
        box.addEventListener("close", function () { if (box.returnValue !== "ok") { pending = null; } });
        box.querySelector("[data-sp-dialog-ok]").addEventListener("click", function () {
            var form = pending;
            box.close("ok");
            if (form) { form.submit(); }
        });
    }

    function initPicker(select) {
        select.addEventListener("change", function () {
            if (select.value) { window.location.assign(select.value); }
        });
    }

    function initTree(card) {
        var tree = card.querySelector(".dd-preset-tree");
        var rows = Array.prototype.slice.call(card.querySelectorAll("[data-sp-row]"));
        var byKey = {};
        var children = {};
        rows.forEach(function (row) {
            var key = row.getAttribute("data-key");
            byKey[key] = row;
            var parent = row.getAttribute("data-parent");
            if (parent) { (children[parent] = children[parent] || []).push(row); }
        });
        var folded = {};
        var search = card.querySelector("[data-sp-search]");
        var summary = card.querySelector("[data-sp-summary]");
        var hiddenWith = tree.getAttribute("data-hidden-with");
        var shownTemplate = tree.getAttribute("data-shown-template");

        function switchOf(row) { return row.querySelector(":scope > [data-sp-switch]"); }
        function ownHidden(row) { var s = switchOf(row); return !!s && !s.checked; }
        function parentOf(row) { var p = row.getAttribute("data-parent"); return p ? byKey[p] : null; }

        // The outermost section or group whose own switch is off, or null.
        function hidingAncestor(row) {
            var found = null;
            for (var p = parentOf(row); p; p = parentOf(p)) { if (ownHidden(p)) { found = p; } }
            return found;
        }

        function recompute() {
            var total = 0;
            var hidden = 0;
            var perSection = {};
            rows.forEach(function (row) {
                var always = row.hasAttribute("data-always-shown");
                var ancestor = always ? null : hidingAncestor(row);
                var effective = !always && (ownHidden(row) || !!ancestor);
                row.classList.toggle("is-hidden", effective);
                row.classList.toggle("is-inherited", !!ancestor);
                var sw = switchOf(row);
                if (sw && !sw.disabled) {
                    if (ancestor) { sw.setAttribute("aria-disabled", "true"); } else { sw.removeAttribute("aria-disabled"); }
                }
                var tag = row.querySelector(":scope > [data-sp-inherited]");
                if (tag) {
                    tag.hidden = !ancestor;
                    tag.textContent = ancestor ? fill(hiddenWith, { group: ancestor.getAttribute("data-label") }) : "";
                }
                total += 1;
                if (effective) { hidden += 1; }
                var section = row.getAttribute("data-section");
                if (section) {
                    var counts = perSection[section] = perSection[section] || { shown: 0, total: 0 };
                    counts.total += 1;
                    if (!effective) { counts.shown += 1; }
                }
            });
            Object.keys(perSection).forEach(function (key) {
                var count = byKey[key] && byKey[key].querySelector(":scope > [data-sp-count]");
                if (count) { count.textContent = fill(shownTemplate, perSection[key]); }
            });
            if (summary) { summary.textContent = fill(summary.getAttribute("data-template"), { hidden: hidden, total: total }); }
        }

        function setFolded(row, value) {
            folded[row.getAttribute("data-key")] = value;
            var caret = row.querySelector(":scope > [data-sp-caret]");
            if (caret) {
                caret.setAttribute("aria-expanded", value ? "false" : "true");
                caret.setAttribute("aria-label", caret.getAttribute(value ? "data-label-expand" : "data-label-collapse"));
            }
        }

        function applyVisibility() {
            var query = search ? search.value.trim().toLowerCase() : "";
            var keep = null;
            if (query) {
                keep = {};
                rows.forEach(function (row) {
                    if (row.getAttribute("data-label").toLowerCase().indexOf(query) === -1) { return; }
                    for (var r = row; r; r = parentOf(r)) { keep[r.getAttribute("data-key")] = true; }
                });
            }
            rows.forEach(function (row) {
                var show;
                if (keep) {
                    show = !!keep[row.getAttribute("data-key")];
                } else {
                    show = true;
                    for (var p = parentOf(row); p; p = parentOf(p)) { if (folded[p.getAttribute("data-key")]) { show = false; } }
                }
                row.hidden = !show;
            });
        }

        rows.forEach(function (row) {
            var caret = row.querySelector(":scope > [data-sp-caret]");
            if (caret && caret.tagName === "BUTTON") {
                if (caret.getAttribute("aria-expanded") === "false") { setFolded(row, true); }
                caret.addEventListener("click", function () {
                    setFolded(row, !folded[row.getAttribute("data-key")]);
                    applyVisibility();
                });
            }
        });

        card.addEventListener("click", function (event) {
            var sw = event.target.closest && event.target.closest("[data-sp-switch]");
            if (sw && sw.getAttribute("aria-disabled") === "true") { event.preventDefault(); }
        });
        card.addEventListener("change", function (event) {
            var sw = event.target.closest && event.target.closest("[data-sp-switch]");
            if (!sw) { return; }
            var row = sw.closest("[data-sp-row]");
            // Hiding a section folds it, as in Pro; showing it again unfolds it.
            if (row && row.getAttribute("data-kind") === "section") { setFolded(row, !sw.checked); }
            recompute();
            applyVisibility();
        });
        if (search) { search.addEventListener("input", applyVisibility); }
        recompute();
        applyVisibility();
    }

    function init() {
        var box = document.querySelector("[data-sp-confirm-box]");
        if (box) { initConfirm(box); }
        document.querySelectorAll("[data-sp-picker]").forEach(initPicker);
        document.querySelectorAll("[data-sp-entries]").forEach(initTree);
    }

    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
