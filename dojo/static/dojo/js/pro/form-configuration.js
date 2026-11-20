/*
 * Form Configuration (Settings > UI Defaults > Form Configuration).
 *  - Rows ([data-fc-row]) reorder by drag and by the Move up / Move down buttons (keyboard-operable); the order the
 *    form posts is the rows' DOM order (their hidden "field" inputs). Focus stays on the moved row's button and an
 *    aria-live message says the new position.
 *  - A row whose state is Disabled is struck through.
 * Nothing here saves; the form posts. All text is written with textContent, never as HTML.
 */
(function () {
    "use strict";

    function fill(template, values) {
        return template.replace(/%\((\w+)\)s/g, function (_m, name) { return String(values[name]); });
    }

    function init(page) {
        var body = page.querySelector("[data-fc-rows]");
        var live = page.querySelector("[data-fc-live]");
        if (!body) { return; }
        var dragged = null;

        function rows() { return Array.prototype.slice.call(body.querySelectorAll("[data-fc-row]")); }

        function refresh(moved) {
            var all = rows();
            all.forEach(function (row, index) {
                row.querySelector('[data-fc-move="up"]').disabled = index === 0;
                row.querySelector('[data-fc-move="down"]').disabled = index === all.length - 1;
            });
            if (moved && live) {
                live.textContent = fill(live.getAttribute("data-moved") || "", {
                    position: all.indexOf(moved) + 1, total: all.length });
            }
        }

        body.addEventListener("click", function (event) {
            var button = event.target.closest("[data-fc-move]");
            if (!button) { return; }
            var row = button.closest("[data-fc-row]");
            if (button.getAttribute("data-fc-move") === "up" && row.previousElementSibling) {
                body.insertBefore(row, row.previousElementSibling);
            } else if (button.getAttribute("data-fc-move") === "down" && row.nextElementSibling) {
                body.insertBefore(row.nextElementSibling, row);
            }
            refresh(row);
            var same = row.querySelector('[data-fc-move="' + button.getAttribute("data-fc-move") + '"]');
            (same.disabled ? row.querySelector("[data-fc-move]:not(:disabled)") : same).focus();
        });

        body.addEventListener("change", function (event) {
            if (!event.target.matches("[data-fc-state]")) { return; }
            event.target.closest("[data-fc-row]").classList.toggle("is-disabled", event.target.value === "disabled");
        });

        body.addEventListener("dragstart", function (event) {
            var row = event.target.closest && event.target.closest("[data-fc-row]");
            if (!row || /^(INPUT|SELECT|TEXTAREA|BUTTON)$/.test(event.target.tagName)) { return; }
            dragged = row;
            row.classList.add("is-dragging");
            event.dataTransfer.effectAllowed = "move";
            event.dataTransfer.setData("text/plain", row.getAttribute("data-fc-row"));
        });
        body.addEventListener("dragover", function (event) {
            if (!dragged) { return; }
            var row = event.target.closest("[data-fc-row]");
            if (!row || row === dragged) { return; }
            event.preventDefault();
            rows().forEach(function (r) { r.classList.toggle("is-drop-target", r === row); });
        });
        body.addEventListener("drop", function (event) {
            if (!dragged) { return; }
            var row = event.target.closest("[data-fc-row]");
            event.preventDefault();
            if (row && row !== dragged) {
                var all = rows();
                body.insertBefore(dragged, all.indexOf(dragged) < all.indexOf(row) ? row.nextElementSibling : row);
                refresh(dragged);
            }
        });
        body.addEventListener("dragend", function () {
            rows().forEach(function (r) { r.classList.remove("is-drop-target", "is-dragging"); });
            dragged = null;
        });
        refresh(null);
    }

    document.querySelectorAll("[data-fc-page]").forEach(init);
}());
