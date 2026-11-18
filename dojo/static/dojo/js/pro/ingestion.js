/*
 * Ingestion Health page: small progressive enhancements over server-rendered markup. Everything works without this
 * file: View Anomalies, Thresholds and Settings then open on their own pages.
 *
 *  - [data-pro-ih-open] links load their form or list with htmx into #pro-ih-dialog; once the fragment is swapped in
 *    (a server-rendered, auto-escaped template), the dialog opens. A failed load leaves it closed.
 *  - Row menus (details[data-pro-menu]) close on a click outside them, on Escape, and once an item opened the dialog.
 * No DOM is built here, and no response text is written into the page by this file.
 */
(function () {
    "use strict";

    var DIALOG_ID = "pro-ih-dialog";

    function closeMenus(except) {
        document.querySelectorAll("details[data-pro-menu][open]").forEach(function (menu) {
            if (menu !== except) { menu.removeAttribute("open"); }
        });
    }

    document.addEventListener("click", function (e) {
        var menu = e.target.closest ? e.target.closest("details[data-pro-menu]") : null;
        if (e.target.closest && e.target.closest("[data-pro-ih-open]")) {
            closeMenus(null);
            return;
        }
        closeMenus(menu);
    });

    document.addEventListener("keydown", function (e) {
        if (e.key === "Escape") { closeMenus(null); }
    });

    document.addEventListener("htmx:afterSwap", function (e) {
        var target = e.detail && e.detail.target;
        if (!target || target.id !== DIALOG_ID) { return; }
        if (!target.open && target.showModal) { target.showModal(); }
        var first = target.querySelector("textarea, input:not([type=hidden]):not([type=checkbox])");
        if (first) { first.focus(); }
    });
}());
