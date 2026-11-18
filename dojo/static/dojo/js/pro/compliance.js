/*
 * Scan Cadence page: small progressive enhancements over server-rendered markup. Everything works without this file:
 * New Policy and Edit then open the policy form on its own page.
 *
 *  - [data-pro-sc-policy-open] links load the policy form with htmx into #pro-sc-policy-dialog; once the fragment is
 *    swapped in (a server-rendered, auto-escaped template), the dialog opens. A failed load leaves it closed.
 *  - The policy form shows only the selector of the chosen scope ([data-pro-sc-selector]); the server clears the
 *    others whatever is posted.
 * No DOM is built here, and no response text is written into the page by this file.
 */
(function () {
    "use strict";

    var DIALOG_ID = "pro-sc-policy-dialog";

    function syncScope(form) {
        if (!form) { return; }
        var scope = form.querySelector("[data-pro-sc-scope]");
        if (!scope) { return; }
        form.querySelectorAll("[data-pro-sc-selector]").forEach(function (group) {
            group.hidden = group.getAttribute("data-pro-sc-selector") !== scope.value;
        });
    }

    function syncAll(root) {
        (root || document).querySelectorAll("form[data-pro-sc-policy-form]").forEach(syncScope);
    }

    document.addEventListener("change", function (e) {
        if (e.target.matches && e.target.matches("[data-pro-sc-scope]")) {
            syncScope(e.target.closest("form"));
        }
    });

    document.addEventListener("htmx:afterSwap", function (e) {
        var target = e.detail && e.detail.target;
        if (!target || target.id !== DIALOG_ID) { return; }
        syncAll(target);
        if (!target.open && target.showModal) { target.showModal(); }
        var first = target.querySelector("input:not([type=hidden]):not([type=checkbox])");
        if (first) { first.focus(); }
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () { syncAll(document); });
    } else {
        syncAll(document);
    }
}());
