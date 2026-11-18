/*
 * Scan Cadence page: small progressive enhancements over server-rendered markup. Everything works without this file:
 * New Policy and Edit then open the policy form on its own page.
 *
 *  - [data-pro-sc-policy-open] links load the policy form with htmx into #pro-sc-policy-dialog; once the fragment is
 *    swapped in (a server-rendered, auto-escaped template), the dialog opens. A failed load leaves it closed.
 *  - After htmx settles the dialog, its Pro selects are rebuilt (see the handler for why).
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

    // htmx settles a swapped element whose id matches an old one by giving it the old class first and restoring the
    // new class about 20ms later, which drops the class the Pro select put on the native select while the swap ran
    // (the dialog re-rendered with its errors then shows both). Rebuild the dialog's Pro selects once htmx settled.
    document.addEventListener("htmx:afterSettle", function (e) {
        var target = e.detail && e.detail.target;
        if (!target || target.id !== DIALOG_ID || !window.DDPro || !window.DDPro.select) { return; }
        target.querySelectorAll("select").forEach(function (select) {
            window.DDPro.select.destroy(select);
            window.DDPro.select.enhance(select);
        });
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", function () { syncAll(document); });
    } else {
        syncAll(document);
    }
}());
