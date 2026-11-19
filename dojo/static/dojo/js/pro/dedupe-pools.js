/*
 * Dedupe Pools (Settings > Finding Workflow > Dedupe Pools).
 *  - form[data-dp-confirm] asks in the page's [data-dp-confirm-box] dialog (its title, message and button text come
 *    from the form's data-dp-confirm-title / data-dp-confirm / data-dp-confirm-ok) before it removes or deletes.
 *  - form[data-dp-placement]: choosing Oldest Finding Wins saves at once; choosing Designated Asset, Then Oldest shows
 *    the asset picker and saves once an asset is chosen (Pro saves on change). Its Save button is hidden while this
 *    script runs.
 * All text is written with textContent, never as HTML.
 */
(function () {
    "use strict";

    var DESIGNATED = "designated_then_oldest";

    function initConfirm(box) {
        var pending = null;
        document.addEventListener("submit", function (event) {
            var form = event.target;
            if (!form.hasAttribute || !form.hasAttribute("data-dp-confirm") || form === pending) { return; }
            event.preventDefault();
            pending = form;
            box.querySelector("[data-dp-confirm-heading]").textContent = form.getAttribute("data-dp-confirm-title") || "";
            box.querySelector("[data-dp-confirm-message]").textContent = form.getAttribute("data-dp-confirm");
            box.querySelector("[data-dp-dialog-ok]").textContent = form.getAttribute("data-dp-confirm-ok") || "OK";
            box.showModal();
        }, true);
        box.querySelector("[data-dp-dialog-cancel]").addEventListener("click", function () { pending = null; box.close(); });
        box.addEventListener("close", function () { if (box.returnValue !== "ok") { pending = null; } });
        box.querySelector("[data-dp-dialog-ok]").addEventListener("click", function () {
            var form = pending;
            box.close("ok");
            if (form) { form.submit(); }
        });
    }

    function initPlacement(form) {
        var policy = form.querySelector("[data-dp-policy]");
        var designated = form.querySelector("[data-dp-designated]");
        var wrap = form.querySelector("[data-dp-designated-wrap]");
        var help = form.querySelector("[data-dp-placement-help]");
        var helps = form.querySelector("[data-dp-placement-helps]");
        var save = form.querySelector("[data-dp-placement-save]");
        if (!policy || policy.disabled) { return; }
        if (save) { save.hidden = true; }
        function helpFor(value) {
            var node = helps && helps.content.querySelector('[data-value="' + value + '"]');
            return node ? node.textContent : "";
        }
        policy.addEventListener("change", function () {
            if (help) { help.textContent = helpFor(policy.value); }
            if (policy.value === DESIGNATED) {
                if (wrap) { wrap.hidden = false; }
                if (designated && designated.value) { form.requestSubmit(); }
                return;
            }
            if (wrap) { wrap.hidden = true; }
            form.requestSubmit();
        });
        if (designated) {
            designated.addEventListener("change", function () {
                if (policy.value === DESIGNATED && designated.value) { form.requestSubmit(); }
            });
        }
    }

    function init() {
        var box = document.querySelector("[data-dp-confirm-box]");
        if (box) { initConfirm(box); }
        document.querySelectorAll("form[data-dp-placement]").forEach(initPlacement);
    }

    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
