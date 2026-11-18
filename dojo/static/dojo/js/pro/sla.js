/*
 * Service Level Agreement form: the Severity | Risk segmented control shows the Risk days only for Risk type (the
 * severity days stay, as they still apply to unscored findings). Only toggles `hidden` and classes on server-rendered
 * markup; no DOM is built and no text is written.
 */
(function () {
    "use strict";

    function apply(form) {
        var checked = form.querySelector("input[data-pro-sla-type]:checked");
        var type = checked ? checked.value : "Severity";
        form.querySelectorAll("input[data-pro-sla-type]").forEach(function (input) {
            var item = input.closest(".dd-segmented__item");
            if (item) { item.classList.toggle("is-active", input.checked); }
        });
        form.querySelectorAll("[data-pro-sla-section='Risk'], [data-pro-sla-note='Risk']").forEach(function (el) {
            el.hidden = type !== "Risk";
        });
    }

    document.querySelectorAll("form[data-pro-sla-form]").forEach(function (form) {
        form.addEventListener("change", function (e) {
            if (e.target.matches && e.target.matches("input[data-pro-sla-type]")) { apply(form); }
        });
        apply(form);
    });
}());
