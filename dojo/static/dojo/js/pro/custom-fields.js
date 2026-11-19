/*
 * Custom Fields (Settings > Configuration > Custom Fields, and the record pages' Custom Fields card).
 *  - [data-cf-entity]: choosing an entity shows its fields (submits the entity form).
 *  - [data-cf-name] is suggested from [data-cf-label] (lowercase letters, digits, underscores) until it is typed in.
 *  - [data-cf-select-only] parts of the add form show only for Single Select and Multi Select.
 *  - form[data-cf-autosubmit]: a change to a table row's input saves the row (Pro saves each change); its Save button
 *    is hidden while this script runs.
 *  - form[data-cf-confirm] asks in the page's [data-cf-confirm-box] dialog before it deletes.
 *  - Record card: an [data-cf-other-for] text box shows while its select has the Other choice picked.
 * All text is written with textContent, never as HTML.
 */
(function () {
    "use strict";

    var SELECT_TYPES = ["single_select", "multi_select"];

    function slug(text) {
        return (text || "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/_+/g, "_").replace(/^_|_$/g, "").slice(0, 120);
    }

    function selectedValues(select) {
        return Array.prototype.filter.call(select.options, function (o) { return o.selected; }).map(function (o) { return o.value; });
    }

    function initAdd(form) {
        var name = form.querySelector("[data-cf-name]");
        var label = form.querySelector("[data-cf-label]");
        var type = form.querySelector("[data-cf-type]");
        var typedName = false;
        if (name && label) {
            name.addEventListener("input", function () { typedName = name.value !== ""; });
            label.addEventListener("input", function () { if (!typedName) { name.value = slug(label.value); } });
        }
        function toggle() {
            var isSelect = type && SELECT_TYPES.indexOf(type.value) !== -1;
            form.querySelectorAll("[data-cf-select-only]").forEach(function (el) { el.hidden = !isSelect; });
        }
        if (type) { type.addEventListener("change", toggle); toggle(); }
    }

    function initEntity(select) {
        select.addEventListener("change", function () {
            var target = select.form;
            if (target) { target.submit(); }
        });
    }

    function initAutosubmit(form) {
        var save = form.querySelector("[data-cf-row-save]");
        if (save) { save.hidden = true; }
        document.querySelectorAll('[form="' + form.id + '"]').forEach(function (input) {
            input.addEventListener("change", function () { form.requestSubmit(); });
        });
    }

    function initConfirm(box) {
        var pending = null;
        document.addEventListener("submit", function (event) {
            var form = event.target;
            if (!form.hasAttribute || !form.hasAttribute("data-cf-confirm") || form === pending) { return; }
            event.preventDefault();
            pending = form;
            box.querySelector("[data-cf-confirm-message]").textContent = form.getAttribute("data-cf-confirm");
            box.showModal();
        }, true);
        box.querySelector("[data-cf-confirm-cancel]").addEventListener("click", function () { pending = null; box.close(); });
        box.addEventListener("close", function () { if (box.returnValue !== "ok") { pending = null; } });
        box.querySelector("[data-cf-confirm-ok]").addEventListener("click", function () {
            var form = pending;
            box.close("ok");
            if (form) { form.submit(); }
        });
    }

    function initOther(input) {
        var select = document.getElementById(input.getAttribute("data-cf-other-for"));
        if (!select) { return; }
        var choice = select.getAttribute("data-cf-other-select");
        function sync() {
            var picked = selectedValues(select).indexOf(choice) !== -1;
            input.hidden = !picked;
            if (picked && !input.value && document.activeElement === select) { input.focus(); }
        }
        select.addEventListener("change", sync);
        sync();
    }

    function init() {
        document.querySelectorAll("form[data-cf-add]").forEach(initAdd);
        document.querySelectorAll("[data-cf-entity]").forEach(initEntity);
        document.querySelectorAll("form[data-cf-autosubmit]").forEach(initAutosubmit);
        var box = document.querySelector("[data-cf-confirm-box]");
        if (box) { initConfirm(box); }
        document.querySelectorAll("[data-cf-other-for]").forEach(initOther);
    }

    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
})();
