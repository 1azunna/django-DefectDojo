/*
 * RBAC groups and access cards (R3b): opens the pages' dialogs, fills the Edit Role dialog with the roles the actor may
 * give on that row (a json_script list rendered by the server), narrows the Add to Organization / Asset role picker to
 * the roles allowed on the chosen object, and asks for confirmation before a removal, a delete or a permission change.
 * Every form posts to the server, which checks every rule again (dojo.pro.rbac.member_services). DOM text is set with
 * textContent only; options are built with createElement. Safe to load more than once.
 */
(function () {
    "use strict";

    if (window.__ddRbacAccess) { return; }
    window.__ddRbacAccess = true;

    function readJSON(id) {
        var node = id && document.getElementById(id);
        if (!node) { return []; }
        try { return JSON.parse(node.textContent); } catch (e) { return []; }
    }

    function open(dialog) {
        if (!dialog) { return; }
        dialog.querySelectorAll("details[open]").forEach(function (d) { d.open = false; });
        if (typeof dialog.showModal === "function") { if (!dialog.open) { dialog.showModal(); } } else { dialog.setAttribute("open", ""); }
    }

    function closeMenus() {
        document.querySelectorAll("details[data-pro-menu][open]").forEach(function (d) { d.open = false; });
    }

    function fillRoles(select, roles, current) {
        while (select.options.length) { select.remove(0); }
        var blank = document.createElement("option");
        blank.value = "";
        blank.textContent = "Select a role";
        select.appendChild(blank);
        roles.forEach(function (role) {
            var option = document.createElement("option");
            option.value = String(role.id);
            option.textContent = role.name;
            if (String(role.id) === String(current)) { option.selected = true; }
            select.appendChild(option);
        });
    }

    var pendingForm = null;

    document.addEventListener("click", function (e) {
        var opener = e.target.closest("[data-pro-rbac-open]");
        if (opener) {
            e.preventDefault();
            closeMenus();
            open(document.getElementById(opener.getAttribute("data-pro-rbac-open")));
            return;
        }
        var edit = e.target.closest("[data-pro-rbac-edit-role]");
        if (edit) {
            e.preventDefault();
            closeMenus();
            var dialog = document.getElementById("pro-rbac-role-dialog");
            if (!dialog) { return; }
            var form = dialog.querySelector("[data-pro-rbac-role-form]");
            form.setAttribute("action", edit.getAttribute("data-action"));
            dialog.querySelector("[data-pro-rbac-role-name]").textContent = edit.getAttribute("data-name") || "";
            fillRoles(form.querySelector("select[name=role]"), readJSON(edit.getAttribute("data-roles")), edit.getAttribute("data-role"));
            open(dialog);
            return;
        }
        var close = e.target.closest("[data-pro-dialog-close]");
        if (close && close.closest("[data-pro-rbac-dialog]")) {
            e.preventDefault();
            close.closest("dialog").close();
            pendingForm = null;
            return;
        }
        var ok = e.target.closest("[data-pro-rbac-confirm-ok]");
        if (ok && pendingForm) {
            var target = pendingForm;
            pendingForm = null;
            ok.closest("dialog").close();
            target.setAttribute("data-pro-rbac-confirmed", "true");
            if (typeof target.requestSubmit === "function") { target.requestSubmit(); } else { target.submit(); }
        }
    });

    document.addEventListener("submit", function (e) {
        var form = e.target.closest("form[data-pro-rbac-confirm]");
        if (!form) { return; }
        if (form.getAttribute("data-pro-rbac-confirmed") === "true") {
            form.removeAttribute("data-pro-rbac-confirmed");
            return;
        }
        var dialog = document.getElementById("pro-rbac-confirm-dialog");
        if (!dialog) { return; }
        e.preventDefault();
        closeMenus();
        pendingForm = form;
        dialog.querySelector("[data-pro-rbac-confirm-text]").textContent = form.getAttribute("data-pro-rbac-confirm") || "";
        open(dialog);
    }, true);

    document.addEventListener("change", function (e) {
        var parent = e.target.closest("select[data-pro-rbac-parent]");
        if (!parent) { return; }
        var form = parent.closest("form");
        var roleSelect = form && form.querySelector("select[data-pro-rbac-role-select]");
        if (!roleSelect) { return; }
        var chosen = parent.options[parent.selectedIndex];
        var allowed = (chosen && chosen.getAttribute("data-roles") || "").split(",").filter(Boolean);
        fillRoles(roleSelect, readJSON("pro-rbac-all-roles").filter(function (role) {
            return allowed.indexOf(String(role.id)) !== -1;
        }), "");
    });

    function autoOpen() {
        document.querySelectorAll("dialog[data-pro-rbac-autoopen]").forEach(open);
    }
    if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", autoOpen); } else { autoOpen(); }
})();
