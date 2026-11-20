/*
 * Settings > Roles (RBAC R2): the read-only permissions modal, New/Edit Role with the gate-column rule (a row's
 * non-gate cells stay disabled until its View or Manage gate is ticked; clearing the gate clears the row), Clone,
 * Delete with reassignment, and Role History. Writes go through /api/v2/roles/, which enforces every rule again.
 * DOM is built with createElement and textContent only.
 */
(function () {
    "use strict";

    var configEl = document.getElementById("pro-roles-config");
    if (!configEl || !window.DDPro) { return; }
    var config = JSON.parse(configEl.textContent);
    var rolesById = {};
    config.roles.forEach(function (role) { rolesById[role.id] = role; });
    var catalogPromise = null;

    var OBJECT_COLUMNS = [["View", "View"], ["Add", "Add"], ["Edit", "Edit"], ["Delete", "Delete"]];
    var MEMBER_COLUMNS = [["View", "View"], ["Manage", "Manage"], ["Add", "Add"], ["Add_Owner", "Add Owner"],
        ["Edit", "Edit"], ["Delete", "Delete"]];
    var GLOBAL_ONLY = [1008];

    function catalog() {
        if (!catalogPromise) { catalogPromise = DDPro.fetchJSON(config.catalog); }
        return catalogPromise;
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined && text !== null) { node.textContent = text; }
        return node;
    }

    function icon(classes, color, label) {
        var i = el("i", "fa-solid " + classes);
        if (color) { i.style.color = color; }
        if (label) { i.setAttribute("aria-label", label); i.setAttribute("role", "img"); } else { i.setAttribute("aria-hidden", "true"); }
        return i;
    }

    function errorText(err) {
        var data = err && err.data;
        if (data && typeof data === "object") {
            if (data.detail) { return String(data.detail); }
            return Object.keys(data).map(function (key) {
                var value = data[key];
                return key + ": " + (Array.isArray(value) ? value.map(function (v) { return typeof v === "string" ? v : JSON.stringify(v); }).join(" ") : String(value));
            }).join(" ");
        }
        return (err && err.message) || "Request failed.";
    }

    function showError(box, text) {
        if (!box) { return; }
        box.querySelector("span").textContent = text || "";
        box.hidden = !text;
    }

    function gateOf(row) {
        var gate = null;
        row.permissions.forEach(function (p) { if (p.action === "View") { gate = p.value; } });
        if (gate === null) { row.permissions.forEach(function (p) { if (p.action === "Manage") { gate = p.value; } }); }
        return gate;
    }

    /* ---------- grids ---------- */

    function legend() {
        var p = el("p", "m-0 flex flex-wrap items-center gap-4 text-sm text-text-muted");
        [[icon("fa-circle-check", "var(--dd-success)"), "Granted"], [icon("fa-circle-xmark", "var(--dd-danger)"), "Not granted"],
            [naSwatch(), "Not applicable"], [icon("fa-circle-question", "var(--dd-text)"), "View inherited"]].forEach(function (pair) {
            var span = el("span", "inline-flex items-center gap-1");
            span.appendChild(pair[0]);
            span.appendChild(document.createTextNode(pair[1]));
            p.appendChild(span);
        });
        return p;
    }

    function naSwatch() {
        var s = el("span", "inline-block w-4 h-4 rounded-sm");
        s.style.background = "var(--dd-panel-2)";
        s.setAttribute("aria-hidden", "true");
        return s;
    }

    function cell(row, action, granted, editable) {
        var td = el("td", "text-center");
        var perm = null;
        row.permissions.forEach(function (p) { if (p.action === action) { perm = p; } });
        if (!perm) {
            if (action === "View" && row.view_help) {
                var q = icon("fa-circle-question", "var(--dd-text)", "View inherited");
                q.title = row.view_help;
                td.appendChild(q);
            } else {
                td.style.background = "var(--dd-panel-2)";
                td.setAttribute("aria-label", "Not applicable");
            }
            return td;
        }
        var label = (row.label || row.group) + " " + action.replace("_", " ");
        if (editable) {
            var cb = el("input", "dd-checkbox");
            cb.type = "checkbox";
            cb.value = String(perm.value);
            cb.checked = granted.has(perm.value);
            cb.setAttribute("aria-label", label);
            cb.setAttribute("data-pro-perm", String(perm.value));
            td.appendChild(cb);
        } else if (granted.has(perm.value)) {
            td.appendChild(icon("fa-circle-check", "var(--dd-success)", label + ": granted"));
        } else {
            td.appendChild(icon("fa-circle-xmark", "var(--dd-danger)", label + ": not granted"));
        }
        return td;
    }

    function gridSection(title, caption, rows, columns, granted, editable) {
        var section = el("section", "flex flex-col gap-2");
        section.appendChild(el("h3", "m-0 text-sm font-semibold", title));
        if (caption) { section.appendChild(el("p", "m-0 text-sm text-text-muted", caption)); }
        if (!rows.length) {
            section.appendChild(el("p", "m-0 text-sm text-text-muted", "None in this edition."));
            return section;
        }
        var wrap = el("div", "dd-table-wrap");
        var table = el("table", "dd-table");
        var head = el("tr");
        head.appendChild(el("th", "", "Object"));
        columns.forEach(function (c) { head.appendChild(el("th", "text-center", c[1])); });
        var thead = el("thead");
        thead.appendChild(head);
        table.appendChild(thead);
        var tbody = el("tbody");
        rows.forEach(function (row) {
            var tr = el("tr");
            var gate = gateOf(row);
            if (editable && gate !== null) { tr.setAttribute("data-pro-gate", String(gate)); }
            tr.appendChild(el("td", "font-semibold", row.label || row.group));
            columns.forEach(function (c) { tr.appendChild(cell(row, c[0], granted, editable)); });
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        wrap.appendChild(table);
        section.appendChild(wrap);
        return section;
    }

    function standaloneSection(items, granted, editable) {
        var section = el("section", "flex flex-col gap-2");
        section.appendChild(el("h3", "m-0 text-sm font-semibold", "Additional Permissions"));
        var list = el("div", "flex flex-col gap-1");
        items.forEach(function (item) {
            var line = el(editable ? "label" : "div", "m-0 inline-flex items-center gap-2 font-normal");
            if (editable) {
                var cb = el("input", "dd-checkbox");
                cb.type = "checkbox";
                cb.value = String(item.value);
                cb.checked = granted.has(item.value);
                cb.setAttribute("data-pro-perm", String(item.value));
                line.appendChild(cb);
            } else if (granted.has(item.value)) {
                line.appendChild(icon("fa-circle-check", "var(--dd-success)", "granted"));
            } else {
                line.appendChild(icon("fa-circle-xmark", "var(--dd-danger)", "not granted"));
            }
            line.appendChild(el("span", "", item.label));
            var help = icon("fa-circle-question", "var(--dd-text)");
            help.title = item.help;
            line.appendChild(help);
            list.appendChild(line);
        });
        section.appendChild(list);
        return section;
    }

    function renderGrids(host, cat, granted, editable) {
        host.replaceChildren();
        if (!editable) { host.appendChild(legend()); }
        host.appendChild(gridSection("Object Permissions", null, cat.object_permissions, OBJECT_COLUMNS, granted, editable));
        host.appendChild(gridSection("Group & Member Permissions", null, cat.group_member_permissions, MEMBER_COLUMNS, granted, editable));
        host.appendChild(gridSection("Global Feature Permissions",
            "These apply only when this role is assigned as a global role (they are not scoped per organization or asset).",
            cat.global_permissions, OBJECT_COLUMNS, granted, editable));
        host.appendChild(standaloneSection(cat.standalone, granted, editable));
        if (editable) { host.querySelectorAll("tr[data-pro-gate]").forEach(applyGate); }
    }

    // A row's non-gate cells are enabled only while its gate is ticked (Organization Add, a global-only id, is never gated).
    function applyGate(tr) {
        var gate = tr.getAttribute("data-pro-gate");
        var gateBox = tr.querySelector('input[data-pro-perm="' + gate + '"]');
        tr.querySelectorAll("input[data-pro-perm]").forEach(function (cb) {
            if (cb === gateBox || GLOBAL_ONLY.indexOf(Number(cb.value)) !== -1) { return; }
            cb.disabled = !gateBox.checked;
            if (!gateBox.checked) { cb.checked = false; }
        });
    }

    function grantedSet(role) {
        var set = new Set();
        (role ? role.permissions : []).forEach(function (p) { set.add(p.permission); });
        return set;
    }

    function openDialog(dialog) {
        document.querySelectorAll("details[data-pro-menu][open]").forEach(function (d) { d.open = false; });
        if (!dialog.open) { dialog.showModal(); }
    }

    /* ---------- permissions modal ---------- */

    function showPermissions(id) {
        var role = rolesById[id];
        var dialog = document.getElementById("pro-role-permissions");
        if (!role || !dialog) { return; }
        dialog.querySelector(".dd-dialog__title").textContent = role.name + ": Permissions";
        var host = dialog.querySelector("[data-pro-role-grid-host]");
        host.replaceChildren(el("p", "m-0 text-text-muted", "Loading…"));
        openDialog(dialog);
        catalog().then(function (cat) { renderGrids(host, cat, grantedSet(role), false); })
            .catch(function (err) { host.replaceChildren(el("p", "m-0", errorText(err))); });
    }

    /* ---------- New / Edit Role ---------- */

    var editingId = null;

    function openEditor(role) {
        var dialog = document.getElementById("pro-role-editor");
        if (!dialog) { return; }
        editingId = role ? role.id : null;
        var form = dialog.querySelector("form");
        form.reset();
        dialog.querySelector(".dd-dialog__title").textContent = role ? "Edit Role" : "New Role";
        form.elements.name.value = role ? role.name : "";
        form.elements.description.value = role && role.description ? role.description : "";
        showError(form.querySelector("[data-pro-role-error]"), "");
        var host = form.querySelector("[data-pro-role-grid-host]");
        host.replaceChildren(el("p", "m-0 text-text-muted", "Loading…"));
        openDialog(dialog);
        catalog().then(function (cat) { renderGrids(host, cat, grantedSet(role), true); })
            .catch(function (err) { host.replaceChildren(el("p", "m-0", errorText(err))); });
    }

    function submitEditor(form) {
        var permissions = [];
        form.querySelectorAll("input[data-pro-perm]:checked").forEach(function (cb) {
            permissions.push({ permission: Number(cb.value) });
        });
        var body = { name: form.elements.name.value, description: form.elements.description.value, permissions: permissions };
        var url = editingId === null ? config.api : config.api + editingId + "/";
        var button = form.querySelector("button[type=submit]");
        button.disabled = true;
        DDPro.fetchJSON(url, { method: editingId === null ? "POST" : "PATCH", body: body })
            .then(function () { window.location.reload(); })
            .catch(function (err) { showError(form.querySelector("[data-pro-role-error]"), errorText(err)); button.disabled = false; });
    }

    /* ---------- Clone / Delete ---------- */

    function cloneRole(id) {
        DDPro.fetchJSON(config.api + id + "/clone/", { method: "POST" })
            .then(function (role) { DDPro.toast('Created "' + role.name + '".', "success"); window.setTimeout(function () { window.location.reload(); }, 400); })
            .catch(function (err) { DDPro.toast(errorText(err), "error"); });
    }

    var deletingId = null;

    function openDelete(id) {
        var role = rolesById[id];
        var dialog = document.getElementById("pro-role-delete");
        if (!role || !dialog) { return; }
        deletingId = id;
        var form = dialog.querySelector("form");
        var count = role.global_user_count;
        dialog.querySelector("[data-pro-role-delete-text]").textContent = 'Delete the role "' + role.name + '"? This cannot be undone.' +
            (count ? " " + count + (count === 1 ? " user holds" : " users hold") + " it as a global role." : "");
        var select = form.elements.reassign_to;
        while (select.options.length > 1) { select.remove(1); }
        config.reassign_choices.forEach(function (choice) {
            if (choice.id === id) { return; }
            var option = el("option", "", choice.name);
            option.value = String(choice.id);
            select.appendChild(option);
        });
        showError(form.querySelector("[data-pro-role-error]"), "");
        openDialog(dialog);
    }

    function submitDelete(form) {
        var target = form.elements.reassign_to.value;
        var url = config.api + deletingId + "/" + (target ? "?reassign_to=" + encodeURIComponent(target) : "");
        DDPro.fetchJSON(url, { method: "DELETE" })
            .then(function () { window.location.reload(); })
            .catch(function (err) { showError(form.querySelector("[data-pro-role-error]"), errorText(err)); });
    }

    /* ---------- Role History ---------- */

    function permissionNames(cat) {
        var names = {};
        cat.object_permissions.concat(cat.group_member_permissions, cat.global_permissions).forEach(function (row) {
            row.permissions.forEach(function (p) { names[p.value] = (row.label || row.group) + " " + p.action.replace("_", " "); });
        });
        cat.standalone.forEach(function (item) { names[item.value] = item.label; });
        return names;
    }

    function showHistory(id) {
        var role = rolesById[id];
        var dialog = document.getElementById("pro-role-history");
        if (!role || !dialog) { return; }
        dialog.querySelector(".dd-dialog__title").textContent = role.name + ": Role History";
        var body = dialog.querySelector("[data-pro-role-history-body]");
        body.replaceChildren(el("p", "m-0 text-text-muted", "Loading…"));
        openDialog(dialog);
        Promise.all([DDPro.fetchJSON(config.api + id + "/history/"), catalog()]).then(function (results) {
            var entries = results[0].results;
            var names = permissionNames(results[1]);
            body.replaceChildren();
            if (!entries.length) { body.appendChild(el("p", "m-0 text-text-muted", "No history recorded for this role.")); return; }
            var wrap = el("div", "dd-table-wrap");
            var table = el("table", "dd-table");
            var thead = el("thead");
            var head = el("tr");
            ["When", "User", "Action", "Changes"].forEach(function (h) { head.appendChild(el("th", "", h)); });
            thead.appendChild(head);
            table.appendChild(thead);
            var tbody = el("tbody");
            // Name and description show where they changed (oldest first), so each row reads as one change.
            var before = { name: null, description: null };
            entries.slice().reverse().forEach(function (entry) {
                entry.nameChanged = entry.name !== null && entry.name !== before.name;
                entry.descriptionChanged = entry.name !== null && (entry.description || "") !== (before.description || "");
                if (entry.name !== null) { before = { name: entry.name, description: entry.description }; }
            });
            entries.forEach(function (entry) {
                var tr = el("tr");
                tr.appendChild(el("td", "whitespace-nowrap", new Date(entry.at).toLocaleString()));
                tr.appendChild(el("td", "", entry.user ? entry.user.username : "—"));
                tr.appendChild(el("td", "", entry.action.charAt(0).toUpperCase() + entry.action.slice(1)));
                var cellEl = el("td", "align-top");
                cellEl.style.height = "auto";
                var changes = el("div", "flex flex-col gap-1 py-1");
                if (entry.nameChanged) { changes.appendChild(el("span", "", "Name: " + entry.name)); }
                if (entry.descriptionChanged) { changes.appendChild(el("span", "", "Description: " + (entry.description || "(none)"))); }
                if (entry.added.length) {
                    changes.appendChild(el("span", "", "Added: " + entry.added.map(function (p) { return names[p.permission] || String(p.permission); }).join(", ")));
                }
                if (entry.removed.length) {
                    changes.appendChild(el("span", "", "Removed: " + entry.removed.map(function (p) { return names[p.permission] || String(p.permission); }).join(", ")));
                }
                if (!changes.childNodes.length) { changes.appendChild(el("span", "text-text-muted", "No change recorded")); }
                cellEl.appendChild(changes);
                tr.appendChild(cellEl);
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            wrap.appendChild(table);
            body.appendChild(wrap);
        }).catch(function (err) { body.replaceChildren(el("p", "m-0", errorText(err))); });
    }

    /* ---------- wiring ---------- */

    document.addEventListener("click", function (e) {
        var t = e.target.closest("[data-pro-role-permissions], [data-pro-role-new], [data-pro-role-edit], [data-pro-role-clone], [data-pro-role-delete], [data-pro-role-history], [data-pro-dialog-close]");
        if (!t) { return; }
        if (t.hasAttribute("data-pro-dialog-close")) { t.closest("dialog").close(); return; }
        if (t.hasAttribute("data-pro-role-permissions")) { showPermissions(Number(t.getAttribute("data-pro-role-permissions"))); return; }
        if (t.hasAttribute("data-pro-role-new")) { openEditor(null); return; }
        if (t.hasAttribute("data-pro-role-edit")) { openEditor(rolesById[Number(t.getAttribute("data-pro-role-edit"))]); return; }
        if (t.hasAttribute("data-pro-role-clone")) { cloneRole(Number(t.getAttribute("data-pro-role-clone"))); return; }
        if (t.hasAttribute("data-pro-role-delete")) { openDelete(Number(t.getAttribute("data-pro-role-delete"))); return; }
        if (t.hasAttribute("data-pro-role-history")) { showHistory(Number(t.getAttribute("data-pro-role-history"))); }
    });

    document.addEventListener("change", function (e) {
        var cb = e.target;
        if (!cb.matches || !cb.matches("input[data-pro-perm]")) { return; }
        var tr = cb.closest("tr[data-pro-gate]");
        if (tr && tr.getAttribute("data-pro-gate") === cb.value) { applyGate(tr); }
    });

    var editorForm = document.querySelector("[data-pro-role-form]");
    if (editorForm) { editorForm.addEventListener("submit", function (e) { e.preventDefault(); submitEditor(editorForm); }); }
    var deleteForm = document.querySelector("[data-pro-role-delete-form]");
    if (deleteForm) { deleteForm.addEventListener("submit", function (e) { e.preventDefault(); submitDelete(deleteForm); }); }
}());
