/*
 * Identity pages.
 * - MFA set-up: "Copy Codes" copies the recovery codes shown once, with the Clipboard API.
 * - SSO settings: show/hide the secret being typed, add/remove claim-mapping rows, unlock Enable once the client ID
 *   and a secret (entered or saved) are there, and Validate Config (posts the form, renders the checks with
 *   textContent; nothing is saved).
 * - Auto-Redirect: submits the sign-in form of the single enabled provider.
 * - Login Attempts card: see the second block below; the Login Settings page's card (every kind): the third.
 * - Service Users: "Copy Token" copies the token shown once; forms with data-pro-confirm ask first; the page-size
 *   select submits on change; New Service User fills the username (svc-...) from the label until it is typed in.
 * - Permission Audit: the users and page-size selects submit on change.
 */
(function () {
    "use strict";
    document.addEventListener("click", function (event) {
        var button = event.target.closest ? event.target.closest("[data-pro-mfa-copy]") : null;
        if (!button || !navigator.clipboard) { return; }
        var list = document.getElementById(button.getAttribute("data-pro-mfa-copy"));
        if (!list) { return; }
        var codes = Array.prototype.map.call(list.querySelectorAll("li"), function (li) { return li.textContent.trim(); });
        navigator.clipboard.writeText(codes.join("\n")).then(function () {
            button.classList.add("is-copied");
        });
    });

    /* ---------- Service Users ---------- */

    document.addEventListener("click", function (event) {
        var button = event.target.closest ? event.target.closest("[data-pro-su-copy]") : null;
        if (!button) { return; }
        var source = document.getElementById(button.getAttribute("data-pro-su-copy"));
        var toast = function (text, severity) { if (window.DDPro && window.DDPro.toast) { window.DDPro.toast(text, severity); } };
        if (!source || !navigator.clipboard || !navigator.clipboard.writeText) {
            toast(button.getAttribute("data-copy-failed"), "error");
            return;
        }
        navigator.clipboard.writeText(source.textContent.trim()).then(function () {
            toast(button.getAttribute("data-copied"), "success");
        }, function () {
            toast(button.getAttribute("data-copy-failed"), "error");
        });
    });

    document.addEventListener("submit", function (event) {
        var form = event.target;
        var message = form.getAttribute && form.getAttribute("data-pro-confirm");
        if (message && !window.confirm(message)) { event.preventDefault(); }
    });

    if (document.querySelector("[data-pro-service-users], [data-pro-permission-audit]")) {
        document.querySelectorAll("[data-pro-autosubmit]").forEach(function (select) {
            select.addEventListener("change", function () { if (select.form) { select.form.submit(); } });
        });
    }

    var suLabel = document.querySelector("[data-pro-su-label]");
    var suUsername = document.querySelector("[data-pro-su-username]");
    if (suLabel && suUsername) {
        var typed = suUsername.value.trim() !== "";
        var slug = function (text) {
            return "svc-" + text.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
                .replace(/[^a-z0-9._-]+/g, "-").replace(/^[-._]+|[-._]+$/g, "").slice(0, 146);
        };
        suUsername.addEventListener("input", function () { typed = suUsername.value.trim() !== ""; });
        suLabel.addEventListener("input", function () {
            if (!typed) { suUsername.value = suLabel.value.trim() ? slug(suLabel.value) : ""; }
        });
    }

    var auto = document.querySelector("[data-pro-sso-autosubmit]");
    if (auto) { auto.submit(); }

    var root = document.querySelector("[data-pro-sso]");
    if (!root) { return; }
    var form = root.querySelector("[data-pro-sso-form]");

    // Show / hide the secret being typed (never a saved one: the field is always rendered empty)
    root.addEventListener("click", function (event) {
        var reveal = event.target.closest("[data-pro-sso-reveal]");
        if (!reveal) { return; }
        var input = document.getElementById(reveal.getAttribute("data-pro-sso-reveal"));
        if (input) { input.type = input.type === "password" ? "text" : "password"; }
    });

    // Enable unlocks once the client ID is filled and a secret is entered or saved
    var key = form.querySelector("[name=key]");
    var secret = form.querySelector("[name=secret]");
    var enabled = form.querySelector("[name=enabled]");
    var saved = !!root.querySelector("[data-secret-state=set]");
    function syncEnable() {
        if (!enabled || !key) { return; }  // SAML's page has no client ID or secret
        var ready = key && key.value.trim() !== "" && (saved || (secret && secret.value.trim() !== ""));
        enabled.disabled = !ready && !enabled.checked;
    }
    [key, secret].forEach(function (input) { if (input) { input.addEventListener("input", syncEnable); } });
    syncEnable();

    // SAML: copy an SP URL, show the metadata source chosen, confirm replacing or removing the key pair
    root.addEventListener("click", function (event) {
        var copy = event.target.closest("[data-pro-saml-copy]");
        if (!copy) { return; }
        var input = document.getElementById(copy.getAttribute("data-pro-saml-copy"));
        if (input && navigator.clipboard) { navigator.clipboard.writeText(input.value); }
    });
    var useLocal = form.querySelector("[name=use_local_metadata]");
    var remote = root.querySelector("[data-pro-saml-remote]");
    var local = root.querySelector("[data-pro-saml-local]");
    function syncMetadataSource() {
        if (!useLocal || !remote || !local) { return; }
        remote.hidden = useLocal.checked;
        local.hidden = !useLocal.checked;
    }
    if (useLocal) { useLocal.addEventListener("change", syncMetadataSource); }
    syncMetadataSource();
    root.querySelectorAll("[data-pro-saml-confirm]").forEach(function (confirmForm) {
        confirmForm.addEventListener("submit", function (event) {
            var question = confirmForm.getAttribute("data-pro-saml-confirm");
            if (question && !window.confirm(question)) { event.preventDefault(); }
        });
    });

    // Claim mapping rows (a Django formset: TOTAL_FORMS counts every row, removed rows are marked DELETE)
    var claims = root.querySelector("[data-pro-sso-claims]");
    if (claims) {
        var rows = claims.querySelector("[data-pro-sso-claim-rows]");
        var total = claims.querySelector("[name=claims-TOTAL_FORMS]");
        var empty = claims.querySelector("[data-pro-sso-claim-empty]");
        var template = claims.querySelector("[data-pro-sso-claim-template]");
        var visible = function () {
            return Array.prototype.filter.call(rows.querySelectorAll("[data-pro-sso-claim-row]"), function (row) {
                return !row.hidden;
            }).length;
        };
        claims.addEventListener("click", function (event) {
            if (event.target.closest("[data-pro-sso-claim-add]")) {
                var index = parseInt(total.value, 10) || 0;
                var html = template.innerHTML.replace(/__prefix__/g, String(index));
                rows.insertAdjacentHTML("beforeend", html);
                total.value = String(index + 1);
            }
            var remove = event.target.closest("[data-pro-sso-claim-remove]");
            if (remove) {
                var row = remove.closest("[data-pro-sso-claim-row]");
                var del = row.querySelector("input[name$=-DELETE]");
                if (del) { del.checked = true; }
                row.hidden = true;
            }
            empty.hidden = visible() > 0;
        });
    }

    // Validate Config: the posted values are checked, nothing is saved
    var results = root.querySelector("[data-pro-sso-results]");
    var list = root.querySelector("[data-pro-sso-result-list]");
    var validateButton = root.querySelector("[data-pro-sso-validate]");
    var TAGS = { ok: "dd-tag--ok", warning: "dd-tag--warn", error: "dd-tag--danger" };
    validateButton.addEventListener("click", function () {
        validateButton.disabled = true;
        list.textContent = "";
        DDPro.fetchJSON(root.getAttribute("data-validate-url"), { method: "POST", body: new FormData(form) })
            .then(function (data) {
                (data.checks || []).forEach(function (check) {
                    var item = document.createElement("li");
                    item.className = "flex flex-wrap items-start gap-2";
                    var tag = document.createElement("span");
                    tag.className = "dd-tag dd-tag--sm " + (TAGS[check.status] || "dd-tag--neutral");
                    tag.textContent = check.status;
                    var name = document.createElement("strong");
                    name.textContent = check.check;
                    var message = document.createElement("span");
                    message.className = "text-sm break-all";
                    message.textContent = check.message;
                    item.append(tag, name, message);
                    list.appendChild(item);
                });
            })
            .catch(function (error) {
                var item = document.createElement("li");
                item.textContent = error.message;
                list.appendChild(item);
            })
            .finally(function () {
                results.hidden = false;
                validateButton.disabled = false;
            });
    });
}());

/*
 * Login Attempts card (pro/identity/_login_attempts.html) on a provider page: fetches pro_login_attempts a page at a
 * time, fills every cell with textContent, and turns the debug capture on or off (pro_login_attempts_capture).
 */
(function () {
    "use strict";
    var card = document.querySelector("[data-pro-login-attempts]");
    if (!card || !window.DDPro) { return; }
    var backend = card.getAttribute("data-backend");
    var pageSize = parseInt(card.getAttribute("data-page-size"), 10) || 25;
    var rows = card.querySelector("[data-pro-login-attempts-rows]");
    var empty = card.querySelector("[data-pro-login-attempts-empty]");
    var errorLine = card.querySelector("[data-pro-login-attempts-error]");
    var pager = card.querySelector("[data-pro-login-attempts-pager]");
    var range = card.querySelector("[data-pro-login-attempts-range]");
    var prev = card.querySelector("[data-pro-login-attempts-prev]");
    var next = card.querySelector("[data-pro-login-attempts-next]");
    var capture = card.querySelector("[data-pro-login-attempts-capture]");
    var expires = card.querySelector("[data-pro-login-attempts-expires]");
    var labels = {};
    var template = card.querySelector("[data-pro-login-attempts-labels]");
    Array.prototype.forEach.call(template.content.querySelectorAll("[data-label]"), function (node) {
        labels[node.getAttribute("data-label")] = node.textContent;
    });
    var offset = 0;
    var EM_DASH = "—";

    function cell(text) {
        var td = document.createElement("td");
        td.textContent = text === undefined || text === null || text === "" ? EM_DASH : String(text);
        return td;
    }

    function timeCell(iso) {
        var td = document.createElement("td");
        td.className = "whitespace-nowrap";
        var date = new Date(iso);
        var time = document.createElement("time");
        time.setAttribute("datetime", iso);
        time.title = isNaN(date.getTime()) ? iso : date.toLocaleString();
        time.textContent = DDPro.fmt.relative(iso);
        td.appendChild(time);
        return td;
    }

    function outcomeCell(outcome) {
        var td = document.createElement("td");
        var tag = document.createElement("span");
        tag.className = "dd-tag dd-tag--sm " + (outcome === "success" ? "dd-tag--ok" : "dd-tag--danger");
        tag.textContent = labels[outcome] || outcome;
        td.appendChild(tag);
        return td;
    }

    function errorCell(attempt) {
        var td = cell(attempt.error);
        if (attempt.details) {
            var details = document.createElement("details");
            var summary = document.createElement("summary");
            summary.className = "text-sm text-text-muted cursor-pointer";
            summary.textContent = labels.details;
            var pre = document.createElement("pre");
            pre.className = "text-xs whitespace-pre-wrap break-all m-0";
            pre.textContent = JSON.stringify(attempt.details, null, 2);
            details.append(summary, pre);
            td.appendChild(details);
        }
        return td;
    }

    function showCapture(state) {
        capture.checked = !!(state && state.enabled);
        expires.hidden = !capture.checked || !state.expires_at;
        expires.textContent = expires.hidden ? "" : labels.until + " " + new Date(state.expires_at).toLocaleTimeString();
    }

    function render(data) {
        rows.textContent = "";
        (data.results || []).forEach(function (attempt) {
            var tr = document.createElement("tr");
            tr.append(timeCell(attempt.timestamp), outcomeCell(attempt.outcome),
                cell(attempt.user ? attempt.user.username : attempt.username), cell(attempt.ip),
                cell(attempt.forwarded_for_client_supplied), errorCell(attempt));
            rows.appendChild(tr);
        });
        var count = data.count || 0;
        empty.hidden = count > 0;
        pager.hidden = count <= pageSize;
        range.textContent = (count ? offset + 1 : 0) + "–" + Math.min(offset + pageSize, count) + " " + labels.of + " " + count;
        prev.disabled = offset === 0;
        next.disabled = offset + pageSize >= count;
        showCapture(data.debug_capture);
    }

    function load() {
        errorLine.hidden = true;
        var url = card.getAttribute("data-url") + "?" + new URLSearchParams({ backend: backend, limit: pageSize, offset: offset });
        return DDPro.fetchJSON(url).then(render).catch(function (error) {
            errorLine.textContent = error.message;
            errorLine.hidden = false;
        });
    }

    card.querySelector("[data-pro-login-attempts-refresh]").addEventListener("click", load);
    prev.addEventListener("click", function () { offset = Math.max(0, offset - pageSize); load(); });
    next.addEventListener("click", function () { offset += pageSize; load(); });
    capture.addEventListener("change", function () {
        var body = new FormData();
        body.append("backend", backend);
        body.append("enabled", capture.checked ? "true" : "false");
        capture.disabled = true;
        DDPro.fetchJSON(card.getAttribute("data-capture-url"), { method: "POST", body: body })
            .then(function (data) { showCapture(data.debug_capture); })
            .catch(function (error) {
                capture.checked = !capture.checked;
                errorLine.textContent = error.message;
                errorLine.hidden = false;
            })
            .finally(function () { capture.disabled = false; });
    });
    load();
}());

/*
 * Login Attempts card of the Login Settings page (pro/governance/_login_attempts.html): every kind of sign-in from
 * pro_login_attempts_all, a page at a time, filtered by kind; every cell filled with textContent.
 */
(function () {
    "use strict";
    var card = document.querySelector("[data-pro-login-attempts-all]");
    if (!card || !window.DDPro) { return; }
    var pageSize = parseInt(card.getAttribute("data-page-size"), 10) || 25;
    var rows = card.querySelector("[data-pro-login-attempts-rows]");
    var empty = card.querySelector("[data-pro-login-attempts-empty]");
    var errorLine = card.querySelector("[data-pro-login-attempts-error]");
    var pager = card.querySelector("[data-pro-login-attempts-pager]");
    var range = card.querySelector("[data-pro-login-attempts-range]");
    var prev = card.querySelector("[data-pro-login-attempts-prev]");
    var next = card.querySelector("[data-pro-login-attempts-next]");
    var kindFilter = card.querySelector("[data-pro-login-attempts-kind]");
    var labels = {};
    Array.prototype.forEach.call(card.querySelector("[data-pro-login-attempts-labels]").content
        .querySelectorAll("[data-label]"), function (node) {
        labels[node.getAttribute("data-label")] = node.textContent;
    });
    var offset = 0;
    var EM_DASH = "—";

    function cell(text) {
        var td = document.createElement("td");
        td.textContent = text === undefined || text === null || text === "" ? EM_DASH : String(text);
        return td;
    }

    function timeCell(iso) {
        var td = document.createElement("td");
        td.className = "whitespace-nowrap";
        var date = new Date(iso);
        var time = document.createElement("time");
        time.setAttribute("datetime", iso);
        time.title = isNaN(date.getTime()) ? iso : date.toLocaleString();
        time.textContent = DDPro.fmt.relative(iso);
        td.appendChild(time);
        return td;
    }

    function outcomeCell(outcome) {
        var td = document.createElement("td");
        var tag = document.createElement("span");
        tag.className = "dd-tag dd-tag--sm " + (outcome === "success" ? "dd-tag--ok" : "dd-tag--danger");
        tag.textContent = labels[outcome] || outcome;
        td.appendChild(tag);
        return td;
    }

    function userCell(attempt) {
        if (attempt.user) { return cell(attempt.user.username); }
        var td = cell(attempt.unknown_account ? labels.unknown : attempt.username);
        if (attempt.unknown_account) { td.className = "text-text-muted"; }
        return td;
    }

    function methodCell(attempt) {
        if (attempt.client) { return cell(attempt.client.name ? attempt.client.name + " (" + attempt.client.id + ")" : attempt.client.id); }
        return cell(attempt.backend);
    }

    function render(data) {
        rows.textContent = "";
        (data.results || []).forEach(function (attempt) {
            var tr = document.createElement("tr");
            tr.append(timeCell(attempt.timestamp), cell(labels["kind-" + attempt.kind] || attempt.kind),
                outcomeCell(attempt.outcome), userCell(attempt), methodCell(attempt), cell(attempt.ip),
                cell(attempt.forwarded_for_client_supplied), cell(attempt.error));
            rows.appendChild(tr);
        });
        var count = data.count || 0;
        empty.hidden = count > 0;
        pager.hidden = count <= pageSize;
        range.textContent = (count ? offset + 1 : 0) + "–" + Math.min(offset + pageSize, count) + " " + labels.of + " " + count;
        prev.disabled = offset === 0;
        next.disabled = offset + pageSize >= count;
    }

    function load() {
        errorLine.hidden = true;
        var params = { limit: pageSize, offset: offset };
        if (kindFilter.value) { params.kind = kindFilter.value; }
        return DDPro.fetchJSON(card.getAttribute("data-url") + "?" + new URLSearchParams(params)).then(render)
            .catch(function (error) {
                errorLine.textContent = error.message;
                errorLine.hidden = false;
            });
    }

    card.querySelector("[data-pro-login-attempts-refresh]").addEventListener("click", load);
    kindFilter.addEventListener("change", function () { offset = 0; load(); });
    prev.addEventListener("click", function () { offset = Math.max(0, offset - pageSize); load(); });
    next.addEventListener("click", function () { offset += pageSize; load(); });
    load();
}());

// Group Mapping card (R4): add and remove mapping rows; the server validates and saves the whole list
(function () {
    var card = document.querySelector("[data-pro-group-mapping]");
    if (!card) { return; }
    var list = card.querySelector("[data-pro-gm-list]");
    var empty = card.querySelector("[data-pro-gm-empty]");
    var template = card.querySelector("[data-pro-gm-template]");
    function syncEmpty() { if (empty) { empty.hidden = list.children.length > 0; } }
    card.addEventListener("click", function (event) {
        if (event.target.closest("[data-pro-gm-add]")) {
            list.appendChild(template.content.cloneNode(true));
            syncEmpty();
            var input = list.lastElementChild && list.lastElementChild.querySelector("input");
            if (input) { input.focus(); }
            return;
        }
        var remove = event.target.closest("[data-pro-gm-remove]");
        if (remove) {
            remove.closest("[data-pro-gm-row]").remove();
            syncEmpty();
        }
    });
}());
