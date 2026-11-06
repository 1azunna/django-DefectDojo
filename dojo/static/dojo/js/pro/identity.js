/*
 * Identity pages.
 * - MFA set-up: "Copy Codes" copies the recovery codes shown once, with the Clipboard API.
 * - SSO settings: show/hide the secret being typed, add/remove claim-mapping rows, unlock Enable once the client ID
 *   and a secret (entered or saved) are there, and Validate Config (posts the form, renders the checks with
 *   textContent; nothing is saved).
 * - Auto-Redirect: submits the sign-in form of the single enabled provider.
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
        if (!enabled) { return; }
        var ready = key && key.value.trim() !== "" && (saved || (secret && secret.value.trim() !== ""));
        enabled.disabled = !ready && !enabled.checked;
    }
    [key, secret].forEach(function (input) { if (input) { input.addEventListener("input", syncEnable); } });
    syncEnable();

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
