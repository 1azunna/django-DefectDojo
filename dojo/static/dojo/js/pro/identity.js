/*
 * MFA set-up: "Copy Codes" copies the recovery codes shown once, with the Clipboard API.
 * The codes come from server-rendered, auto-escaped markup; nothing is fetched or stored here.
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
}());
