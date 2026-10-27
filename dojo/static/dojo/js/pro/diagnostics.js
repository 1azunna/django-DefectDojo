/*
 * Diagnostics: the row "View" button opens the event in a native <dialog>. Each event's detail is
 * server-rendered, auto-escaped markup in a <template>; this script only clones it.
 */
(function () {
    "use strict";
    var dialog = document.querySelector("[data-pro-diag-dialog]");
    if (!dialog) {
        return;
    }
    var opener = null;

    function close() {
        if (dialog.open) {
            dialog.close();
        }
    }

    document.addEventListener("click", function (event) {
        var button = event.target.closest ? event.target.closest("[data-pro-diag-open]") : null;
        if (button) {
            var template = document.getElementById(button.getAttribute("data-pro-diag-open"));
            if (!template) {
                return;
            }
            opener = button;
            dialog.replaceChildren(template.content.cloneNode(true));
            var title = dialog.querySelector("[data-pro-diag-title]");
            if (title) {
                title.id = "pro-diag-dialog-title";
                dialog.setAttribute("aria-labelledby", title.id);
            }
            dialog.showModal();
            return;
        }
        if (event.target.closest && event.target.closest("[data-pro-diag-close]")) {
            close();
        }
    });

    // A click on the backdrop (outside the dialog box) closes it.
    dialog.addEventListener("click", function (event) {
        if (event.target === dialog) {
            var box = dialog.getBoundingClientRect();
            var inside = event.clientX >= box.left && event.clientX <= box.right
                && event.clientY >= box.top && event.clientY <= box.bottom;
            if (!inside) {
                close();
            }
        }
    });
    dialog.addEventListener("close", function () {
        if (opener) {
            opener.focus();
        }
    });
})();
