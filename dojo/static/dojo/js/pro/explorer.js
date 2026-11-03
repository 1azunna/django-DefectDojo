/*
 * Explorer pages (Vulnerability Explorer, Root Causes, Needs Attention, Tests, Risk Acceptances): small progressive enhancements over
 * server-rendered pages. Everything works without this file except the per-viewer conveniences.
 *
 *  - [popover] menus (column filters, Columns chooser) open anchored under their invoker.
 *  - Multi-select filters: "select all" and option search.
 *  - [data-pro-autosubmit] selects submit their form on change (rows per page).
 *  - Columns chooser and row density per table, remembered in this browser (localStorage, optional); a table's
 *    data-pro-default-hidden columns start hidden.
 *  - [data-pro-rc-open] opens a root cause in the right drawer (DDPro.drawer, HTML fragment).
 *  - Needs Attention: row selection, the bulk "Set priority data" dialog.
 *  - form[data-pro-confirm-dialog] asks in the page's [data-pro-confirm-box] dialog before it submits.
 *  - [data-pro-picker-open] opens an engagement picker dialog (New Test, New Risk Acceptance): options come from the dialog's
 *    data-pro-picker JSON URL, and Continue goes to the chosen option's server-built url.
 * DOM is built with textContent only.
 */
(function () {
    "use strict";

    var STORE = "dd.pro.explorer.";

    function load(key, fallback) {
        try {
            var raw = window.localStorage.getItem(STORE + key);
            return raw ? JSON.parse(raw) : fallback;
        } catch (e) { return fallback; }
    }

    function save(key, value) {
        try { window.localStorage.setItem(STORE + key, JSON.stringify(value)); } catch (e) { /* optional */ }
    }

    /* ---------- anchored popovers ---------- */

    function place(popover) {
        var invoker = document.querySelector('[popovertarget="' + popover.id + '"]');
        if (!invoker) { return; }
        var r = invoker.getBoundingClientRect();
        popover.style.position = "fixed";
        popover.style.inset = "auto";
        popover.style.margin = "0";
        popover.style.top = Math.round(r.bottom + 6) + "px";
        var width = popover.offsetWidth || 288;
        var left = Math.min(Math.max(8, r.left), window.innerWidth - width - 8);
        popover.style.left = Math.round(left) + "px";
        popover.style.maxHeight = Math.max(160, window.innerHeight - r.bottom - 16) + "px";
        popover.style.overflowY = "auto";
    }

    document.addEventListener("toggle", function (e) {
        var el = e.target;
        if (!el || !el.hasAttribute || !el.hasAttribute("popover") || e.newState !== "open") { return; }
        if (el.matches("[data-pro-colfilter], [data-pro-columns-menu], [data-pro-menu]")) {
            place(el);
            var first = el.querySelector("input:not([type=hidden]), select, button");
            if (first && el.matches("[data-pro-colfilter]")) { first.focus({ preventScroll: true }); }
        }
    }, true);
    window.addEventListener("resize", function () {
        document.querySelectorAll("[data-pro-colfilter]:popover-open, [data-pro-columns-menu]:popover-open, [data-pro-menu]:popover-open")
            .forEach(function (el) { el.hidePopover(); });
    });

    /* ---------- multi-select filters ---------- */

    document.addEventListener("change", function (e) {
        var t = e.target;
        if (t.matches("[data-pro-select-all]")) {
            var box = t.closest("form");
            box.querySelectorAll("[data-pro-option]:not([hidden]) input[type=checkbox]").forEach(function (cb) { cb.checked = t.checked; });
        } else if (t.matches("[data-pro-autosubmit]")) {
            t.form.submit();
        }
    });
    document.addEventListener("input", function (e) {
        var t = e.target;
        if (!t.matches("[data-pro-option-search]")) { return; }
        var q = t.value.trim().toLowerCase();
        t.closest("form").querySelectorAll("[data-pro-option]").forEach(function (label) {
            label.hidden = q !== "" && label.textContent.toLowerCase().indexOf(q) === -1;
        });
    });

    /* ---------- columns chooser + density ---------- */

    function applyColumns(table, hidden) {
        var wrap = document.querySelector('[data-pro-table="' + table + '"]');
        if (!wrap) { return; }
        wrap.querySelectorAll("[data-col]").forEach(function (cell) {
            cell.hidden = hidden.indexOf(cell.getAttribute("data-col")) !== -1;
        });
    }

    function defaultHidden(wrap) {
        return (wrap.getAttribute("data-pro-default-hidden") || "").split(" ").filter(Boolean);
    }

    function buildColumnsMenu(menu) {
        var table = menu.getAttribute("data-pro-columns-menu");
        var wrap = document.querySelector('[data-pro-table="' + table + '"]');
        if (!wrap) { return; }
        var hidden = load("cols." + table, defaultHidden(wrap));
        applyColumns(table, hidden);
        menu.replaceChildren();
        wrap.querySelectorAll("thead th[data-col]").forEach(function (th, index) {
            var key = th.getAttribute("data-col");
            var label = document.createElement("label");
            label.className = "dd-menu__item";
            var cb = document.createElement("input");
            cb.type = "checkbox";
            cb.className = "dd-checkbox";
            cb.checked = hidden.indexOf(key) === -1;
            cb.disabled = index === 0; // the identifying column always stays
            cb.addEventListener("change", function () {
                var now = load("cols." + table, defaultHidden(wrap)).filter(function (k) { return k !== key; });
                if (!cb.checked) { now.push(key); }
                save("cols." + table, now);
                applyColumns(table, now);
            });
            var text = document.createElement("span");
            text.textContent = th.textContent.trim();
            label.appendChild(cb);
            label.appendChild(text);
            menu.appendChild(label);
        });
    }

    function applyDensity(button, compact) {
        var table = button.getAttribute("data-pro-density");
        var wrap = document.querySelector('[data-pro-table="' + table + '"]');
        button.setAttribute("aria-pressed", compact ? "true" : "false");
        button.classList.toggle("is-active", compact);
        if (!wrap) { return; }
        wrap.querySelectorAll("tbody td").forEach(function (td) {
            td.style.height = compact ? "2.25rem" : "";
            td.style.paddingTop = compact ? ".25rem" : "";
            td.style.paddingBottom = compact ? ".25rem" : "";
        });
    }

    function initTables(scope) {
        (scope || document).querySelectorAll("[data-pro-columns-menu]").forEach(buildColumnsMenu);
        (scope || document).querySelectorAll("[data-pro-density]").forEach(function (button) {
            applyDensity(button, !!load("density." + button.getAttribute("data-pro-density"), false));
        });
    }

    document.addEventListener("click", function (e) {
        var density = e.target.closest("[data-pro-density]");
        if (density) {
            var key = "density." + density.getAttribute("data-pro-density");
            var compact = !load(key, false);
            save(key, compact);
            applyDensity(density, compact);
            return;
        }
        var empty = e.target.closest("[data-pro-empty]");
        if (empty) {
            var target = document.querySelector(empty.getAttribute("data-pro-empty"));
            if (target) { target.replaceChildren(); }
            return;
        }
        var raw = e.target.closest("[data-pro-toggle-raw]");
        if (raw) {
            var box = document.getElementById(raw.getAttribute("data-pro-toggle-raw"));
            var showRaw = raw.getAttribute("aria-pressed") !== "true";
            raw.setAttribute("aria-pressed", showRaw ? "true" : "false");
            if (box) {
                box.querySelector("[data-pro-raw]").hidden = !showRaw;
                box.querySelector("[data-pro-rendered]").hidden = showRaw;
            }
            return;
        }
        var opener = e.target.closest("[data-pro-rc-open]");
        if (opener) {
            e.preventDefault();
            openRootCause(opener);
        }
    });
    document.addEventListener("keydown", function (e) {
        var opener = e.target.closest && e.target.closest("[data-pro-rc-open]");
        if (opener && e.key === "Enter" && opener.tagName !== "A" && opener.tagName !== "BUTTON") {
            e.preventDefault();
            openRootCause(opener);
        }
    });

    /* ---------- root cause drawer ---------- */

    function openRootCause(opener) {
        if (!window.DDPro || !window.DDPro.drawer) {
            window.location.href = opener.getAttribute("href") || opener.getAttribute("data-pro-rc-open");
            return;
        }
        window.DDPro.drawer.open(opener.getAttribute("data-pro-rc-open"), {
            title: opener.getAttribute("data-pro-rc-title") || "Root Cause",
            width: "min(60rem, 100vw)"
        });
    }

    /* ---------- Needs Attention: selection + bulk dialog ---------- */

    function selection(form) {
        return Array.prototype.slice.call(form.querySelectorAll("input[data-pro-row]:checked"));
    }

    function refreshBulk(form) {
        var count = selection(form).length;
        document.querySelectorAll("[data-pro-bulk-count]").forEach(function (el) { el.textContent = String(count); });
        document.querySelectorAll("[data-pro-bulk-open]").forEach(function (el) { el.disabled = count === 0; });
        var all = form.querySelector("[data-pro-rows-all]");
        if (all) {
            var boxes = form.querySelectorAll("input[data-pro-row]");
            all.checked = boxes.length > 0 && count === boxes.length;
            all.indeterminate = count > 0 && count < boxes.length;
        }
    }

    document.addEventListener("change", function (e) {
        var form = e.target.closest && e.target.closest("[data-pro-bulk-form]");
        if (!form) { return; }
        if (e.target.matches("[data-pro-rows-all]")) {
            form.querySelectorAll("input[data-pro-row]").forEach(function (cb) { cb.checked = e.target.checked; });
        }
        if (e.target.matches("[data-pro-rows-all], input[data-pro-row]")) { refreshBulk(form); }
    });

    document.addEventListener("click", function (e) {
        var open = e.target.closest("[data-pro-bulk-open]");
        if (open) {
            var dialog = document.getElementById(open.getAttribute("data-pro-bulk-open"));
            if (dialog && dialog.showModal) { dialog.showModal(); }
            return;
        }
        var close = e.target.closest("[data-pro-dialog-close]");
        if (close) {
            var d = close.closest("dialog");
            if (d) { d.close(); }
        }
    });

    /* ---------- engagement picker (New Test, New Risk Acceptance) ---------- */

    // A server-built path on this site ("/..."), never "//host" or a scheme.
    function isLocalPath(url) {
        return typeof url === "string" && url.charAt(0) === "/" && url.charAt(1) !== "/" && url.charAt(1) !== "\\";
    }

    function pickerLoad(dialog, query) {
        var select = dialog.querySelector("[data-pro-picker-select]");
        var status = dialog.querySelector("[data-pro-picker-status]");
        var cont = dialog.querySelector("[data-pro-picker-continue]");
        var seq = (dialog._proPickerSeq || 0) + 1;
        dialog._proPickerSeq = seq;
        dialog._proPickerUrls = [];
        select.replaceChildren();
        cont.disabled = true;
        status.textContent = "Loading…";
        var url = dialog.getAttribute("data-pro-picker") + "?q=" + encodeURIComponent(query || "");
        window.DDPro.fetchJSON(url).then(function (data) {
            if (dialog._proPickerSeq !== seq) { return; } // a newer search has replaced this one
            var results = (data && data.results) || [];
            results.forEach(function (row, index) {
                var option = document.createElement("option");
                option.value = String(index);
                option.textContent = (row.name || ("#" + row.id)) + (row.asset ? " (" + row.asset + ")" : "");
                select.appendChild(option);
                dialog._proPickerUrls.push(row.url);
            });
            status.textContent = results.length ? "" : "No engagements found.";
        }).catch(function () {
            if (dialog._proPickerSeq === seq) { status.textContent = "The engagements could not be loaded."; }
        });
    }

    function pickerContinue(dialog) {
        var select = dialog.querySelector("[data-pro-picker-select]");
        var url = (dialog._proPickerUrls || [])[parseInt(select.value, 10)];
        if (isLocalPath(url)) { window.location.assign(url); }
    }

    document.addEventListener("click", function (e) {
        var open = e.target.closest("[data-pro-picker-open]");
        if (open) {
            var dialog = document.getElementById(open.getAttribute("data-pro-picker-open"));
            if (!dialog || !dialog.showModal || !window.DDPro) { return; }
            var search = dialog.querySelector("[data-pro-picker-search]");
            search.value = "";
            pickerLoad(dialog, "");
            dialog.showModal();
            search.focus();
            return;
        }
        var cont = e.target.closest("[data-pro-picker-continue]");
        if (cont) { pickerContinue(cont.closest("dialog")); }
    });
    document.addEventListener("input", function (e) {
        var search = e.target.closest && e.target.closest("[data-pro-picker-search]");
        if (!search) { return; }
        var dialog = search.closest("dialog");
        window.clearTimeout(dialog._proPickerTimer);
        dialog._proPickerTimer = window.setTimeout(function () { pickerLoad(dialog, search.value.trim()); }, 250);
    });
    document.addEventListener("change", function (e) {
        var select = e.target.closest && e.target.closest("[data-pro-picker-select]");
        if (select) { select.closest("dialog").querySelector("[data-pro-picker-continue]").disabled = select.value === ""; }
    });
    document.addEventListener("dblclick", function (e) {
        var option = e.target.closest && e.target.closest("[data-pro-picker-select] option");
        if (option) { pickerContinue(option.closest("dialog")); }
    });

    /* ---------- confirmation dialog for row actions (Risk Acceptances) ---------- */

    var pendingConfirm = null;

    document.addEventListener("submit", function (e) {
        var form = e.target.closest && e.target.closest("form[data-pro-confirm-dialog]");
        var box = document.querySelector("[data-pro-confirm-box]");
        if (!form || !box || !box.showModal) { return; }
        e.preventDefault();
        pendingConfirm = form;
        box.querySelector("[data-pro-confirm-message]").textContent = form.getAttribute("data-pro-confirm-dialog");
        box.showModal();
    });
    document.addEventListener("click", function (e) {
        if (!e.target.closest("[data-pro-confirm-ok]") || !pendingConfirm) { return; }
        var form = pendingConfirm;
        pendingConfirm = null;
        form.submit(); // HTMLFormElement.submit() does not fire "submit" again
    });
    document.addEventListener("close", function (e) {
        if (e.target.matches && e.target.matches("[data-pro-confirm-box]")) { pendingConfirm = null; }
    }, true);

    function init() {
        initTables(document);
        document.querySelectorAll("[data-pro-bulk-form]").forEach(refreshBulk);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
    } else {
        init();
    }
    document.addEventListener("htmx:afterSwap", function (e) { initTables(e.target); });
})();
