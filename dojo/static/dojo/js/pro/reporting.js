/*
 * Reporting pages (Generated, Templates, Blocks, Themes).
 *  - [data-pro-autosubmit] selects submit their form on change; <details data-pro-menu> kebab menus.
 *  - form[data-pro-confirm] asks before submitting (deletes).
 *  - a[data-pro-drawer] opens its URL (a server-rendered fragment) in the DDPro drawer: the Generate dialog.
 *  - Output format radios inside .dd-segmented toggle the active segment.
 *  - Generated list: while reports are pending/running, polls their status and reloads when one finishes.
 *  - Template editor: add / remove / reorder blocks (drag and drop or arrow buttons).
 *  - Block editor: shows the configuration of the chosen block type, the fields / orderings / variables of
 *    the chosen model, the filter rows and the selected column order.
 *  - Theme editor: colour pickers mirror the hex inputs.
 *  - Schedule form: shows the cadence builder fields of the chosen cadence.
 *  - Calendar feed URL: [data-pro-copy] copies the text of the element it names and confirms with a toast.
 * All data is written with textContent / value / setAttribute, never as HTML.
 */
(function () {
    "use strict";

    function $(selector, rootEl) { return (rootEl || document).querySelector(selector); }
    function $all(selector, rootEl) { return Array.prototype.slice.call((rootEl || document).querySelectorAll(selector)); }
    function readJSON(id) {
        var el = document.getElementById(id);
        if (!el) { return null; }
        try { return JSON.parse(el.textContent); } catch (e) { return null; }
    }

    /* ---------- shared list behaviour ---------- */

    $all("[data-pro-autosubmit]").forEach(function (select) {
        select.addEventListener("change", function () { if (select.form) { select.form.submit(); } });
    });

    function closeMenus(except) {
        $all("details[data-pro-menu][open]").forEach(function (menu) {
            if (menu !== except) { menu.removeAttribute("open"); }
        });
    }
    document.addEventListener("click", function (event) {
        closeMenus(event.target.closest ? event.target.closest("details[data-pro-menu]") : null);
    });
    document.addEventListener("keydown", function (event) { if (event.key === "Escape") { closeMenus(null); } });
    $all("details[data-pro-menu]").forEach(function (menu) {
        menu.addEventListener("toggle", function () {
            var panel = menu.querySelector(".dd-menu");
            var summary = menu.querySelector("summary");
            if (!menu.open || !panel || !summary) { return; }
            var anchor = summary.getBoundingClientRect();
            panel.style.position = "fixed";
            panel.style.right = "auto";
            panel.style.top = (anchor.bottom + 4) + "px";
            var width = panel.offsetWidth;
            var left = menu.hasAttribute("data-align-end") ? anchor.right - width : anchor.left;
            panel.style.left = Math.max(8, Math.min(left, window.innerWidth - width - 8)) + "px";
        });
    });
    window.addEventListener("scroll", function () { closeMenus(null); }, true);

    document.addEventListener("submit", function (event) {
        var form = event.target;
        var message = form.getAttribute && form.getAttribute("data-pro-confirm");
        if (message && !window.confirm(message)) { event.preventDefault(); }
    }, true);

    document.addEventListener("click", function (event) {
        var link = event.target.closest ? event.target.closest("a[data-pro-drawer]") : null;
        if (!link || !window.DDPro || !window.DDPro.drawer) { return; }
        event.preventDefault();
        closeMenus(null);
        window.DDPro.drawer.open(link.getAttribute("href"), { title: link.getAttribute("data-drawer-title") || "", width: "34rem" });
    });

    document.addEventListener("change", function (event) {
        var input = event.target;
        if (!input || input.type !== "radio") { return; }
        var group = input.closest(".dd-segmented");
        if (!group) { return; }
        $all(".dd-segmented__item", group).forEach(function (item) {
            var radio = item.querySelector("input[type=radio]");
            item.classList.toggle("is-active", !!(radio && radio.checked));
        });
    });

    /* ---------- generated list: refresh while reports are queued or running ---------- */

    var generated = $("[data-pro-generated][data-pending]");
    if (generated && window.DDPro && window.DDPro.fetchJSON) {
        var pending = generated.getAttribute("data-pending");
        var statusUrl = generated.getAttribute("data-status-url");
        var polls = 0;
        var poll = function () {
            polls += 1;
            window.DDPro.fetchJSON(statusUrl + "?ids=" + encodeURIComponent(pending)).then(function (data) {
                var reports = (data && data.reports) || {};
                var done = Object.keys(reports).some(function (id) {
                    return reports[id] !== "pending" && reports[id] !== "running";
                });
                if (done) { window.location.reload(); return; }
                if (polls < 200) { window.setTimeout(poll, polls < 20 ? 3000 : 10000); }
            }).catch(function () { /* keep the page as is */ });
        };
        window.setTimeout(poll, 3000);
    }

    /* ---------- template editor ---------- */

    var templateForm = $("[data-pro-template-form]");
    if (templateForm) {
        var list = $("[data-template-blocks]", templateForm);
        var empty = $("[data-template-blocks-empty]", templateForm);
        var rowTemplate = $("template[data-block-row-template]", templateForm);
        var catalog = readJSON("pro-block-catalog") || [];
        var urls = $("[data-preview-url]", templateForm);
        var tagClass = { tabular: "dd-tag--low", detail: "dd-tag--ok", chart: "dd-tag--accent", stock: "dd-tag--neutral" };
        var iconClass = { tabular: "fa-solid fa-table", detail: "fa-solid fa-list", chart: "fa-solid fa-chart-column", stock: "fa-solid fa-file-lines" };
        var dirty = false;
        templateForm.addEventListener("input", function () { dirty = true; });
        templateForm.addEventListener("submit", function () { dirty = false; });

        var refresh = function () {
            var rows = $all("[data-block-row]", list);
            empty.classList.toggle("hidden", rows.length > 0);
            rows.forEach(function (row, index) {
                row.querySelector("[data-move=up]").disabled = index === 0;
                row.querySelector("[data-move=down]").disabled = index === rows.length - 1;
            });
        };

        var addRow = function (block) {
            var fragment = rowTemplate.content.cloneNode(true);
            var row = fragment.querySelector("[data-block-row]");
            row.setAttribute("data-block-id", String(block.id));
            row.querySelector("[data-block-input]").value = String(block.id);
            row.querySelector("[data-block-name]").textContent = block.name;
            row.querySelector("[data-block-summary]").textContent = block.summary;
            var tag = row.querySelector("[data-block-type-tag]");
            tag.classList.add(tagClass[block.type] || "dd-tag--neutral");
            row.querySelector("[data-block-icon]").className = iconClass[block.type] || "fa-solid fa-cube";
            row.querySelector("[data-block-preview]").setAttribute("href", urls.getAttribute("data-preview-url").replace("/0/", "/" + block.id + "/"));
            row.querySelector("[data-block-edit]").setAttribute("href", urls.getAttribute("data-edit-url").replace("/0/", "/" + block.id + "/"));
            list.appendChild(fragment);
            dirty = true;
            refresh();
        };

        var toggle = $("[data-add-existing-toggle]", templateForm);
        var picker = $("[data-add-existing]", templateForm);
        toggle.addEventListener("click", function () {
            picker.hidden = !picker.hidden;
            toggle.setAttribute("aria-expanded", picker.hidden ? "false" : "true");
            if (!picker.hidden) { $("[data-add-existing-select]", picker).focus(); }
        });
        $("[data-add-existing-button]", picker).addEventListener("click", function () {
            var select = $("[data-add-existing-select]", picker);
            var id = parseInt(select.value, 10);
            var block = catalog.find(function (b) { return b.id === id; });
            if (block) { addRow(block); select.value = ""; }
        });

        list.addEventListener("click", function (event) {
            var button = event.target.closest("button");
            if (!button) { return; }
            var row = button.closest("[data-block-row]");
            if (button.hasAttribute("data-remove")) {
                row.remove();
                dirty = true;
            } else if (button.getAttribute("data-move") === "up" && row.previousElementSibling) {
                list.insertBefore(row, row.previousElementSibling);
                dirty = true;
                button.focus();
            } else if (button.getAttribute("data-move") === "down" && row.nextElementSibling) {
                list.insertBefore(row.nextElementSibling, row);
                dirty = true;
                button.focus();
            }
            refresh();
        });

        var dragged = null;
        list.addEventListener("dragstart", function (event) {
            dragged = event.target.closest("[data-block-row]");
            if (dragged) { event.dataTransfer.effectAllowed = "move"; dragged.classList.add("opacity-50"); }
        });
        list.addEventListener("dragend", function () {
            if (dragged) { dragged.classList.remove("opacity-50"); }
            dragged = null;
            refresh();
        });
        list.addEventListener("dragover", function (event) {
            if (!dragged) { return; }
            event.preventDefault();
            var over = event.target.closest("[data-block-row]");
            if (!over || over === dragged) { return; }
            var rect = over.getBoundingClientRect();
            list.insertBefore(dragged, event.clientY > rect.top + rect.height / 2 ? over.nextElementSibling : over);
            dirty = true;
        });

        document.addEventListener("click", function (event) {
            var link = event.target.closest ? event.target.closest("a[data-pro-unsaved-warning]") : null;
            if (link && dirty && !window.confirm(link.getAttribute("data-pro-unsaved-warning"))) { event.preventDefault(); }
        });
        refresh();
    }

    /* ---------- block editor ---------- */

    var blockForm = $("[data-pro-block-form]");
    if (blockForm) {
        var options = readJSON("pro-block-options") || {};
        var operators = readJSON("pro-block-operators") || {};
        var noValueOps = readJSON("pro-block-no-value-ops") || [];
        var order = readJSON("pro-block-field-order") || [];
        var typeSelect = $("[data-block-type]", blockForm);
        var modelSelect = $("[data-block-model]", blockForm);
        var fieldsSelect = $("[data-block-fields]", blockForm);
        var orderingSelect = $("[data-block-ordering]", blockForm);
        var stockSelect = $("[data-block-stock]", blockForm);
        var orderInput = $("[data-fields-order]", blockForm);
        var chips = $("[data-fields-chips]", blockForm);
        var filterRows = $("[data-filter-rows]", blockForm);
        var filterEmpty = $("[data-filter-empty]", blockForm);
        var filterTemplate = $("template[data-filter-row-template]", blockForm);
        var configTitle = $("[data-config-title]", blockForm);

        var fillSelect = function (select, items, value, placeholder) {
            while (select.firstChild) { select.removeChild(select.firstChild); }
            if (placeholder !== undefined) {
                var empty = document.createElement("option");
                empty.value = "";
                empty.textContent = placeholder;
                select.appendChild(empty);
            }
            items.forEach(function (item) {
                var option = document.createElement("option");
                option.value = item.key;
                option.textContent = item.label;
                if (Array.isArray(value) ? value.indexOf(item.key) !== -1 : item.key === value) { option.selected = true; }
                select.appendChild(option);
            });
        };

        var currentModel = function () { return options[modelSelect.value] || options.finding; };

        var renderChips = function () {
            var model = currentModel();
            var labels = {};
            (model ? model.fields : []).forEach(function (f) { labels[f.key] = f.label; });
            chips.textContent = order.map(function (key) { return labels[key] || key; }).join(" → ") || "—";
            orderInput.value = order.join(",");
        };

        var syncOrder = function () {
            var selected = $all("option", fieldsSelect).filter(function (o) { return o.selected; }).map(function (o) { return o.value; });
            order = order.filter(function (key) { return selected.indexOf(key) !== -1; });
            selected.forEach(function (key) { if (order.indexOf(key) === -1) { order.push(key); } });
            renderChips();
        };

        var operatorItems = function (fieldKey) {
            var spec = (currentModel().filters || []).find(function (f) { return f.key === fieldKey; });
            return (spec ? spec.operators : []).map(function (op) { return { key: op, label: operators[op] || op }; });
        };

        var syncFilterRow = function (row) {
            var fieldSelect = row.querySelector("[data-filter-field]");
            var opSelect = row.querySelector("[data-filter-op]");
            var valueInput = row.querySelector("[data-filter-value]");
            var opValue = opSelect.getAttribute("data-value") || opSelect.value;
            fillSelect(opSelect, operatorItems(fieldSelect.value), opValue);
            opSelect.removeAttribute("data-value");
            var needsValue = noValueOps.indexOf(opSelect.value) === -1;
            valueInput.hidden = !needsValue;
            if (!needsValue) { valueInput.value = ""; }
        };

        var buildFilterRow = function (row) {
            var fieldSelect = row.querySelector("[data-filter-field]");
            var fieldValue = fieldSelect.getAttribute("data-value") || fieldSelect.value;
            fillSelect(fieldSelect, currentModel().filters || [], fieldValue);
            fieldSelect.removeAttribute("data-value");
            syncFilterRow(row);
        };

        var refreshFilters = function () {
            filterEmpty.classList.toggle("hidden", $all("[data-filter-row]", filterRows).length > 0);
        };

        var applyModel = function (initial, clearFilters) {
            var model = currentModel();
            if (!model) { return; }
            var detail = typeSelect.value === "detail";
            var selected = initial ? order.slice() : $all("option", fieldsSelect).filter(function (o) { return o.selected; }).map(function (o) { return o.value; });
            fillSelect(fieldsSelect, model.fields.filter(function (f) { return detail || !f.detail_only; }), selected);
            fillSelect(orderingSelect, model.ordering, orderingSelect.value, orderingSelect.options[0] ? orderingSelect.options[0].textContent : "");
            $all("[data-variable-option]", blockForm).forEach(function (label) {
                var applies = typeSelect.value === "chart" || typeSelect.value === "widget" || model.variables.indexOf(label.getAttribute("data-variable-option")) !== -1;
                label.hidden = !applies;
                if (!applies) { label.querySelector("input").checked = false; }
            });
            if (clearFilters) { $all("[data-filter-row]", filterRows).forEach(function (row) { row.remove(); }); }
            $all("[data-filter-row]", filterRows).forEach(buildFilterRow);
            syncOrder();
            refreshFilters();
        };

        var applyType = function () {
            var type = typeSelect.value;
            $all("[data-config]", blockForm).forEach(function (section) {
                section.hidden = section.getAttribute("data-config").split(" ").indexOf(type) === -1;
            });
            if (configTitle) {
                configTitle.textContent = (typeSelect.options[typeSelect.selectedIndex] || {}).textContent + " " + configTitle.getAttribute("data-suffix");
            }
            var stock = stockSelect.value;
            $all("[data-stock]", blockForm).forEach(function (el) {
                el.hidden = el.getAttribute("data-stock").split(" ").indexOf(stock) === -1;
            });
        };

        var widgetSelect = $("[data-block-widget]", blockForm);
        var widgetConfigInput = $("[data-block-widget-config]", blockForm);
        var configureWidgetBtn = $("[data-configure-widget]", blockForm);
        var widgetSchemas = readJSON("pro-widget-schemas") || {};

        if (configureWidgetBtn && widgetSelect) {
            configureWidgetBtn.addEventListener("click", function () {
                var wType = widgetSelect.value;
                if (!wType) {
                    window.alert("Please select a widget first.");
                    return;
                }
                var currentConfig = {};
                try {
                    currentConfig = JSON.parse(widgetConfigInput.value || "{}");
                } catch (e) {
                    currentConfig = {};
                }
                if (window.DDPro && window.DDPro.openWidgetSettings) {
                    window.DDPro.openWidgetSettings({
                        type: wType,
                        title: currentConfig.title || "",
                        refresh_interval: currentConfig.refresh_interval || 0,
                        config: currentConfig,
                        schemas: widgetSchemas,
                        onSave: function (updatedConfig, title, refresh_interval) {
                            if (title !== undefined) { updatedConfig.title = title; }
                            if (refresh_interval !== undefined) { updatedConfig.refresh_interval = refresh_interval; }
                            widgetConfigInput.value = JSON.stringify(updatedConfig);
                        }
                    });
                }
            });
        }

        typeSelect.addEventListener("change", function () { applyType(); applyModel(false, false); });
        stockSelect.addEventListener("change", applyType);
        modelSelect.addEventListener("change", function () { order = []; applyModel(false, true); });
        fieldsSelect.addEventListener("change", syncOrder);
        $("[data-filter-add]", blockForm).addEventListener("click", function () {
            var fragment = filterTemplate.content.cloneNode(true);
            var row = fragment.querySelector("[data-filter-row]");
            filterRows.appendChild(fragment);
            buildFilterRow(row);
            refreshFilters();
            row.querySelector("[data-filter-field]").focus();
        });
        filterRows.addEventListener("change", function (event) {
            var row = event.target.closest("[data-filter-row]");
            if (row && (event.target.hasAttribute("data-filter-field") || event.target.hasAttribute("data-filter-op"))) {
                if (event.target.hasAttribute("data-filter-field")) { row.querySelector("[data-filter-op]").value = ""; }
                syncFilterRow(row);
            }
        });
        filterRows.addEventListener("click", function (event) {
            var button = event.target.closest("[data-filter-remove]");
            if (button) { button.closest("[data-filter-row]").remove(); refreshFilters(); }
        });
        applyType();
        applyModel(true, false);
    }

    /* ---------- schedule form ---------- */

    var cadence = $("[data-pro-cadence]");
    if (cadence) {
        var applyCadence = function () {
            $all("[data-cadence-show]").forEach(function (field) {
                field.hidden = field.getAttribute("data-cadence-show").split(" ").indexOf(cadence.value) === -1;
            });
        };
        cadence.addEventListener("change", applyCadence);
        applyCadence();
    }

    /* ---------- copy buttons (calendar feed URL) ---------- */

    $all("[data-pro-copy]").forEach(function (button) {
        button.addEventListener("click", function () {
            var source = document.getElementById(button.getAttribute("data-pro-copy"));
            if (!source || !navigator.clipboard || !navigator.clipboard.writeText) { return; }
            navigator.clipboard.writeText(source.textContent.trim()).then(function () {
                if (window.DDPro && window.DDPro.toast) { window.DDPro.toast(button.getAttribute("data-copied") || "Copied", "success"); }
            }).catch(function () {
                if (window.DDPro && window.DDPro.toast) { window.DDPro.toast("Copy failed: select the URL and copy it.", "error"); }
            });
        });
    });

    /* ---------- theme editor ---------- */

    $all("[data-color-picker]").forEach(function (picker) {
        var text = document.querySelector("[data-color-text='" + picker.getAttribute("data-color-picker") + "']");
        if (!text) { return; }
        picker.addEventListener("input", function () { text.value = picker.value; });
        text.addEventListener("input", function () {
            if (/^#[0-9a-fA-F]{6}$/.test(text.value)) { picker.value = text.value.toLowerCase(); }
        });
    });
})();
