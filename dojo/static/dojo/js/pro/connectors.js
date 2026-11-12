/*
 * Connect area pages (upstream / downstream connectors, Add Findings, MCP service).
 * Progressive enhancement only: every action is a plain link or a POST form that works without JS.
 * DOM is built with textContent; nothing from the server is parsed as HTML.
 */
(function () {
    'use strict';

    function $all(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }

    /* ---------- catalog: All / Asset / Finding filter + per-card search ---------- */

    function applyCatalogFilters() {
        var group = document.querySelector('[data-pro-type-filter]');
        var active = group ? group.querySelector('[aria-pressed="true"]') : null;
        var type = active ? active.getAttribute('data-type') : '';
        $all('[data-pro-tile-list]').forEach(function (list) {
            var input = list.querySelector('[data-pro-tile-search]');
            var term = input ? input.value.trim().toLowerCase() : '';
            var shown = 0;
            $all('[data-pro-tile]', list).forEach(function (tile) {
                var ok = (!type || tile.getAttribute('data-type') === type) &&
                    (!term || (tile.getAttribute('data-search') || '').indexOf(term) !== -1);
                tile.hidden = !ok;
                if (ok) { shown += 1; }
            });
            var count = list.querySelector('[data-pro-count]');
            if (count) { count.textContent = String(shown); }
            var empty = list.querySelector('[data-pro-empty]');
            if (empty) { empty.hidden = shown !== 0; }
            $all('[data-pro-tile-group]', list).forEach(function (groupEl) {
                groupEl.hidden = !groupEl.querySelector('[data-pro-tile]:not([hidden])');
            });
        });
    }

    function initCatalog() {
        var group = document.querySelector('[data-pro-type-filter]');
        if (group) {
            group.addEventListener('click', function (event) {
                var button = event.target.closest('[data-type]');
                if (!button) { return; }
                $all('[data-type]', group).forEach(function (b) {
                    var on = b === button;
                    b.setAttribute('aria-pressed', on ? 'true' : 'false');
                    b.classList.toggle('is-active', on);
                });
                applyCatalogFilters();
            });
        }
        $all('[data-pro-tile-search]').forEach(function (input) {
            input.addEventListener('input', applyCatalogFilters);
        });
    }

    /* ---------- kebab / caret menus ---------- */

    function closeMenus(except) {
        $all('[data-pro-menu-list]').forEach(function (menu) {
            if (menu === except) { return; }
            menu.hidden = true;
            var toggle = menu.parentElement.querySelector('[data-pro-menu-toggle]');
            if (toggle) { toggle.setAttribute('aria-expanded', 'false'); }
        });
    }

    function initMenus() {
        document.addEventListener('click', function (event) {
            var insideDetails = event.target.closest ? event.target.closest('details[data-pro-menu]') : null;
            $all('details[data-pro-menu][open]').forEach(function (m) {
                if (m !== insideDetails) { m.removeAttribute('open'); }
            });

            var toggle = event.target.closest('[data-pro-menu-toggle]');
            if (toggle) {
                var menu = toggle.closest('[data-pro-menu]').querySelector('[data-pro-menu-list]');
                var open = menu.hidden;
                closeMenus(menu);
                menu.hidden = !open;
                toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
                if (open) {
                    var first = menu.querySelector('[role="menuitem"]');
                    if (first) { first.focus(); }
                }
                return;
            }
            if (!event.target.closest('[data-pro-menu-list]')) { closeMenus(null); }
        });
        document.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') {
                closeMenus(null);
                $all('details[data-pro-menu][open]').forEach(function (m) { m.removeAttribute('open'); });
            }
        });
    }

    /* ---------- confirm dialogs for destructive POST forms ---------- */

    var confirmDialog = null;

    function getConfirmDialog() {
        if (confirmDialog) { return confirmDialog; }
        var dialog = document.createElement('dialog');
        dialog.className = 'dd-dialog m-auto';
        var header = document.createElement('div');
        header.className = 'dd-dialog__header';
        var title = document.createElement('h2');
        title.className = 'dd-dialog__title';
        title.textContent = 'Confirm';
        header.appendChild(title);
        var body = document.createElement('div');
        body.className = 'dd-dialog__body';
        var text = document.createElement('p');
        text.className = 'm-0';
        body.appendChild(text);
        var footer = document.createElement('div');
        footer.className = 'dd-dialog__footer';
        var cancel = document.createElement('button');
        cancel.type = 'button';
        cancel.className = 'dd-btn dd-btn--outlined';
        cancel.textContent = 'Cancel';
        var ok = document.createElement('button');
        ok.type = 'button';
        ok.className = 'dd-btn dd-btn--danger';
        ok.textContent = 'Confirm';
        footer.appendChild(cancel);
        footer.appendChild(ok);
        dialog.appendChild(header);
        dialog.appendChild(body);
        dialog.appendChild(footer);
        document.body.appendChild(dialog);
        cancel.addEventListener('click', function () { dialog.close(); });
        confirmDialog = { dialog: dialog, text: text, ok: ok };
        return confirmDialog;
    }

    function initConfirms() {
        document.addEventListener('submit', function (event) {
            var form = event.target;
            var message = form.getAttribute && form.getAttribute('data-pro-confirm');
            if (!message || form.__proConfirmed) { return; }
            event.preventDefault();
            var c = getConfirmDialog();
            if (typeof c.dialog.showModal !== 'function') {
                if (window.confirm(message)) { form.__proConfirmed = true; form.submit(); }
                return;
            }
            c.text.textContent = message;
            c.ok.onclick = function () {
                c.dialog.close();
                form.__proConfirmed = true;
                form.submit();
            };
            closeMenus(null);
            c.dialog.showModal();
        });
    }

    /* ---------- dialogs opened by buttons ---------- */

    function initDialogButtons() {
        document.addEventListener('click', function (event) {
            var opener = event.target.closest('[data-pro-open-dialog]');
            if (opener) {
                var dialog = document.getElementById(opener.getAttribute('data-pro-open-dialog'));
                if (!dialog) { return; }
                closeMenus(null);
                if (opener.hasAttribute('data-record')) { fillRecordDialog(dialog, opener); }
                if (opener.hasAttribute('data-errors') || opener.hasAttribute('data-warnings')) { fillErrorsDialog(dialog, opener); }
                dialog.showModal();
                return;
            }
            var closer = event.target.closest('[data-pro-close-dialog]');
            if (closer) { closer.closest('dialog').close(); }
        });
    }

    function fillRecordDialog(dialog, opener) {
        var data = JSON.parse(opener.getAttribute('data-record'));
        var form = dialog.querySelector('form');
        form.setAttribute('action', data.action);
        dialog.querySelector('[data-pro-record-vendor]').value = data.vendor;
        var attrsContainer = dialog.querySelector('[data-pro-record-attributes]');
        if (attrsContainer) {
            attrsContainer.textContent = '';
            var attrs = data.attributes || {};
            var keys = Object.keys(attrs);
            if (keys.length > 0) {
                attrsContainer.hidden = false;
                keys.forEach(function (key) {
                    var label = document.createElement('label');
                    label.className = 'flex flex-col gap-1';
                    var span = document.createElement('span');
                    span.className = 'font-semibold text-xs text-text-muted';
                    span.textContent = key;
                    var input = document.createElement('input');
                    input.type = 'text';
                    input.className = 'dd-input dd-input--sm';
                    input.disabled = true;
                    input.value = typeof attrs[key] === 'object' ? JSON.stringify(attrs[key]) : String(attrs[key]);
                    label.appendChild(span);
                    label.appendChild(input);
                    attrsContainer.appendChild(label);
                });
            } else {
                attrsContainer.hidden = true;
            }
        }
        var product = form.querySelector('[name="product"]');
        var engagement = form.querySelector('[name="engagement"]');
        var state = form.querySelector('[name="state"]');
        var newAssetBox = form.querySelector('[data-pro-new-asset-fields]');
        var assetNameInput = form.querySelector('[name="asset_name"]');
        var orgSelect = form.querySelector('[name="organization"]');

        if (assetNameInput) { assetNameInput.value = ''; }
        if (orgSelect) { orgSelect.value = ''; }
        if (newAssetBox) { newAssetBox.hidden = true; }

        product.value = data.product || '';
        state.value = data.state === 'IGNORED' ? 'IGNORED' : 'GOOD';
        form.setAttribute('data-mapped-product', data.product || '');

        filterEngagements(product.value, engagement);
        engagement.value = data.engagement || '';
        updateFindingsVisibility(form);
    }

    function updateFindingsVisibility(form) {
        if (!form) { return; }
        var productSelect = form.querySelector('[data-pro-remap-product]');
        var findingsBox = form.querySelector('[data-pro-existing-findings]');
        var newAssetBox = form.querySelector('[data-pro-new-asset-fields]');
        if (!productSelect) { return; }
        var mappedProduct = form.getAttribute('data-mapped-product') || '';
        var isNew = productSelect.value === '__new__';
        if (newAssetBox) {
            newAssetBox.hidden = !isNew;
            var nameIn = newAssetBox.querySelector('[name="asset_name"]');
            var orgIn = newAssetBox.querySelector('[name="organization"]');
            if (nameIn) { nameIn.required = isNew; }
            if (orgIn) { orgIn.required = isNew; }
        }
        if (findingsBox) {
            var val = productSelect.value;
            var changed = Boolean(mappedProduct && (isNew || (val && val !== mappedProduct)));
            findingsBox.hidden = !changed;
            if (changed) {
                var checkedRadio = findingsBox.querySelector('input[name="remap_findings"]:checked');
                if (!checkedRadio) {
                    var defaultRadio = findingsBox.querySelector('input[value="move"]');
                    if (defaultRadio) { defaultRadio.checked = true; }
                }
            }
        }
    }

    function filterEngagements(productId, select) {
        if (!select) { return; }
        $all('option', select).forEach(function (option) {
            var owner = option.getAttribute('data-product');
            option.hidden = !!owner && owner !== String(productId);
            option.disabled = option.hidden;
        });
        var current = select.options[select.selectedIndex];
        if (current && current.disabled) { select.value = ''; }
    }

    function initEngagementFilters() {
        $all('[data-pro-product-select]').forEach(function (product) {
            var engagement = product.form.querySelector('[name="engagement"]');
            filterEngagements(product.value, engagement);
            product.addEventListener('change', function () {
                filterEngagements(product.value, engagement);
                updateFindingsVisibility(product.form);
            });
        });
    }

    function fillErrorsDialog(dialog, opener) {
        var errors = [];
        try { errors = JSON.parse(opener.getAttribute('data-errors') || '[]'); } catch (e) {}
        var warnings = [];
        try { warnings = JSON.parse(opener.getAttribute('data-warnings') || '[]'); } catch (e) {}

        var errorsSection = dialog.querySelector('[data-pro-errors-section]');
        var errorsList = dialog.querySelector('[data-pro-errors-list]');
        if (errorsSection && errorsList) {
            errorsList.textContent = '';
            errors.forEach(function (error) {
                var row = document.createElement('tr');
                var cell = document.createElement('td');
                cell.textContent = error;
                row.appendChild(cell);
                errorsList.appendChild(row);
            });
            errorsSection.hidden = errors.length === 0;
        }

        var warningsSection = dialog.querySelector('[data-pro-warnings-section]');
        var warningsList = dialog.querySelector('[data-pro-warnings-list]');
        if (warningsSection && warningsList) {
            warningsList.textContent = '';
            warnings.forEach(function (warning) {
                var row = document.createElement('tr');
                var cell = document.createElement('td');
                cell.textContent = warning;
                row.appendChild(cell);
                warningsList.appendChild(row);
            });
            warningsSection.hidden = warnings.length === 0;
        }
    }

    /* ---------- connector form: secret eye toggle + schedule sentence ---------- */

    function initSecretToggles() {
        // Downstream connector form: show the token or the GitHub App fields for the chosen Authentication Type
        $all('select[name="auth_type"]').forEach(function (select) {
            var form = select.form;
            function sync() {
                $all('[data-pro-auth-panel]', form).forEach(function (panel) {
                    panel.hidden = panel.getAttribute('data-pro-auth-panel') !== select.value;
                });
            }
            select.addEventListener('change', sync);
            sync();
        });
        $all('[data-pro-reveal]').forEach(function (button) {
            var input = document.getElementById(button.getAttribute('data-pro-reveal'));
            button.addEventListener('click', function () {
                var show = input.type === 'password';
                input.type = show ? 'text' : 'password';
                button.setAttribute('aria-pressed', show ? 'true' : 'false');
                var icon = button.querySelector('i');
                if (icon) { icon.className = show ? 'fa-solid fa-eye-slash' : 'fa-solid fa-eye'; }
            });
        });
    }

    function initSchedules() {
        $all('[data-pro-schedule]').forEach(function (section) {
            var prefix = section.getAttribute('data-pro-schedule');
            var noun = section.getAttribute('data-noun');
            var sentence = section.querySelector('[data-pro-sentence]');
            var daily = sentence.getAttribute('data-daily');
            var every = sentence.getAttribute('data-every');
            function value(name) {
                var el = section.querySelector('[name="' + prefix + '_' + name + '"]:checked') ||
                    section.querySelector('select[name="' + prefix + '_' + name + '"]');
                return el ? el.value : '';
            }
            function update() {
                var minute = value('minute');
                var time = value('hour') + ':' + (minute.length < 2 ? '0' + minute : minute) + ' ' + value('ampm');
                var hours = value('interval_hours');
                var template = hours === '24' ? daily : every;
                sentence.textContent = template.replace('__NOUN__', noun).replace('__TIME__', time).replace('__HOURS__', hours);
                $all('[data-pro-ampm]', section).forEach(function (label) {
                    var input = label.querySelector('input');
                    label.setAttribute('aria-checked', input && input.checked ? 'true' : 'false');
                });
            }
            section.addEventListener('change', update);
            update();
        });
    }

    /* ---------- Add Findings: organization / asset / engagement name pickers ---------- */

    function fillDatalist(list, names) {
        list.textContent = '';
        names.forEach(function (name) {
            var option = document.createElement('option');
            option.value = name;
            list.appendChild(option);
        });
    }

    function initAddFindings() {
        var form = document.querySelector('[data-pro-add-findings]');
        if (!form) { return; }
        var url = form.getAttribute('data-options-url');
        var org = form.querySelector('[name="organization_name"]');
        var asset = form.querySelector('[name="asset_name"]');
        var engagement = form.querySelector('[name="engagement_name"]');
        var assets = document.getElementById(asset.getAttribute('list'));
        var engagements = document.getElementById(engagement.getAttribute('list'));
        var timers = {};
        function load(param, value, list, key) {
            clearTimeout(timers[key]);
            if (!value) { fillDatalist(list, []); return; }
            timers[key] = setTimeout(function () {
                window.DDPro.fetchJSON(url + '?' + param + '=' + encodeURIComponent(value)).then(function (data) {
                    fillDatalist(list, data[key] || []);
                }).catch(function () { fillDatalist(list, []); });
            }, 200);
        }
        function syncState() {
            asset.disabled = !org.value.trim();
            engagement.disabled = !asset.value.trim();
        }
        org.addEventListener('input', function () { syncState(); load('organization', org.value.trim(), assets, 'assets'); });
        asset.addEventListener('input', function () { syncState(); load('asset', asset.value.trim(), engagements, 'engagements'); });
        form.addEventListener('submit', function () { asset.disabled = false; engagement.disabled = false; });
        syncState();
        if (org.value.trim()) { load('organization', org.value.trim(), assets, 'assets'); }
        if (asset.value.trim()) { load('asset', asset.value.trim(), engagements, 'engagements'); }
    }

    /* ---------- copy buttons (MCP page) ---------- */

    function initCopyButtons() {
        $all('[data-pro-copy]').forEach(function (button) {
            button.addEventListener('click', function () {
                var source = document.getElementById(button.getAttribute('data-pro-copy'));
                var text = source ? source.textContent : '';
                var done = function () { if (window.DDPro && window.DDPro.toast) { window.DDPro.toast(button.getAttribute('data-copied') || 'Copied', 'success'); } };
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(text).then(done).catch(function () {});
                }
            });
        });
    }

    /* ---------- auto-mapping: toggle organization select visibility ---------- */

    function initAutoMapping() {
        var checkbox = document.querySelector('input[name="auto_map"]');
        var wrap = document.querySelector('[data-pro-auto-map-org-wrap]');
        if (!checkbox || !wrap) { return; }
        function sync() {
            wrap.hidden = !checkbox.checked;
        }
        checkbox.addEventListener('change', sync);
        sync();
    }

    function init() {
        initCatalog();
        initMenus();
        initConfirms();
        initDialogButtons();
        initEngagementFilters();
        initSecretToggles();
        initSchedules();
        initAddFindings();
        initCopyButtons();
        initAutoMapping();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
}());
