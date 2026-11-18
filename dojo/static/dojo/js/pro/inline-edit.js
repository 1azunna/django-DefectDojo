/*
 * Inline Editing on the OSS finding page (pro/workflow/_finding_inline_edit.html, rendered only for users who may
 * edit the finding).
 *
 * Title and Tags in the header, Severity and Planned Remediation in the header table and the Description card are
 * edited in place: click a value (or Tab to its pencil and press Enter) to open a small editor under it. Enter, or
 * clicking elsewhere, keeps the change (Ctrl/Cmd+Enter in the Description); Esc puts the value back. A kept change is
 * marked Unsaved and listed on a card at the bottom of the page; Save Changes sends them all in one PATCH to
 * pro_finding_inline_edit with the version the page was loaded at. The server refuses a stale version (409): the
 * Finding Changed dialog names who changed it and when and offers Reload or Keep Editing. Status is never edited
 * here. Text is set with textContent only.
 */
(function () {
    'use strict';

    var gettext = window.gettext || function (s) { return s; };
    var interpolate = window.interpolate || function (fmt, obj) {
        return fmt.replace(/%\((\w+)\)s/g, function (match, name) { return String(obj[name]); });
    };

    var configNode = document.getElementById('dd-inline-edit-config');
    if (!configNode || !window.DDPro) { return; }
    var config = JSON.parse(configNode.textContent);
    var SAVED_KEY = 'dd-inline-edit-saved';
    var LABELS = {
        title: gettext('Title'),
        tags: gettext('Tags'),
        severity: gettext('Severity'),
        planned_remediation_date: gettext('Planned Remediation Date'),
        description: gettext('Description'),
    };
    var ORDER = ['title', 'tags', 'severity', 'planned_remediation_date', 'description'];

    var version = config.version;
    var server = config.values;
    var pending = {};
    var fields = {};
    var openEditor = null;
    var leaving = false;

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined && text !== null) { node.textContent = text; }
        return node;
    }

    var live = el('div', 'sr-only');
    live.setAttribute('role', 'status');
    live.setAttribute('aria-live', 'polite');
    document.body.appendChild(live);

    function announce(text) {
        live.textContent = '';
        window.setTimeout(function () { live.textContent = text; }, 30);
    }

    function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }

    function value(name) { return Object.prototype.hasOwnProperty.call(pending, name) ? pending[name] : server[name]; }

    /* ---------------- locating the OSS markup ---------------- */

    function headerCells(label) {
        var ths = document.querySelectorAll('#test table th');
        for (var i = 0; i < ths.length; i++) {
            if (ths[i].textContent.trim() === label) {
                var row = ths[i].parentElement.nextElementSibling;
                return { th: ths[i], td: row ? row.cells[ths[i].cellIndex] : null };
            }
        }
        return null;
    }

    function wrapChildren(host) {
        var span = el('span');
        while (host.firstChild) { span.appendChild(host.firstChild); }
        host.appendChild(span);
        return span;
    }

    function findTitle(heading) {
        for (var i = 0; i < heading.childNodes.length; i++) {
            var node = heading.childNodes[i];
            if (node.nodeType === 3 && node.textContent.trim()) {
                var span = el('span', null, node.textContent.trim());
                heading.replaceChild(span, node);
                return span;
            }
        }
        return null;
    }

    function findTags(heading, after) {
        var span = el('span');
        var nodes = Array.prototype.filter.call(heading.children, function (child) {
            return child.matches('sup') ? !!child.querySelector('.tag-label') : child.matches('.tag-label');
        });
        nodes.forEach(function (node) { span.appendChild(node); });
        after.parentNode.insertBefore(span, after.nextSibling);
        return span;
    }

    function findDate() {
        var cells = headerCells('Planned Remediation');
        if (cells && cells.td) { return wrapChildren(cells.td); }
        var anchor = headerCells('Vuln Publish date') || headerCells('Age');
        if (!anchor || !anchor.td) { return null; }
        var th = el('th', null, gettext('Planned Remediation'));
        anchor.th.parentNode.insertBefore(th, anchor.th.nextSibling);
        var td = el('td');
        anchor.td.parentNode.insertBefore(td, anchor.td.nextSibling);
        var span = el('span');
        td.appendChild(span);
        renderInto(span, 'planned_remediation_date', null);
        return span;
    }

    /* ---------------- rendering a value ---------------- */

    function renderInto(node, name, v) {
        node.textContent = '';
        if (name === 'tags') {
            if (!v || !v.length) { node.appendChild(el('span', 'dd-inline-field__empty', gettext('No tags'))); return; }
            v.forEach(function (tag) { node.appendChild(el('span', 'tag-label tag-color', tag)); node.appendChild(document.createTextNode(' ')); });
        } else if (name === 'severity') {
            node.appendChild(el('span', 'label severity severity-' + v, v));
        } else if (name === 'planned_remediation_date') {
            if (v) { node.textContent = v; } else { node.appendChild(el('span', 'dd-inline-field__empty', gettext('Not specified'))); }
        } else {
            node.textContent = v;
        }
    }

    /* ---------------- fields ---------------- */

    function makeField(name, valueEl, block) {
        if (!valueEl) { return; }
        var wrap = el(block ? 'div' : 'span', 'dd-inline-field dd-inline-field--editable' + (block ? ' dd-inline-field--block' : ''));
        // The header table scrolls sideways, which clips a floating editor: in a table cell the editor opens in place.
        if (valueEl.closest('td')) { wrap.classList.add('dd-inline-field--cell'); }
        wrap.dataset.testid = 'inline-field';
        wrap.dataset.field = name;
        valueEl.parentNode.insertBefore(wrap, valueEl);
        wrap.appendChild(valueEl);
        valueEl.classList.add('dd-inline-field__value');
        var edit = el('button', 'dd-inline-field__edit');
        edit.type = 'button';
        edit.dataset.testid = 'inline-field-edit';
        var label = interpolate(gettext('Edit %(field)s'), { field: LABELS[name] }, true);
        edit.setAttribute('aria-label', label);
        edit.title = label;
        var icon = el('i', 'fa-solid fa-pen');
        icon.setAttribute('aria-hidden', 'true');
        edit.appendChild(icon);
        var unsaved = el('span', 'dd-tag dd-tag--warn dd-tag--sm dd-inline-field__unsaved', gettext('Unsaved'));
        unsaved.hidden = true;
        var error = el('span', 'dd-field-error dd-inline-field__error');
        error.setAttribute('role', 'alert');
        error.hidden = true;
        wrap.appendChild(edit);
        wrap.appendChild(unsaved);
        wrap.appendChild(error);
        var field = {
            name: name, wrap: wrap, valueEl: valueEl, edit: edit, unsaved: unsaved, error: error, block: block,
            original: Array.prototype.slice.call(valueEl.childNodes),
        };
        fields[name] = field;
        edit.addEventListener('click', function () { open(field); });
        valueEl.addEventListener('click', function (event) {
            if (event.target.closest('a, button')) { return; }
            open(field);
        });
    }

    function showValue(field) {
        var name = field.name;
        if (Object.prototype.hasOwnProperty.call(pending, name)) {
            renderInto(field.valueEl, name, pending[name]);
            field.unsaved.hidden = false;
        } else {
            field.valueEl.textContent = '';
            field.original.forEach(function (node) { field.valueEl.appendChild(node); });
            field.unsaved.hidden = true;
        }
    }

    function setError(field, text) {
        field.error.textContent = text || '';
        field.error.hidden = !text;
        field.wrap.classList.toggle('has-error', !!text);
    }

    /* ---------------- the editor ---------------- */

    function control(field) {
        var name = field.name;
        var v = value(name);
        var input;
        if (name === 'severity') {
            input = el('select', 'dd-select dd-select--sm');
            config.severities.forEach(function (s) {
                var option = el('option', null, s);
                option.value = s;
                option.selected = s === v;
                input.appendChild(option);
            });
        } else if (name === 'description') {
            input = el('textarea', 'dd-input dd-inline-field__textarea');
            input.rows = 10;
            input.value = v || '';
        } else if (name === 'planned_remediation_date') {
            input = el('input', 'dd-input dd-input--sm');
            input.type = 'date';
            input.value = v || '';
        } else {
            input = el('input', 'dd-input dd-input--sm');
            input.type = 'text';
            input.value = name === 'tags' ? (v || []).join(', ') : (v || '');
            if (name === 'title') { input.maxLength = 511; }
        }
        input.setAttribute('aria-label', LABELS[name]);
        return input;
    }

    function read(field, input) {
        var raw = input.value;
        if (field.name === 'tags') {
            var seen = {};
            return raw.split(',').map(function (t) { return t.trim().toLowerCase(); })
                .filter(function (t) { if (!t || seen[t]) { return false; } seen[t] = true; return true; }).sort();
        }
        if (field.name === 'planned_remediation_date') { return raw || null; }
        if (field.name === 'title') { return raw.trim(); }
        return raw;
    }

    function invalid(field, v) {
        if (field.name === 'title' && !v) { return gettext('Title is required.'); }
        if (field.name === 'description' && !String(v).trim()) { return gettext('Description is required.'); }
        if (field.name === 'planned_remediation_date' && v && !/^\d{4}-\d{2}-\d{2}$/.test(v)) { return gettext('Enter a valid date.'); }
        return null;
    }

    function open(field) {
        if (openEditor) {
            if (openEditor.field === field) { return; }
            if (!keep(openEditor)) { return; }
        }
        var editor = el('div', 'dd-inline-field__editor');
        editor.setAttribute('role', 'group');
        editor.setAttribute('aria-label', interpolate(gettext('Edit %(field)s'), { field: LABELS[field.name] }, true));
        var input = control(field);
        editor.appendChild(input);
        var hint = el('div', 'dd-inline-field__hint', field.name === 'description'
            ? gettext('Ctrl+Enter (⌘+Enter on a Mac) keeps the change. Esc puts the value back.')
            : gettext('Enter keeps the change. Esc puts the value back.'));
        if (field.name === 'tags') { hint.textContent = gettext('Separate tags with commas.') + ' ' + hint.textContent; }
        if (field.name === 'severity') { hint.textContent = gettext('Choosing a severity keeps the change. Esc puts the value back.'); }
        var message = el('div', 'dd-field-error dd-inline-field__editor-error');
        message.setAttribute('role', 'alert');
        message.hidden = true;
        var id = 'dd-inline-hint-' + field.name;
        hint.id = id;
        input.setAttribute('aria-describedby', id);
        editor.appendChild(message);
        editor.appendChild(hint);
        field.wrap.appendChild(editor);
        field.wrap.classList.add('is-editing');
        var state = { field: field, editor: editor, input: input, message: message };
        openEditor = state;
        if (field.name === 'severity' && DDPro.select && DDPro.select.enhance) { DDPro.select.enhance(input); }
        editor.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') {
                if (event.target.closest('.dd-listbox') && event.target.getAttribute('aria-expanded') === 'true') { return; }
                event.preventDefault();
                event.stopPropagation();
                cancel(state);
            } else if (event.key === 'Enter' && !event.isComposing && field.name !== 'severity') {
                var commit = field.name === 'description' ? (event.ctrlKey || event.metaKey) : true;
                if (commit) {
                    event.preventDefault();
                    event.stopPropagation();
                    keep(state, true);
                }
            }
        });
        if (field.name === 'severity') { input.addEventListener('change', function () { keep(state, true); }); }
        editor.addEventListener('focusout', function () {
            window.setTimeout(function () {
                if (openEditor !== state) { return; }
                var active = document.activeElement;
                if (active && (editor.contains(active) || active.closest('.dd-listbox-panel'))) { return; }
                keep(state);
            }, 0);
        });
        var focusTarget = editor.querySelector('.dd-listbox__trigger') || input;
        focusTarget.focus();
        if (input.select && field.name !== 'description' && input.type !== 'date') { input.select(); }
    }

    function close(state, focusEdit) {
        if (DDPro.select && DDPro.select.get && DDPro.select.get(state.input)) { DDPro.select.destroy(state.input); }
        state.editor.remove();
        state.field.wrap.classList.remove('is-editing');
        if (openEditor === state) { openEditor = null; }
        if (focusEdit) { state.field.edit.focus(); }
    }

    function cancel(state) {
        close(state, true);
    }

    function keep(state, focusEdit) {
        var field = state.field;
        var v = read(field, state.input);
        var problem = invalid(field, v);
        if (problem) {
            state.message.textContent = problem;
            state.message.hidden = false;
            state.input.setAttribute('aria-invalid', 'true');
            state.input.focus();
            return false;
        }
        close(state, focusEdit);
        if (same(v, server[field.name])) {
            delete pending[field.name];
        } else {
            pending[field.name] = v;
        }
        setError(field, null);
        showValue(field);
        updateCard();
        if (Object.prototype.hasOwnProperty.call(pending, field.name)) {
            announce(interpolate(gettext('%(field)s changed. Not saved yet.'), { field: LABELS[field.name] }, true));
        }
        return true;
    }

    /* ---------------- the Unsaved Changes card ---------------- */

    var card = el('section', 'dd-card dd-inline-card');
    card.setAttribute('aria-labelledby', 'dd-inline-card-title');
    card.hidden = true;
    var cardHeader = el('div', 'dd-card__header');
    var cardTitle = el('h2', 'dd-card__title', gettext('Unsaved Changes'));
    cardTitle.id = 'dd-inline-card-title';
    cardHeader.appendChild(cardTitle);
    var cardBody = el('div', 'dd-card__body');
    var cardList = el('p', 'dd-inline-card__list');
    var cardError = el('p', 'dd-field-error dd-inline-card__error');
    cardError.setAttribute('role', 'alert');
    cardError.hidden = true;
    var cardActions = el('div', 'dd-inline-card__actions');
    var discardBtn = el('button', 'dd-btn dd-btn--secondary dd-btn--sm', gettext('Discard'));
    discardBtn.type = 'button';
    var saveBtn = el('button', 'dd-btn dd-btn--primary dd-btn--sm', gettext('Save Changes'));
    saveBtn.type = 'button';
    cardActions.appendChild(discardBtn);
    cardActions.appendChild(saveBtn);
    cardBody.appendChild(cardList);
    cardBody.appendChild(cardError);
    cardBody.appendChild(cardActions);
    card.appendChild(cardHeader);
    card.appendChild(cardBody);
    document.body.appendChild(card);

    function names() { return ORDER.filter(function (n) { return Object.prototype.hasOwnProperty.call(pending, n); }); }

    function updateCard() {
        var changed = names();
        card.hidden = !changed.length;
        cardList.textContent = interpolate(gettext('Changed: %(fields)s'),
            { fields: changed.map(function (n) { return LABELS[n]; }).join(', ') }, true);
        if (!changed.length) { showCardError(null); }
    }

    function showCardError(text) {
        cardError.textContent = text || '';
        cardError.hidden = !text;
    }

    discardBtn.addEventListener('click', function () {
        if (openEditor) { close(openEditor); }
        names().forEach(function (n) {
            delete pending[n];
            setError(fields[n], null);
            showValue(fields[n]);
        });
        updateCard();
        announce(gettext('Changes discarded.'));
    });

    function errorText(data) {
        var parts = [];
        Object.keys(data || {}).forEach(function (key) {
            var v = data[key];
            parts.push(Array.isArray(v) ? v.join(' ') : String(v));
        });
        return parts.join(' ');
    }

    saveBtn.addEventListener('click', function () {
        if (openEditor && !keep(openEditor)) { return; }
        var changed = names();
        if (!changed.length) { return; }
        var changes = {};
        changed.forEach(function (n) { changes[n] = pending[n]; });
        saveBtn.disabled = true;
        discardBtn.disabled = true;
        showCardError(null);
        DDPro.fetchJSON(config.url, { method: 'PATCH', body: { version: version, changes: changes } }).then(function () {
            try { window.sessionStorage.setItem(SAVED_KEY, '1'); } catch (e) { /* storage unavailable */ }
            leaving = true;
            window.location.reload();
        }).catch(function (err) {
            saveBtn.disabled = false;
            discardBtn.disabled = false;
            var data = err.data || {};
            if (err.status === 409 && data.code === 'finding_changed') {
                conflict(data);
                return;
            }
            var summary;
            if (err.status === 400 && data.errors) {
                var parts = [];
                Object.keys(data.errors).forEach(function (n) {
                    var text = errorText({ x: data.errors[n] });
                    if (fields[n]) { setError(fields[n], text); }
                    parts.push((LABELS[n] || n) + ': ' + text);
                });
                summary = parts.join(' ');
            } else if (err.status === 403) {
                summary = gettext('You can no longer edit this finding.');
            } else if (err.status === 404) {
                summary = gettext('This finding is no longer available.');
            } else {
                summary = data.error || data.detail || (typeof data === 'string' && data.length < 300 ? data : '') || errorText(data)
                    || gettext('Try again.');
            }
            var text = interpolate(gettext('The changes were not saved. %(reason)s'), { reason: summary }, true);
            showCardError(text);
            announce(text);
        });
    });

    /* ---------------- Finding Changed ---------------- */

    var dialog = el('dialog', 'dd-dialog');
    dialog.setAttribute('aria-labelledby', 'dd-inline-conflict-title');
    var dHeader = el('div', 'dd-dialog__header');
    var dTitle = el('h2', 'dd-dialog__title', gettext('Finding Changed'));
    dTitle.id = 'dd-inline-conflict-title';
    dHeader.appendChild(dTitle);
    var dBody = el('div', 'dd-dialog__body');
    var dWho = el('p');
    var dWhat = el('p', null, gettext('Nothing was overwritten. Reload to see the current finding (your changes are discarded), or keep editing and save them later.'));
    dBody.appendChild(dWho);
    dBody.appendChild(dWhat);
    var dFooter = el('div', 'dd-dialog__footer');
    var keepBtn = el('button', 'dd-btn dd-btn--secondary', gettext('Keep Editing'));
    keepBtn.type = 'button';
    var reloadBtn = el('button', 'dd-btn dd-btn--primary', gettext('Reload'));
    reloadBtn.type = 'button';
    dFooter.appendChild(keepBtn);
    dFooter.appendChild(reloadBtn);
    dialog.appendChild(dHeader);
    dialog.appendChild(dBody);
    dialog.appendChild(dFooter);
    document.body.appendChild(dialog);
    var conflictVersion = null;

    function conflict(data) {
        conflictVersion = data.version;
        var when = data.changed_at ? new Date(data.changed_at).toLocaleString() : null;
        if (data.changed_by && when) {
            dWho.textContent = interpolate(gettext('%(user)s changed this finding on %(when)s, after this page loaded.'),
                { user: data.changed_by, when: when }, true);
        } else if (when) {
            dWho.textContent = interpolate(gettext('This finding was changed on %(when)s, after this page loaded.'),
                { when: when }, true);
        } else {
            dWho.textContent = gettext('This finding was changed after this page loaded.');
        }
        dialog.showModal();
        reloadBtn.focus();
        announce(gettext('Finding Changed.') + ' ' + dWho.textContent);
    }

    keepBtn.addEventListener('click', function () {
        // The user has seen that the finding changed; a later Save is made against the version they were shown.
        if (conflictVersion) { version = conflictVersion; }
        dialog.close();
        saveBtn.focus();
    });
    reloadBtn.addEventListener('click', function () {
        leaving = true;
        window.location.reload();
    });

    window.addEventListener('beforeunload', function (event) {
        if (leaving || !names().length) { return; }
        event.preventDefault();
        event.returnValue = '';
    });

    /* ---------------- start ---------------- */

    var heading = document.querySelector('#test h3.finding-title');
    if (heading) {
        var titleEl = findTitle(heading);
        makeField('title', titleEl, false);
        if (titleEl) { makeField('tags', findTags(heading, fields.title.wrap), false); }
        if (fields.tags && !server.tags.length) { renderInto(fields.tags.valueEl, 'tags', []); fields.tags.original = Array.prototype.slice.call(fields.tags.valueEl.childNodes); }
    }
    var severity = headerCells('Severity');
    if (severity && severity.td) { makeField('severity', severity.td.querySelector('span.label.severity') || wrapChildren(severity.td), false); }
    makeField('planned_remediation_date', findDate(), false);
    if (fields.planned_remediation_date) { fields.planned_remediation_date.original = Array.prototype.slice.call(fields.planned_remediation_date.valueEl.childNodes); }
    makeField('description', document.querySelector('#vuln_desc > pre'), true);

    var saved = null;
    try { saved = window.sessionStorage.getItem(SAVED_KEY); window.sessionStorage.removeItem(SAVED_KEY); } catch (e) { /* storage unavailable */ }
    if (saved) {
        DDPro.toast(gettext('Changes saved.'), 'success');
        announce(gettext('Changes saved.'));
    }
}());
