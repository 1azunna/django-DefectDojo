/*
 * Universal Parser wizard (connectors-import.md "Universal Parser", P9 9.2).
 *
 *  Step 1 inspects a sample (POST, writes nothing; the file is not stored) and offers its fields to step 2's
 *  selects. Step 3 previews the first findings (POST, writes nothing) and, when editing, shows the impact check.
 *  Submit creates the parser (imports nothing) or saves the mappings as a new revision. Every value from the file is
 *  rendered with textContent. Leaving a dirty wizard asks "Abandon Universal Parser Progress".
 */
(function () {
    'use strict';
    var root = document.querySelector('[data-up-wizard]');
    if (!root || !window.DDPro) { return; }
    var cfg = JSON.parse(document.getElementById('pro-up-config').textContent);
    var edit = cfg.mode === 'edit';
    var step = 1;
    var dirty = false;
    var sample = null;
    var available = [];
    var leaving = null;

    function q(sel) { return root.querySelector(sel); }
    function qa(sel) { return Array.prototype.slice.call(root.querySelectorAll(sel)); }
    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) { node.className = cls; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }

    function fileType() { return edit ? cfg.file_type : q('[data-up-file-type]').value; }
    function recordsPath() { return edit ? cfg.records_path : (q('[data-up-records-path]').value || '').trim(); }

    function lastSegment(path) {
        if (fileType() === 'CSV') { return path; }
        var parts = path.split('.');
        return parts[parts.length - 1].replace(/\[\]$/, '').replace(/^@/, '');
    }

    function showError(message, errors) {
        var box = q('[data-up-error]');
        box.textContent = '';
        if (!message && !errors) { box.hidden = true; return; }
        box.appendChild(el('p', 'm-0', message || ''));
        if (errors) {
            var list = el('ul', 'm-0 mt-1');
            Object.keys(errors).forEach(function (key) {
                (errors[key] || []).forEach(function (text) { list.appendChild(el('li', '', text)); });
            });
            box.appendChild(list);
        }
        box.hidden = false;
    }

    function selects() { return qa('select[data-up-field]'); }

    function selectedValues(select) {
        return Array.prototype.filter.call(select.options, function (o) { return o.selected && o.value; })
            .map(function (o) { return o.value; });
    }

    function setOptions(paths, preselect) {
        selects().forEach(function (select) {
            var keep = selectedValues(select);
            var field = select.getAttribute('data-up-field');
            (preselect[field] || []).forEach(function (p) { if (keep.indexOf(p) === -1) { keep.push(p); } });
            if (select.getAttribute('data-up-multi') !== 'true') { keep = keep.slice(0, 1); }
            var all = paths.slice();
            keep.forEach(function (p) { if (all.indexOf(p) === -1) { all.push(p); } });
            Array.prototype.slice.call(select.options).forEach(function (o) { if (o.value) { select.removeChild(o); } });
            all.forEach(function (p) {
                var option = el('option', '', p);
                option.value = p;
                option.selected = keep.indexOf(p) !== -1;
                select.appendChild(option);
            });
            if (DDPro.select) { DDPro.select.refresh(select); }
        });
    }

    function storedPreselect() {
        var pre = {};
        (cfg.mappings || []).forEach(function (m) { (pre[m.defectdojo_field] = pre[m.defectdojo_field] || []).push(m.query_path); });
        return pre;
    }

    function guessPreselect(paths) {
        // An input named exactly like a DefectDojo field is preselected (e.g. a "title" column for Title).
        var pre = {};
        selects().forEach(function (select) {
            var field = select.getAttribute('data-up-field');
            var match = paths.filter(function (p) { return lastSegment(p).toLowerCase() === field.toLowerCase(); })[0];
            if (match && !selectedValues(select).length) { pre[field] = [match]; }
        });
        return pre;
    }

    function mappings() {
        var out = [];
        selects().forEach(function (select) {
            selectedValues(select).forEach(function (path) {
                out.push({ defectdojo_field: select.getAttribute('data-up-field'), query_path: path, scan_file_field: lastSegment(path) });
            });
        });
        return out;
    }

    function go(n) {
        step = n;
        qa('[data-up-step]').forEach(function (panel) { panel.hidden = panel.getAttribute('data-up-step') !== String(n); });
        qa('[data-up-step-tab]').forEach(function (tab) {
            var current = tab.getAttribute('data-up-step-tab') === String(n);
            var badge = tab.querySelector('.dd-tag');
            badge.className = 'dd-tag ' + (current ? 'dd-tag--blue' : 'dd-tag--neutral');
            if (current) { tab.setAttribute('aria-current', 'step'); } else { tab.removeAttribute('aria-current'); }
        });
        q('[data-up-back]').disabled = n === 1;
        q('[data-up-next]').hidden = n === 3;
        q('[data-up-submit]').hidden = n !== 3;
    }

    function inspectSample() {
        var input = q('[data-up-file]');
        var file = input.files && input.files[0];
        if (!file) {
            if (!edit) { return Promise.reject(new Error(gettextSafe('Choose a scan file.'))); }
            setOptions([], storedPreselect());
            return Promise.resolve();
        }
        if (!edit && !(q('[data-up-label]').value || '').trim()) {
            return Promise.reject(new Error(gettextSafe('Parser Name is required.')));
        }
        var body = new FormData();
        body.append('file', file);
        body.append('file_type', fileType());
        return DDPro.fetchJSON(cfg.inspect_url, { method: 'POST', body: body }).then(function (result) {
            sample = file;
            available = result.fields.map(function (f) { return f.path; });
            if (!edit) {
                q('[data-up-records-path]').value = result.records_path || '';
                q('[data-up-records-row]').hidden = fileType() === 'CSV';
            }
            var note = q('[data-up-inspected]');
            note.textContent = result.records + ' records, ' + result.fields.length + ' fields found.';
            note.hidden = false;
            setOptions(available, edit ? storedPreselect() : guessPreselect(available));
        });
    }

    function renderPreview(result) {
        var count = q('[data-up-preview-count]');
        var list = q('[data-up-preview]');
        list.textContent = '';
        if (!result) {
            count.textContent = gettextSafe('Upload a sample on step 1 to preview the findings.');
            return;
        }
        count.textContent = 'Previewing ' + result.shown + ' of ' + result.total + ' findings parsed...';
        result.findings.forEach(function (finding) {
            var row = el('div', 'dd-card dd-card--small');
            var body = el('div', 'dd-card__body flex flex-col gap-1');
            var head = el('div', 'flex items-center gap-2');
            head.appendChild(el('span', 'dd-tag dd-tag--sm dd-tag--' + String(finding.severity).toLowerCase(), finding.severity));
            head.appendChild(el('span', 'font-semibold', finding.title));
            body.appendChild(head);
            var details = el('details', 'text-sm');
            details.appendChild(el('summary', 'cursor-pointer', 'View Details'));
            var dl = el('dl', 'm-0 mt-2 grid gap-1');
            Object.keys(finding.fields).forEach(function (key) {
                var value = finding.fields[key];
                dl.appendChild(el('dt', 'font-semibold', key));
                var dd = el('dd', 'm-0 whitespace-pre-wrap', Array.isArray(value) ? value.join('\n') : value);
                dl.appendChild(dd);
            });
            details.appendChild(dl);
            body.appendChild(details);
            row.appendChild(body);
            list.appendChild(row);
        });
    }

    function preview() {
        if (!sample) { renderPreview(null); return Promise.resolve(); }
        var body = new FormData();
        body.append('file', sample);
        body.append('file_type', fileType());
        body.append('records_path', recordsPath());
        body.append('mappings', JSON.stringify(mappings()));
        var flags = qa('[data-up-flag]');
        flags.forEach(function (box) { body.append(box.getAttribute('data-up-flag'), box.checked ? 'true' : 'false'); });
        return DDPro.fetchJSON(cfg.preview_url, { method: 'POST', body: body }).then(renderPreview);
    }

    function impact() {
        if (!edit) { return Promise.resolve(); }
        return DDPro.fetchJSON(cfg.impact_url, { method: 'POST', body: { mappings: mappings() } }).then(function (result) {
            var summary = q('[data-up-impact-summary]');
            var changed = result.changed_fields.length ? result.changed_fields.join(', ') : 'none';
            summary.textContent = 'Classification: ' + result.classification + '. Changed fields: ' + changed +
                '. Existing findings under this scan type that you can see: ' + result.existing_findings + '.';
            q('[data-up-identity]').hidden = result.classification !== 'identity';
        });
    }

    function failed(err) {
        var data = err && err.data;
        showError((data && data.error) || err.message, data && data.errors);
    }

    function next() {
        showError(null);
        if (step === 1) {
            inspectSample().then(function () { go(2); }).catch(failed);
        } else if (step === 2) {
            var missing = ['title', 'severity', 'description'].filter(function (f) {
                var s = q('select[data-up-field="' + f + '"]');
                return s && !selectedValues(s).length;
            });
            if (missing.length) { showError(gettextSafe('Title, Severity and Description need at least one input.')); return; }
            Promise.all([preview(), impact()]).then(function () { go(3); }).catch(failed);
        }
    }

    function submit() {
        showError(null);
        var payload;
        if (edit) {
            var ack = q('[data-up-acknowledge]');
            payload = { mappings: mappings(), acknowledge_identity_change: !!(ack && ack.checked) };
        } else {
            payload = { label: (q('[data-up-label]').value || '').trim(), file_type: fileType(), records_path: recordsPath(),
                mappings: mappings() };
            qa('[data-up-flag]').forEach(function (box) { payload[box.getAttribute('data-up-flag')] = box.checked; });
        }
        DDPro.fetchJSON(cfg.submit_url, { method: 'POST', body: payload }).then(function (result) {
            dirty = false;
            window.location.assign(result.url);
        }).catch(function (err) {
            if (err.status === 409) { q('[data-up-identity]').hidden = false; }
            failed(err);
        });
    }

    function gettextSafe(text) { return typeof window.gettext === 'function' ? window.gettext(text) : text; }

    // Leaving a dirty wizard
    var dialog = q('[data-up-abandon]');
    document.addEventListener('click', function (event) {
        var link = event.target.closest && event.target.closest('a[href]');
        if (!link || !dirty || link.target === '_blank' || link.getAttribute('href').charAt(0) === '#') { return; }
        if (typeof dialog.showModal !== 'function') { return; }
        event.preventDefault();
        leaving = link.href;
        dialog.showModal();
    }, true);
    q('[data-up-abandon-cancel]').addEventListener('click', function () { leaving = null; dialog.close(); });
    q('[data-up-abandon-ok]').addEventListener('click', function () {
        dirty = false;
        dialog.close();
        if (leaving) { window.location.assign(leaving); }
    });
    window.addEventListener('beforeunload', function (event) {
        if (dirty) { event.preventDefault(); event.returnValue = ''; }
    });

    root.addEventListener('change', function (event) {
        dirty = true;
        if (event.target.matches('[data-up-file]') && !edit) {
            var file = event.target.files && event.target.files[0];
            var ext = file ? file.name.split('.').pop().toUpperCase() : '';
            if (['CSV', 'JSON', 'XML'].indexOf(ext) !== -1) {
                var select = q('[data-up-file-type]');
                select.value = ext;
                if (DDPro.select) { DDPro.select.refresh(select); }
            }
        }
    });
    root.addEventListener('input', function () { dirty = true; });
    q('[data-up-next]').addEventListener('click', next);
    q('[data-up-back]').addEventListener('click', function () { showError(null); if (step > 1) { go(step - 1); } });
    q('[data-up-submit]').addEventListener('click', submit);
    if (edit) { setOptions([], storedPreselect()); }
    go(1);
}());
