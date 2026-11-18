/*
 * Keyboard Triage (/finding/triage): walk a findings list one finding at a time.
 *
 * The queue is read a page at a time from pro_finding_triage_queue and each finding's detail from
 * pro_finding_triage_finding; both only return findings the user may view. No key changes a finding: n opens the
 * Add Note form, and the note is posted, when the form is submitted, to the OSS /api/v2/findings/{id}/notes/ action
 * (its permission check, note history, last-reviewed stamp, @mentions and JIRA comment).
 *
 * Keys: j/k next and previous, ] skip (counted as seen), [ back one, n add note, Enter open (Ctrl/Cmd+Enter in a new
 * tab), Esc leave, ? every shortcut. Keys do nothing while a field has focus or a dialog is open. Text is set with
 * textContent only.
 */
(function () {
    'use strict';

    var gettext = window.gettext || function (s) { return s; };
    var interpolate = window.interpolate || function (fmt, obj) {
        return fmt.replace(/%\((\w+)\)s/g, function (match, name) { return String(obj[name]); });
    };

    var root = document.querySelector('[data-triage-root]');
    var configNode = document.getElementById('dd-triage-config');
    if (!root || !configNode || !window.DDPro) { return; }
    var config = JSON.parse(configNode.textContent);
    // Prefetch the next page when the user is this close to the end of the loaded rows.
    var PREFETCH_MARGIN = 10;

    function q(selector) { return root.querySelector(selector) || document.querySelector(selector); }

    var tbody = q('[data-triage-rows]');
    var queueStatus = q('[data-triage-queue-status]');
    var counter = document.querySelector('[data-triage-counter]');
    var detail = q('[data-triage-detail]');
    var message = q('[data-triage-message]');
    var complete = q('[data-triage-complete]');
    var live = q('[data-triage-live]');
    var noNote = q('[data-triage-no-note]');
    var legendNote = q('[data-triage-legend-note]');
    var noteDialog = document.querySelector('[data-triage-note-dialog]');
    var noteForm = noteDialog.querySelector('[data-triage-note-form]');
    var noteEntry = noteForm.querySelector('textarea[name="entry"]');
    var notePrivate = noteForm.querySelector('[data-triage-note-private]');
    var noteTypeRow = noteForm.querySelector('[data-triage-note-type-row]');
    var noteType = noteForm.querySelector('[data-triage-note-type]');
    var noteError = noteForm.querySelector('[data-triage-note-error]');
    var noteSubmit = noteForm.querySelector('[data-triage-note-submit]');
    var helpDialog = document.querySelector('[data-triage-help]');

    var state;

    function reset() {
        state = {
            rows: [], total: null, hasMore: true, nextOffset: 0, loading: null,
            index: -1, seen: {}, current: null, detailRequest: null, done: false,
        };
        tbody.textContent = '';
    }

    function announce(text) {
        live.textContent = '';
        window.setTimeout(function () { live.textContent = text; }, 30);
    }

    function fmt(n) { return DDPro.fmt.number(n); }

    function show(node, visible) { node.hidden = !visible; }

    function showMessage(title, text) {
        show(detail, false);
        show(complete, false);
        q('[data-triage-message-title]').textContent = title;
        q('[data-triage-message-text]').textContent = text || '';
        show(message, true);
    }

    function updateCounter() {
        if (!counter) { return; }
        if (state.done) {
            counter.textContent = gettext('Done');
        } else if (state.index < 0) {
            counter.textContent = '';
        } else {
            var total = state.total === null ? fmt(state.rows.length) + (state.hasMore ? '+' : '') : fmt(state.total);
            counter.textContent = interpolate(gettext('%(position)s of %(total)s'),
                { position: fmt(state.index + 1), total: total }, true);
        }
    }

    function seenCount() { return Object.keys(state.seen).length; }

    /* ---------------- queue ---------------- */

    function severityClass(severity) {
        var known = ['critical', 'high', 'medium', 'low', 'info'];
        var key = String(severity || '').toLowerCase();
        return 'dd-tag dd-tag--' + (known.indexOf(key) === -1 ? 'neutral' : key);
    }

    function renderRow(row, i) {
        var tr = document.createElement('tr');
        tr.dataset.index = String(i);
        tr.setAttribute('aria-selected', 'false');
        var seenCell = document.createElement('td');
        seenCell.className = 'dd-triage__seen-col';
        var check = document.createElement('i');
        check.className = 'fa-solid fa-check dd-triage__check';
        check.setAttribute('aria-hidden', 'true');
        var checkText = document.createElement('span');
        checkText.className = 'sr-only';
        seenCell.appendChild(check);
        seenCell.appendChild(checkText);
        var sevCell = document.createElement('td');
        var tag = document.createElement('span');
        tag.className = severityClass(row.severity);
        tag.textContent = row.severity || '';
        sevCell.appendChild(tag);
        var titleCell = document.createElement('td');
        var button = document.createElement('button');
        button.type = 'button';
        button.className = 'dd-triage__row-btn';
        button.textContent = row.title;
        button.title = row.title;
        titleCell.appendChild(button);
        var assetCell = document.createElement('td');
        assetCell.className = 'dd-triage__asset';
        assetCell.textContent = row.asset || '';
        tr.appendChild(seenCell);
        tr.appendChild(sevCell);
        tr.appendChild(titleCell);
        tr.appendChild(assetCell);
        tr.addEventListener('click', function () { select(i); });
        return tr;
    }

    function markSeen(i) {
        var row = state.rows[i];
        if (!row) { return; }
        state.seen[row.id] = true;
        var tr = tbody.querySelector('tr[data-index="' + i + '"]');
        if (tr) {
            tr.classList.add('is-seen');
            tr.querySelector('.dd-triage__check').nextSibling.textContent = gettext('Seen');
        }
    }

    function loadPage() {
        if (state.loading) { return state.loading; }
        if (!state.hasMore) { return Promise.resolve(); }
        var url = config.queue_url + '&offset=' + encodeURIComponent(state.nextOffset);
        state.loading = DDPro.fetchJSON(url).then(function (page) {
            var start = state.rows.length;
            page.rows.forEach(function (row, n) {
                state.rows.push(row);
                tbody.appendChild(renderRow(row, start + n));
            });
            state.total = page.total;
            state.hasMore = page.has_more;
            state.nextOffset = page.offset + page.rows.length;
            queueStatus.textContent = state.hasMore ? gettext('More findings load as you go.') : '';
            updateCounter();
        }).catch(function (err) {
            state.hasMore = false;
            var text = err.data && err.data.error ? err.data.error : gettext('The queue could not be loaded.');
            queueStatus.textContent = text;
            throw err;
        }).finally(function () { state.loading = null; });
        return state.loading;
    }

    /* ---------------- moving ---------------- */

    function select(i) {
        if (i < 0) { i = 0; }
        if (i >= state.rows.length) {
            if (state.hasMore) {
                loadPage().then(function () { select(i); }, function () {});
                return;
            }
            finish();
            return;
        }
        state.done = false;
        show(complete, false);
        var previous = tbody.querySelector('tr[aria-selected="true"]');
        if (previous) { previous.setAttribute('aria-selected', 'false'); previous.classList.remove('is-current'); }
        state.index = i;
        var tr = tbody.querySelector('tr[data-index="' + i + '"]');
        if (tr) {
            tr.setAttribute('aria-selected', 'true');
            tr.classList.add('is-current');
            tr.scrollIntoView({ block: 'nearest' });
        }
        updateCounter();
        loadDetail(state.rows[i]);
        if (state.hasMore && i >= state.rows.length - PREFETCH_MARGIN) { loadPage().catch(function () {}); }
    }

    function finish() {
        state.done = true;
        state.current = null;
        var previous = tbody.querySelector('tr[aria-selected="true"]');
        if (previous) { previous.setAttribute('aria-selected', 'false'); previous.classList.remove('is-current'); }
        state.index = state.rows.length;
        show(detail, false);
        show(message, false);
        var text = interpolate(gettext('You reviewed %(seen)s of %(total)s findings (given a note or skipped).'),
            { seen: fmt(seenCount()), total: fmt(state.rows.length) }, true);
        q('[data-triage-complete-text]').textContent = text;
        show(complete, true);
        updateCounter();
        announce(gettext('Queue Complete.') + ' ' + text);
    }

    function setLink(name, link) {
        var a = q('[data-triage-link="' + name + '"]');
        a.textContent = link.name;
        a.href = link.url;
    }

    function loadDetail(row, quiet) {
        if (state.detailRequest) { state.detailRequest.abort(); }
        var controller = new AbortController();
        state.detailRequest = controller;
        state.current = null;
        var url = config.detail_url.replace(/\/0$/, '/' + encodeURIComponent(row.id));
        DDPro.fetchJSON(url, { signal: controller.signal }).then(function (finding) {
            if (controller.signal.aborted) { return; }
            state.current = finding;
            show(message, false);
            var title = q('[data-triage-title]');
            title.textContent = finding.title;
            title.href = finding.url;
            var severity = q('[data-triage-severity]');
            severity.className = severityClass(finding.severity);
            severity.textContent = finding.severity;
            q('[data-triage-status]').textContent = finding.status;
            setLink('organization', finding.organization);
            setLink('asset', finding.asset);
            setLink('engagement', finding.engagement);
            setLink('test', finding.test);
            q('[data-triage-description]').textContent = finding.description;
            q('[data-triage-mitigation]').textContent = finding.mitigation;
            show(noNote, !finding.can_add_note);
            legendNote.classList.toggle('is-disabled', !finding.can_add_note);
            show(detail, true);
            if (quiet) { return; }
            announce(interpolate(gettext('Finding %(position)s: %(title)s, %(severity)s'),
                { position: fmt(state.index + 1), title: finding.title, severity: finding.severity }, true));
        }).catch(function (err) {
            if (err.name === 'AbortError') { return; }
            state.current = { id: row.id, can_add_note: false, missing: true };
            show(noNote, false);
            showMessage(gettext('This finding is not available.'),
                gettext('It was deleted, or you can no longer see it. Press ] to skip it.'));
            announce(gettext('This finding is not available.'));
        });
    }

    /* ---------------- add note ---------------- */

    function dialogOpen() { return !!document.querySelector('dialog[open]') || !!document.querySelector('.modal.in'); }

    function openNote() {
        var finding = state.current;
        if (!finding || finding.missing) { return; }
        if (!finding.can_add_note) {
            announce(gettext("You can't add notes to this finding."));
            return;
        }
        noteForm.reset();
        show(noteError, false);
        noteSubmit.disabled = false;
        noteDialog.querySelector('[data-triage-note-for]').textContent = finding.title;
        var types = finding.note_types;
        noteType.textContent = '';
        if (types) {
            var blank = document.createElement('option');
            blank.value = '';
            blank.textContent = gettext('Choose a note type');
            noteType.appendChild(blank);
            types.forEach(function (t) {
                var option = document.createElement('option');
                option.value = String(t.id);
                option.textContent = t.name;
                noteType.appendChild(option);
            });
            if (DDPro.select && DDPro.select.get && DDPro.select.get(noteType)) { DDPro.select.refresh(noteType); }
        }
        show(noteTypeRow, !!types);
        noteDialog.showModal();
        noteEntry.focus();
    }

    function errorText(err) {
        var data = err.data;
        if (typeof data === 'string' && data) { return data; }
        if (data && typeof data === 'object') {
            var parts = [];
            Object.keys(data).forEach(function (key) {
                var value = data[key];
                parts.push(Array.isArray(value) ? value.join(' ') : String(value));
            });
            if (parts.length) { return parts.join(' '); }
        }
        if (err.status === 403) { return gettext("You can't add notes to this finding."); }
        if (err.status === 404) { return gettext('This finding is not available.'); }
        return gettext('The note was not saved. Try again.');
    }

    function showNoteError(text) {
        noteError.textContent = text;
        show(noteError, true);
    }

    noteForm.addEventListener('submit', function (event) {
        event.preventDefault();
        var finding = state.current;
        var entry = noteEntry.value;
        if (!entry.trim()) {
            showNoteError(gettext('Enter a note.'));
            noteEntry.focus();
            return;
        }
        var body = { entry: entry, private: notePrivate.checked };
        if (finding.note_types) {
            if (!noteType.value) {
                showNoteError(gettext('Choose a note type.'));
                return;
            }
            body.note_type = Number(noteType.value);
        }
        noteSubmit.disabled = true;
        DDPro.fetchJSON(finding.notes_url, { method: 'POST', body: body }).then(function () {
            noteDialog.close();
            markSeen(state.index);
            var text = gettext('Note added. The finding is marked as reviewed.');
            DDPro.toast(text, 'success');
            announce(text);
            loadDetail(state.rows[state.index], true);
        }).catch(function (err) {
            noteSubmit.disabled = false;
            showNoteError(errorText(err));
        });
    });

    noteDialog.querySelector('[data-triage-note-cancel]').addEventListener('click', function () { noteDialog.close(); });
    noteDialog.addEventListener('close', function () { root.focus(); });
    helpDialog.querySelector('[data-triage-help-close]').addEventListener('click', function () { helpDialog.close(); });
    helpDialog.addEventListener('close', function () { root.focus(); });

    /* ---------------- keys ---------------- */

    function typing(target) {
        if (!target || target === document.body) { return false; }
        if (target.isContentEditable) { return true; }
        return /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName) || !!target.closest('.dd-listbox, [role="combobox"]');
    }

    function openCurrent(newTab) {
        var finding = state.current;
        if (!finding || finding.missing) { return; }
        if (newTab) {
            window.open(finding.url, '_blank', 'noopener');
        } else {
            window.location.href = finding.url;
        }
    }

    document.addEventListener('keydown', function (event) {
        if (event.defaultPrevented || event.isComposing || event.altKey) { return; }
        if (typing(event.target) || dialogOpen()) { return; }
        var key = event.key;
        var command = event.ctrlKey || event.metaKey;
        if (key === 'Enter') {
            if (event.target.closest && event.target.closest('a, button')) { return; }
            event.preventDefault();
            openCurrent(command);
            return;
        }
        if (command) { return; }
        switch (key) {
        case 'j': select(state.index + 1); break;
        case 'k': case '[': select(state.done ? state.rows.length - 1 : state.index - 1); break;
        case ']':
            if (state.done) { return; }
            markSeen(state.index);
            select(state.index + 1);
            break;
        case 'n': openNote(); break;
        case 'Escape': window.location.href = config.back_url; break;
        case '?': helpDialog.showModal(); break;
        default: return;
        }
        event.preventDefault();
    });

    q('[data-triage-restart]').addEventListener('click', function () { start(); });

    function start() {
        reset();
        show(complete, false);
        show(message, false);
        updateCounter();
        root.focus();
        loadPage().then(function () {
            if (!state.rows.length) {
                showMessage(gettext('No findings to triage'),
                    gettext('The list has no findings with its current filters. Go back to change them.'));
                announce(gettext('No findings to triage'));
                return;
            }
            select(0);
        }, function (err) {
            showMessage(gettext('The queue could not be loaded.'),
                err.data && err.data.error ? err.data.error : '');
        });
    }

    start();
}());
