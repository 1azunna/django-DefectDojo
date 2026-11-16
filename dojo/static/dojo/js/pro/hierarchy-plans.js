/*
 * Change Plans pages (pro/hierarchy/plans.html and plan.html).
 *  - List: the Import CSV dialog posts name + file to /api/v2/hierarchy/plans/ and opens the new plan.
 *  - Plan: the filter box narrows every section; the gear menu sends Run Plan, Discard (after Pro's confirmation),
 *    Undo, Re-run Dry Run and Review the Remaining to Pro's v2 endpoints; a refusal is shown in the banner; while the
 *    plan is applying the page reloads every 2 seconds.
 * Every text from the server is set with textContent.
 */
(function () {
    'use strict';

    function config(id) {
        var node = document.getElementById(id);
        return node ? JSON.parse(node.textContent) : null;
    }

    function planUrl(cfg, id) {
        return cfg.urls.plan.replace(/0$/, String(id));
    }

    function errorLines(data, i18n) {
        // A file the server cannot read is a v2 field error: {"file": ["Row 3: ...", ...], "message": ...}.
        if (data && Array.isArray(data.file)) { return data.file.map(String); }
        var errors = (data && Array.isArray(data.errors)) ? data.errors : [];
        return errors.map(function (e) {
            if (e.row) { return i18n.row.replace('%(row)s', e.row).replace('%(message)s', e.message); }
            return e.asset_name ? e.asset_name + ': ' + e.message : (e.message || '');
        });
    }

    function fill(list, lines) {
        while (list.firstChild) { list.removeChild(list.firstChild); }
        lines.forEach(function (line) {
            var li = document.createElement('li');
            li.textContent = line;
            list.appendChild(li);
        });
    }

    function detailOf(data) {
        if (!data) { return ''; }
        if (typeof data.detail === 'string') { return data.detail; }
        if (typeof data.message === 'string') { return data.message; }
        return '';
    }

    /* ---------------- list: Import CSV ---------------- */

    function startList(cfg) {
        var dialog = document.getElementById('plans-import');
        if (!dialog) { return; }
        var form = dialog.querySelector('[data-plans-import]');
        var name = form.querySelector('[data-plans-import-name]');
        var file = form.querySelector('[data-plans-import-file]');
        var chosen = form.querySelector('[data-plans-import-chosen]');
        var problems = form.querySelector('[data-plans-import-problems]');
        var submit = form.querySelector('[data-plans-import-submit]');

        function fieldError(key, text) {
            var node = form.querySelector('[data-plans-error="' + key + '"]');
            node.textContent = text || '';
            node.hidden = !text;
        }
        function reset() {
            form.reset();
            chosen.hidden = true;
            problems.hidden = true;
            fieldError('name', '');
            fieldError('file', '');
        }

        document.addEventListener('click', function (e) {
            if (e.target.closest('[data-plans-import-open]')) { reset(); dialog.showModal(); name.focus(); }
            if (e.target.closest('[data-plans-import-close]')) { dialog.close(); }
        });
        file.addEventListener('change', function () {
            var chosenFile = file.files && file.files[0];
            chosen.hidden = !chosenFile;
            if (!chosenFile) { return; }
            chosen.textContent = chosenFile.name + ' (' + DDPro.fmt.number(chosenFile.size / 1024, { digits: 1 }) + ' KB)';
            if (!name.value.trim()) { name.value = chosenFile.name.replace(/\.csv$/i, ''); }
            fieldError('file', '');
        });
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            var chosenFile = file.files && file.files[0];
            fieldError('name', name.value.trim() ? '' : cfg.i18n.required);
            fieldError('file', chosenFile ? '' : cfg.i18n.required);
            if (!name.value.trim() || !chosenFile) { return; }
            var body = new FormData();
            body.append('name', name.value.trim());
            body.append('file', chosenFile);
            submit.disabled = true;
            problems.hidden = true;
            DDPro.fetchJSON(cfg.urls.create, { method: 'POST', body: body }).then(function (plan) {
                window.location.assign(planUrl(cfg, plan.id));
            }).catch(function (err) {
                submit.disabled = false;
                var lines = errorLines(err.data, cfg.i18n);
                var detail = detailOf(err.data);
                if (!lines.length) { lines = [detail || cfg.i18n.failed]; }
                fill(problems.querySelector('ul'), lines);
                problems.hidden = false;
                DDPro.toast(cfg.i18n.importFailed + (detail ? ': ' + detail : ''), 'danger');
            });
        });
    }

    /* ---------------- plan page ---------------- */

    function startPlan(cfg) {
        var banner = document.querySelector('[data-plan-banner]');
        var dialog = document.getElementById('plan-confirm');
        var pending = null;

        function showBanner(severity, title, lines) {
            banner.className = 'dd-alert dd-alert--' + severity;
            banner.querySelector('i').className = 'fa-solid ' + (severity === 'danger' ? 'fa-circle-exclamation' : 'fa-triangle-exclamation');
            banner.querySelector('[data-plan-banner-title]').textContent = title;
            fill(banner.querySelector('[data-plan-banner-list]'), lines || []);
            banner.hidden = false;
            banner.scrollIntoView({ block: 'nearest' });
        }

        function post(url, body, onOk, failTitle) {
            return DDPro.fetchJSON(url, { method: 'POST', body: body || {} }).then(onOk).catch(function (err) {
                var data = err.data || {};
                if (err.status === 409 && Array.isArray(data.drift)) { window.location.reload(); return; }
                if (err.status === 409 && Array.isArray(data.locked)) {
                    showBanner('warn', detailOf(data), errorLines({ errors: data.locked }, {}));
                    return;
                }
                showBanner('danger', detailOf(data) || failTitle, errorLines(data, {}));
                DDPro.toast(failTitle, 'danger');
            });
        }

        var actions = {
            run: function () {
                return post(cfg.urls.apply, {}, function () { window.location.reload(); }, cfg.i18n.notApplied);
            },
            discard: function () {
                return post(cfg.urls.discard, {}, function () { window.location.reload(); }, cfg.i18n.notDiscarded);
            },
            undo: function () {
                return post(cfg.urls.undo, {}, function (plan) { window.location.assign(planUrl(cfg, plan.id)); }, cfg.i18n.notUndone);
            },
            rerun: function () {
                return post(cfg.urls.rebuild, {}, function (plan) { window.location.assign(planUrl(cfg, plan.id)); }, cfg.i18n.notRerun);
            },
            remaining: function () {
                return post(cfg.urls.rebuild, {}, function (plan) { window.location.assign(planUrl(cfg, plan.id)); }, cfg.i18n.notReviewed);
            }
        };

        function closeMenu() {
            var menu = document.querySelector('details[data-pro-menu][open]');
            if (menu) { menu.open = false; }
        }

        document.addEventListener('click', function (e) {
            var confirmButton = e.target.closest('[data-plan-confirm]');
            if (confirmButton) {
                closeMenu();
                pending = confirmButton.getAttribute('data-plan-confirm');
                var run = pending === 'run';
                dialog.querySelector('[data-plan-confirm-title]').textContent = run ? cfg.i18n.runTitle : cfg.i18n.discardTitle;
                dialog.querySelector('[data-plan-confirm-message]').textContent = run ? cfg.i18n.runMessage : cfg.i18n.discardMessage;
                var accept = dialog.querySelector('[data-plan-confirm-accept]');
                accept.textContent = run ? cfg.i18n.runTitle : confirmButton.textContent.trim();
                accept.className = 'dd-btn ' + (run ? 'dd-btn--primary' : 'dd-btn--danger');
                accept.disabled = false;
                dialog.showModal();
                return;
            }
            if (e.target.closest('[data-plan-confirm-close]')) { dialog.close(); pending = null; return; }
            var acceptButton = e.target.closest('[data-plan-confirm-accept]');
            if (acceptButton && pending) {
                acceptButton.disabled = true;
                var action = pending;
                pending = null;
                actions[action]().then(function () { if (dialog.open) { dialog.close(); } });
                return;
            }
            var actionButton = e.target.closest('[data-plan-action]');
            if (actionButton) {
                closeMenu();
                actionButton.disabled = true;
                actions[actionButton.getAttribute('data-plan-action')]().then(function () { actionButton.disabled = false; });
            }
        });

        var filter = document.querySelector('[data-plan-filter]');
        if (filter) {
            filter.addEventListener('input', function () {
                var needle = filter.value.trim().toLowerCase();
                document.querySelectorAll('[data-plan-section]').forEach(function (section) {
                    var rows = section.querySelectorAll('[data-plan-row]');
                    if (!rows.length) { return; }
                    var shown = 0;
                    rows.forEach(function (row) {
                        var match = !needle || row.textContent.toLowerCase().indexOf(needle) !== -1;
                        row.hidden = !match;
                        if (match) { shown += 1; }
                    });
                    var count = section.querySelector('[data-plan-section-count]');
                    if (count) { count.textContent = DDPro.fmt.number(shown); }
                    section.hidden = !shown;
                });
            });
        }

        if (document.querySelector('[data-plan-applying]')) {
            window.setTimeout(function () { window.location.reload(); }, 2000);
        }
    }

    function start() {
        var list = config('plans-config');
        if (list) { startList(list); }
        var plan = config('plan-config');
        if (plan) { startPlan(plan); }
    }

    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', start); } else { start(); }
})();
