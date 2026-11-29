/*
 * Advisor > Hierarchy pages (pro/hierarchy/advisor.html and advisor_suggestion.html).
 *  - Check Now: the scope dialog posts {scope_type, scope_id} to /api/v2/hierarchy/health/check/, then polls
 *    /api/v2/hierarchy/health/ every 3 seconds until the run ends and reloads.
 *  - Dismiss (Pro's reasons, a note, "ask again in 90 days" for Intentional), Not Now (snooze 30 days), Restore and
 *    Undo post to the suggestion's v2 endpoints and reload; a refusal is shown in the banner.
 *  - Review: Preview posts the edits (groups left out, new parents renamed) to preview/ and fills the review with the
 *    draft's revision; Apply posts {draft_id, revision} to apply/; while applying the page reloads every 3 seconds.
 *  - Edge suggestions: Accept, Dismiss and Reopen post to /api/vue/edge_suggestions/<id>/<action> and reload; a
 *    refusal (for example a loop the edge would close) is shown in the banner.
 *  - P8 8.4: These Are Not Copies and Undo post to pairs/<pair>/not_copies/ and restore/ and reload; Save Label posts
 *    {verdict, note} to label/ (superusers); a group rename shows where it would land (groups/<gid>/name/).
 * Every text from the server is set with textContent.
 */
(function () {
    'use strict';

    var node = document.getElementById('advisor-config');
    if (!node) { return; }
    var cfg = JSON.parse(node.textContent);

    function actionUrl(name, id) {
        // The reversed URLs end in /suggestions/0/<action>/: swap the 0 for the id.
        return cfg.urls[name].replace('/suggestions/0/', '/suggestions/' + String(id) + '/');
    }

    function detailOf(data) {
        if (!data) { return ''; }
        if (typeof data.detail === 'string') { return data.detail; }
        if (typeof data.message === 'string') { return data.message; }
        var lines = [];
        Object.keys(data).forEach(function (key) {
            if (Array.isArray(data[key])) { lines.push(data[key].join(' ')); }
        });
        return lines.join(' ');
    }

    var banner = document.querySelector('[data-advisor-banner]');

    function showBanner(severity, text) {
        if (!banner) { DDPro.toast(text, severity); return; }
        banner.className = 'dd-alert dd-alert--' + severity;
        banner.querySelector('i').className = 'fa-solid ' + (severity === 'danger' ? 'fa-circle-exclamation' : 'fa-circle-info');
        banner.querySelector('[data-advisor-banner-text]').textContent = text;
        banner.hidden = false;
    }

    function post(target, body) {
        return DDPro.fetchJSON(target, { method: 'POST', body: body || {} }).catch(function (err) {
            showBanner(err.status === 409 || err.status === 429 ? 'warn' : 'danger', detailOf(err.data) || cfg.i18n.failed);
            throw err;
        });
    }

    function reload() { window.location.reload(); }

    function closeOn(dialog) {
        dialog.querySelectorAll('[data-advisor-close]').forEach(function (button) {
            button.addEventListener('click', function () { dialog.close(); });
        });
    }

    /* ---------------- Check Now ---------------- */

    function poll() {
        DDPro.fetchJSON(cfg.urls.health).then(function (health) {
            var run = health.last_run;
            if (run && (run.status === 'queued' || run.status === 'running')) {
                window.setTimeout(poll, 3000);
                return;
            }
            DDPro.toast(cfg.i18n.checkDone, 'success');
            reload();
        }).catch(function () { window.setTimeout(poll, 6000); });
    }

    var checkDialog = document.getElementById('advisor-check');
    var checkOpen = document.querySelector('[data-advisor-check-open]');
    if (checkDialog && checkOpen) {
        closeOn(checkDialog);
        var checkForm = checkDialog.querySelector('[data-advisor-check]');
        var checkError = checkDialog.querySelector('[data-advisor-check-error]');
        checkOpen.addEventListener('click', function () { checkError.hidden = true; checkDialog.showModal(); });
        checkForm.addEventListener('submit', function (event) {
            event.preventDefault();
            var value = checkDialog.querySelector('[data-advisor-check-scope]').value || '';
            if (!value) { checkError.textContent = cfg.i18n.required; checkError.hidden = false; return; }
            var parts = value.split(':');
            var body = { scope_type: parts[0], scope_id: parts[1] ? Number(parts[1]) : null };
            var submit = checkDialog.querySelector('[data-advisor-check-submit]');
            submit.disabled = true;
            DDPro.fetchJSON(cfg.urls.check, { method: 'POST', body: body }).then(function () {
                checkDialog.close();
                checkOpen.disabled = true;
                DDPro.toast(cfg.i18n.checkQueued, 'info');
                showBanner('info', cfg.i18n.checkQueued);
                poll();
            }).catch(function (err) {
                submit.disabled = false;
                checkError.textContent = detailOf(err.data) || cfg.i18n.failed;
                checkError.hidden = false;
            });
        });
        if (document.querySelector('[data-advisor-run="queued"], [data-advisor-run="running"]')) { poll(); }
    }

    /* ---------------- Dismiss, Not Now, Restore, Undo ---------------- */

    var dismissDialog = document.getElementById('advisor-dismiss');
    var dismissing = null;
    if (dismissDialog) {
        closeOn(dismissDialog);
        var dismissForm = dismissDialog.querySelector('[data-advisor-dismiss]');
        var remind = dismissDialog.querySelector('[data-advisor-remind]');
        var syncRemind = function () {
            var reason = dismissForm.querySelector('input[name="reason"]:checked');
            remind.hidden = !reason || reason.value !== 'intentional';
        };
        dismissForm.querySelectorAll('input[name="reason"]').forEach(function (input) {
            input.addEventListener('change', syncRemind);
        });
        document.querySelectorAll('[data-advisor-dismiss-open]').forEach(function (button) {
            button.addEventListener('click', function () {
                dismissing = button.getAttribute('data-advisor-dismiss-open');
                dismissForm.reset();
                syncRemind();
                dismissDialog.querySelector('[data-advisor-dismiss-error]').hidden = true;
                dismissDialog.showModal();
            });
        });
        dismissForm.addEventListener('submit', function (event) {
            event.preventDefault();
            var reason = dismissForm.querySelector('input[name="reason"]:checked');
            var body = { reason: reason ? reason.value : '', note: dismissForm.note.value,
                         remind: !remind.hidden && dismissForm.remind.checked };
            DDPro.fetchJSON(actionUrl('dismiss', dismissing), { method: 'POST', body: body }).then(function () {
                dismissDialog.close();
                DDPro.toast(cfg.i18n.dismissed, 'success');
                reload();
            }).catch(function (err) {
                var error = dismissDialog.querySelector('[data-advisor-dismiss-error]');
                error.textContent = detailOf(err.data) || cfg.i18n.failed;
                error.hidden = false;
            });
        });
    }

    document.querySelectorAll('[data-advisor-snooze]').forEach(function (button) {
        button.addEventListener('click', function () {
            button.disabled = true;
            post(actionUrl('snooze', button.getAttribute('data-advisor-snooze')), { days: 30 }).then(function () {
                DDPro.toast(cfg.i18n.snoozed, 'success');
                reload();
            }).catch(function () { button.disabled = false; });
        });
    });

    document.querySelectorAll('[data-advisor-restore]').forEach(function (button) {
        button.addEventListener('click', function () {
            button.disabled = true;
            post(actionUrl('restore', button.getAttribute('data-advisor-restore'))).then(function () {
                DDPro.toast(cfg.i18n.restored, 'success');
                reload();
            }).catch(function () { button.disabled = false; });
        });
    });

    document.querySelectorAll('[data-advisor-undo]').forEach(function (button) {
        button.addEventListener('click', function () {
            button.disabled = true;
            post(actionUrl('undo', button.getAttribute('data-advisor-undo')), { restore_connector_setting: false })
                .then(function (plan) {
                    DDPro.toast(cfg.i18n.undo, 'success');
                    window.location.href = cfg.urls.plan.replace(/0$/, String(plan.id));
                }).catch(function () { button.disabled = false; });
        });
    });

    /* ---------------- Review: Preview and Apply ---------------- */

    var review = document.querySelector('[data-advisor-review]');

    function edits() {
        var excluded = [];
        var renames = {};
        document.querySelectorAll('[data-advisor-include]').forEach(function (box) {
            if (!box.checked) { excluded.push(box.getAttribute('data-advisor-include')); }
        });
        document.querySelectorAll('[data-advisor-rename]').forEach(function (input) {
            var name = input.value.trim();
            if (name && name !== input.getAttribute('data-original')) { renames[input.getAttribute('data-advisor-rename')] = name; }
        });
        return { groups_excluded: excluded, group_renames: renames, members_excluded: [], member_moves: {} };
    }

    function fillReview(draft) {
        var data = draft.review || {};
        review.hidden = false;
        review.querySelector('[data-advisor-revision]').textContent = '#' + draft.revision;
        review.querySelector('[data-advisor-review-created]').textContent = String((data.created || []).length);
        review.querySelector('[data-advisor-review-moves]').textContent = String(data.moves || 0);
        var notes = review.querySelector('[data-advisor-review-notes]');
        while (notes.firstChild) { notes.removeChild(notes.firstChild); }
        (data.errors || []).concat(data.warnings || []).forEach(function (entry) {
            var li = document.createElement('li');
            li.textContent = (entry.asset_name ? entry.asset_name + ': ' : '') + (entry.message || '');
            notes.appendChild(li);
        });
        (data.left_out || []).forEach(function (entry) {
            var li = document.createElement('li');
            li.textContent = entry.reason + ': ' + entry.members;
            notes.appendChild(li);
        });
        var link = review.querySelector('[data-advisor-review-plan]');
        if (draft.plan) { link.setAttribute('href', cfg.urls.plan.replace(/0$/, String(draft.plan.id))); }
        var apply = review.querySelector('[data-advisor-apply]');
        apply.setAttribute('data-draft', String(draft.id));
        apply.setAttribute('data-revision', String(draft.revision));
        apply.disabled = !!data.empty || (data.errors || []).length > 0;
    }

    var previewButton = document.querySelector('[data-advisor-preview]');
    if (previewButton && review) {
        previewButton.addEventListener('click', function () {
            previewButton.disabled = true;
            post(actionUrl('preview', cfg.suggestion), { edits: edits() }).then(function (draft) {
                previewButton.disabled = false;
                fillReview(draft);
            }).catch(function () { previewButton.disabled = false; review.hidden = true; });
        });
        var applyButton = review.querySelector('[data-advisor-apply]');
        applyButton.addEventListener('click', function () {
            applyButton.disabled = true;
            var body = { draft_id: Number(applyButton.getAttribute('data-draft')),
                         revision: Number(applyButton.getAttribute('data-revision')) };
            post(actionUrl('apply', cfg.suggestion), body).then(function () {
                DDPro.toast(cfg.i18n.applying, 'info');
                reload();
            }).catch(function () { applyButton.disabled = false; });
        });
    }

    /* ---------------- Edge suggestions: Accept, Dismiss, Reopen ---------------- */

    var EDGE_DONE = { accept: 'edgeAccepted', dismiss: 'edgeDismissed', reopen: 'edgeReopened' };
    document.addEventListener('click', function (event) {
        var button = event.target.closest && event.target.closest('[data-advisor-edge]');
        if (!button) { return; }
        var action = button.getAttribute('data-advisor-edge');
        var id = button.getAttribute('data-edge-id');
        if (!EDGE_DONE[action] || !/^[0-9]+$/.test(id || '')) { return; }
        var target = cfg.urls['edge_' + action].replace('/edge_suggestions/0/', '/edge_suggestions/' + id + '/');
        button.disabled = true;
        post(target, action === 'dismiss' ? { reason: '' } : {}).then(function () {
            DDPro.toast(cfg.i18n[EDGE_DONE[action]], 'success');
            reload();
        }).catch(function () { button.disabled = false; });
    });

    /* ---------------- P8 8.4: pairs, labels, the group name check ---------------- */

    function pairUrl(name, pair) {
        // Reversed as /suggestions/0/pairs/PAIR/<action>/: swap in the suggestion and the pair ("12-40").
        return actionUrl(name, cfg.suggestion).replace('/pairs/PAIR/', '/pairs/' + encodeURIComponent(pair) + '/');
    }

    document.querySelectorAll('[data-advisor-pair-action]').forEach(function (button) {
        button.addEventListener('click', function () {
            var action = button.getAttribute('data-advisor-pair-action');
            var pair = button.getAttribute('data-pair') || '';
            if ((action !== 'not_copies' && action !== 'restore') || !/^[0-9]+-[0-9]+$/.test(pair)) { return; }
            button.disabled = true;
            post(pairUrl(action === 'restore' ? 'pair_restore' : 'pair_not_copies', pair)).then(function () {
                DDPro.toast(action === 'restore' ? cfg.i18n.pairRestored : cfg.i18n.notCopies, 'success');
                reload();
            }).catch(function () { button.disabled = false; });
        });
    });

    var labelForm = document.querySelector('[data-advisor-label]');
    if (labelForm) {
        labelForm.addEventListener('submit', function (event) {
            event.preventDefault();
            var chosen = labelForm.querySelector('input[name="verdict"]:checked');
            var error = labelForm.querySelector('[data-advisor-label-error]');
            if (!chosen) {
                error.textContent = cfg.i18n.required;
                error.hidden = false;
                return;
            }
            error.hidden = true;
            var save = labelForm.querySelector('[data-advisor-label-save]');
            save.disabled = true;
            post(actionUrl('label', cfg.suggestion), { verdict: chosen.value,
                                                       note: labelForm.querySelector('textarea[name="note"]').value })
                .then(function () {
                    DDPro.toast(cfg.i18n.labelSaved, 'success');
                    reload();
                }).catch(function () { save.disabled = false; });
        });
    }

    // Where a renamed group would land (groups/<gid>/name/), checked a moment after typing stops.
    document.querySelectorAll('[data-advisor-rename]').forEach(function (input) {
        var gid = input.getAttribute('data-advisor-rename');
        var hint = document.querySelector('[data-advisor-name-hint="' + gid + '"]');
        if (!hint || !cfg.urls.group_name) { return; }
        var timer = null;
        input.addEventListener('input', function () {
            window.clearTimeout(timer);
            var name = input.value.trim();
            if (!name || name === input.getAttribute('data-original')) { hint.textContent = ''; return; }
            timer = window.setTimeout(function () {
                var target = actionUrl('group_name', cfg.suggestion).replace('/groups/GID/', '/groups/' + encodeURIComponent(gid) + '/');
                DDPro.fetchJSON(target + '?name=' + encodeURIComponent(name)).then(function (data) {
                    if (input.value.trim() !== name) { return; }
                    var text = cfg.i18n.landsIn[data.lands_in] || '';
                    if (data.lands_in === 'group' && data.group) { text += ' (' + data.group.name + ')'; }
                    hint.textContent = text;
                }).catch(function (err) { hint.textContent = detailOf(err && err.data); });
            }, 400);
        });
    });

    if (document.querySelector('[data-advisor-applying]')) { window.setTimeout(reload, 3000); }
}());
