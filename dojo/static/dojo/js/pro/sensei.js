/*
 * Sensei pages.
 * AI Model Settings: provider field toggling, the unsaved-edits check (Test Connection tests the SAVED settings,
 * so it is disabled while the form has edits), and Test Connection polling through DDPro.fetchJSON (CSRF).
 * Every server string is set with textContent.
 */
(function () {
    'use strict';
    var gettext = window.gettext || function (s) { return s; };

    function initSettings(root) {
        var form = root.querySelector('[data-sensei-form]');
        var provider = form && form.querySelector('select[name="provider"]');
        var testBtn = root.querySelector('[data-sensei-test]');
        var result = root.querySelector('[data-sensei-test-result]');
        if (!form || !provider) { return; }

        function toggle() {
            form.querySelectorAll('[data-provider]').forEach(function (el) {
                var show = el.getAttribute('data-provider').split(' ').indexOf(provider.value) !== -1;
                el.hidden = !show;
            });
        }
        provider.addEventListener('change', toggle);
        toggle();

        function snapshot() {
            var data = new FormData(form);
            data.delete('csrfmiddlewaretoken');
            return new URLSearchParams(data).toString();
        }
        var saved = snapshot();
        var savedDisabled = testBtn ? testBtn.disabled : true;
        function onEdit() {
            if (!testBtn) { return; }
            var dirty = snapshot() !== saved;
            testBtn.disabled = dirty || savedDisabled;
            testBtn.title = (dirty || savedDisabled) ? gettext('Save the settings first.') : '';
        }
        form.addEventListener('input', onEdit);
        form.addEventListener('change', onEdit);

        function show(text, ok) {
            result.hidden = false;
            result.className = 'dd-tag ' + (ok ? 'dd-tag--ok' : 'dd-tag--danger');
            result.textContent = text;
        }

        function poll(url, tries) {
            DDPro.fetchJSON(url).then(function (data) {
                if (data.status === 'queued' || data.status === 'running') {
                    if (tries > 60) { show(gettext('No result yet. Check Diagnostics later.'), false); testBtn.disabled = false; return; }
                    setTimeout(function () { poll(url, tries + 1); }, 2000);
                    return;
                }
                show(data.message || data.status, data.status === 'success');
                testBtn.disabled = false;
            }).catch(function () { show(gettext('The test could not be read.'), false); testBtn.disabled = false; });
        }

        if (testBtn) {
            testBtn.addEventListener('click', function () {
                testBtn.disabled = true;
                show(gettext('Testing…'), true);
                DDPro.fetchJSON(root.getAttribute('data-test-url'), { method: 'POST', body: {} }).then(function (data) {
                    var url = root.getAttribute('data-status-url').replace(/\/0$/, '/' + encodeURIComponent(data.run_id));
                    poll(url, 0);
                }).catch(function () { show(gettext('The test could not be started.'), false); testBtn.disabled = false; });
            });
        }
    }

    function initHub(root) {
        function closeMenus(except) {
            document.querySelectorAll('[data-sensei-menu-list], [data-sensei-add-menu]').forEach(function (menu) {
                if (menu === except) { return; }
                menu.hidden = true;
                var toggle = menu.parentElement.querySelector('[aria-haspopup]');
                if (toggle) { toggle.setAttribute('aria-expanded', 'false'); }
            });
        }
        document.addEventListener('click', function (event) {
            var toggle = event.target.closest('[data-sensei-menu-toggle], [data-sensei-add-toggle]');
            if (toggle) {
                var menu = toggle.parentElement.querySelector('[data-sensei-menu-list], [data-sensei-add-menu]');
                closeMenus(menu);
                menu.hidden = !menu.hidden;
                toggle.setAttribute('aria-expanded', menu.hidden ? 'false' : 'true');
                return;
            }
            if (!event.target.closest('[role="menu"]')) { closeMenus(null); }
        });
        document.addEventListener('submit', function (event) {
            var message = event.target.getAttribute && event.target.getAttribute('data-sensei-confirm');
            if (message && !window.confirm(message)) { event.preventDefault(); }
        }, true);

        var egress = document.getElementById('pro-sensei-egress');
        var token = document.getElementById('pro-sensei-token');
        function openDialog(dialog, action) {
            var form = dialog.querySelector('form');
            form.setAttribute('action', action);
            if (dialog.showModal) { dialog.showModal(); } else { dialog.setAttribute('open', ''); }
        }
        root.querySelectorAll('[data-sensei-close]').forEach(function (button) {
            button.addEventListener('click', function () { button.closest('dialog').close(); });
        });
        root.addEventListener('click', function (event) {
            var optIn = event.target.closest('[data-sensei-opt-in]');
            if (optIn && egress) {
                egress.querySelector('[data-sensei-asset]').textContent = optIn.getAttribute('data-asset');
                var ack = egress.querySelector('[data-sensei-ack]');
                ack.checked = false;
                egress.querySelector('[data-sensei-turn-on]').disabled = true;
                openDialog(egress, optIn.getAttribute('data-action'));
            }
            var replace = event.target.closest('[data-sensei-replace-token]');
            if (replace && token) {
                closeMenus(null);
                token.querySelector('input[name="access_token"]').value = '';
                openDialog(token, replace.getAttribute('data-action'));
            }
        });
        if (egress) {
            egress.querySelector('[data-sensei-ack]').addEventListener('change', function (event) {
                egress.querySelector('[data-sensei-turn-on]').disabled = !event.target.checked;
            });
        }
    }

    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('[data-sensei-settings]').forEach(initSettings);
        document.querySelectorAll('[data-sensei-hub]').forEach(initHub);
    });
}());
