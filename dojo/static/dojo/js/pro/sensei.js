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

    document.addEventListener('DOMContentLoaded', function () {
        document.querySelectorAll('[data-sensei-settings]').forEach(initSettings);
    });
}());
