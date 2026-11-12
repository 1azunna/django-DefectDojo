/*
 * Sensei GitHub App pages: hand the manifest to GitHub, the manual-setup toggle, the disconnect dialog, the App
 * settings URLs toggle and the repository picker's count. Every server string is set with textContent.
 */
(function () {
    'use strict';

    function init() {
        var manifest = document.querySelector('[data-sensei-manifest-form]');
        if (manifest) { manifest.submit(); return; }

        var toggle = document.querySelector('[data-sensei-manual-toggle]');
        var manual = document.getElementById('pro-sensei-app-manual');
        if (toggle && manual) {
            toggle.addEventListener('click', function () {
                manual.hidden = !manual.hidden;
                toggle.setAttribute('aria-expanded', manual.hidden ? 'false' : 'true');
                toggle.textContent = toggle.getAttribute(manual.hidden ? 'data-show' : 'data-hide');
            });
            var save = manual.querySelector('[data-sensei-manual-save]');
            var appId = manual.querySelector('[name="app_id"]');
            var key = manual.querySelector('[name="private_key"]');
            var check = function () { save.disabled = !(appId.value.trim() && key.value.trim()); };
            appId.addEventListener('input', check);
            key.addEventListener('input', check);
            check();
        }

        document.querySelectorAll('[data-sensei-app-urls-toggle]').forEach(function (button) {
            button.addEventListener('click', function () {
                var panel = document.getElementById(button.getAttribute('aria-controls'));
                panel.hidden = !panel.hidden;
                button.setAttribute('aria-expanded', panel.hidden ? 'false' : 'true');
            });
        });

        var dialog = document.getElementById('pro-sensei-app-disconnect');
        if (dialog) {
            var message = dialog.querySelector('[data-sensei-disconnect-message]');
            document.querySelectorAll('[data-sensei-app-disconnect]').forEach(function (button) {
                button.addEventListener('click', function () {
                    dialog.querySelector('form').setAttribute('action', button.getAttribute('data-action'));
                    message.textContent = message.getAttribute('data-template').replace('%(name)s', button.getAttribute('data-name'));
                    if (dialog.showModal) { dialog.showModal(); } else { dialog.setAttribute('open', ''); }
                });
            });
            dialog.querySelectorAll('[data-sensei-close]').forEach(function (button) {
                button.addEventListener('click', function () { dialog.close(); });
            });
        }

        document.addEventListener('submit', function (event) {
            var confirmText = event.target.getAttribute && event.target.getAttribute('data-sensei-confirm');
            if (confirmText && !window.confirm(confirmText)) { event.preventDefault(); }
        }, true);

        var configure = document.querySelector('[data-sensei-configure]');
        if (configure) {
            var picks = document.querySelectorAll('[data-sensei-pick]');
            var count = function () {
                var n = Array.prototype.filter.call(picks, function (box) { return box.checked; }).length;
                configure.textContent = configure.getAttribute('data-template').replace('%(count)s', String(n));
                configure.disabled = n === 0;
            };
            picks.forEach(function (box) { box.addEventListener('change', count); });
            count();
        }
    }

    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
