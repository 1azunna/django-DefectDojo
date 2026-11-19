/*
 * Triage Engine list pages (Rules, Runs, Deliveries, Rule History).
 *  - <details data-pro-menu> kebab menus close on an outside click or Escape.
 *  - [data-pro-autosubmit] selects submit their form on change (page size, filters).
 *  - [data-rules-open-dialog="id"] opens a <dialog>; [data-rules-close-dialog] closes its dialog.
 *  - form[data-rules-confirm] asks for confirmation before submitting.
 *  - [data-rules-expand="row-id"] toggles the hidden detail row of a table row.
 *  - [data-pro-copy="id"] copies the text of the element it names (a webhook receiver URL).
 *  - [data-pro-webhook-auth] shows only the fields of the chosen receiver authentication.
 */
(function () {
    'use strict';

    function closeMenus(except) {
        document.querySelectorAll('details[data-pro-menu][open]').forEach(function (menu) {
            if (menu !== except) { menu.removeAttribute('open'); }
        });
    }

    document.addEventListener('click', function (event) {
        var target = event.target;
        closeMenus(target.closest ? target.closest('details[data-pro-menu]') : null);

        var opener = target.closest && target.closest('[data-rules-open-dialog]');
        if (opener) {
            var dialog = document.getElementById(opener.getAttribute('data-rules-open-dialog'));
            if (dialog && typeof dialog.showModal === 'function') { dialog.showModal(); }
            return;
        }
        var closer = target.closest && target.closest('[data-rules-close-dialog]');
        if (closer) {
            var host = closer.closest('dialog');
            if (host) { host.close(); }
            return;
        }
        var expander = target.closest && target.closest('[data-rules-expand]');
        if (expander) {
            var row = document.getElementById(expander.getAttribute('data-rules-expand'));
            if (row) {
                var open = row.hidden;
                row.hidden = !open;
                expander.setAttribute('aria-expanded', open ? 'true' : 'false');
                var icon = expander.querySelector('i');
                if (icon) {
                    icon.classList.toggle('fa-chevron-right', !open);
                    icon.classList.toggle('fa-chevron-down', open);
                }
            }
        }
    });

    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') { closeMenus(null); }
    });

    document.addEventListener('submit', function (event) {
        var form = event.target;
        var question = form.getAttribute && form.getAttribute('data-rules-confirm');
        if (question && !window.confirm(question)) { event.preventDefault(); }
    });

    document.querySelectorAll('[data-pro-autosubmit]').forEach(function (select) {
        select.addEventListener('change', function () { if (select.form) { select.form.submit(); } });
    });

    document.querySelectorAll('[data-pro-copy]').forEach(function (button) {
        button.addEventListener('click', function () {
            var source = document.getElementById(button.getAttribute('data-pro-copy'));
            if (!source || !navigator.clipboard || !navigator.clipboard.writeText) { return; }
            navigator.clipboard.writeText(source.textContent.trim()).then(function () {
                if (window.DDPro && window.DDPro.toast) { window.DDPro.toast(button.getAttribute('data-copied') || 'Copied', 'success'); }
            }).catch(function () {
                if (window.DDPro && window.DDPro.toast) { window.DDPro.toast('Copy failed: select the URL and copy it.', 'error'); }
            });
        });
    });

    document.querySelectorAll('[data-pro-webhook-auth]').forEach(function (select) {
        var form = select.closest('form');
        function apply() {
            form.querySelectorAll('[data-pro-webhook-auth-for]').forEach(function (block) {
                block.hidden = block.getAttribute('data-pro-webhook-auth-for').split(' ').indexOf(select.value) === -1;
            });
        }
        select.addEventListener('change', apply);
        apply();
    });

    // A dialog closes when its backdrop is clicked.
    document.querySelectorAll('dialog.dd-dialog').forEach(function (dialog) {
        dialog.addEventListener('click', function (event) {
            if (event.target === dialog) { dialog.close(); }
        });
    });
})();
