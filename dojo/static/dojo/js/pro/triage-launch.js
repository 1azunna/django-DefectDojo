/*
 * The Triage button on OSS findings lists (pro/workflow/_findings_triage_button.html): t opens Keyboard Triage on
 * this list, as the button does. t does nothing while a field has focus, a dialog or menu is open, or with a modifier.
 */
(function () {
    'use strict';

    if (window.__proTriageLaunch) { return; }
    window.__proTriageLaunch = true;

    function typing(target) {
        if (!target || target === document.body) { return false; }
        if (target.isContentEditable) { return true; }
        return /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName) || !!target.closest('.dd-listbox, [role="combobox"]');
    }

    document.addEventListener('keydown', function (event) {
        if (event.key !== 't' || event.defaultPrevented || event.isComposing) { return; }
        if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) { return; }
        if (typing(event.target)) { return; }
        if (document.documentElement.classList.contains('dd-palette-is-open')) { return; }
        if (document.querySelector('dialog[open], .modal.in, .dropdown.open')) { return; }
        var link = document.querySelector('[data-pro-triage-link]');
        if (!link) { return; }
        event.preventDefault();
        window.location.href = link.href;
    });
}());
