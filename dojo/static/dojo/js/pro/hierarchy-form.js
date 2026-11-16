/*
 * New / Edit Asset form: the Parent Asset select (dojo/pro/hierarchy/forms.py) offers only the assets of the chosen
 * Organization, and stays locked until one is chosen, as on Pro. Each option carries data-organization; the server
 * checks the same rule again. As on Pro, the picker always has a search box and does not list "Select Asset" (the
 * Pro select's clear button empties it).
 */
(function () {
    'use strict';

    function sync(parent, organization) {
        var org = organization ? organization.value : '';
        var locked = parent.hasAttribute('data-pro-locked');
        if (!locked) { parent.disabled = !org; }
        Array.prototype.forEach.call(parent.options, function (option) {
            if (!option.value) { option.hidden = true; return; }
            var match = option.getAttribute('data-organization') === org;
            option.hidden = !match;
            option.disabled = !match;
            if (!match && option.selected) { parent.value = ''; }
        });
        if (window.DDPro && DDPro.select && DDPro.select.get(parent)) { DDPro.select.refresh(parent); }
    }

    function start() {
        document.querySelectorAll('select[data-pro-parent-asset]').forEach(function (parent) {
            if (parent.hasAttribute('data-pro-parent-ready')) { return; }
            parent.setAttribute('data-pro-parent-ready', 'true');
            if (parent.disabled) { parent.setAttribute('data-pro-locked', 'true'); }
            parent.setAttribute('data-dd-search', 'true');
            // The Pro select reads data-dd-search when it is built; one built before this ran is rebuilt.
            if (window.DDPro && DDPro.select && DDPro.select.get(parent)) {
                DDPro.select.destroy(parent);
                DDPro.select.enhance(parent);
            }
            var organization = parent.form ? parent.form.querySelector('[name=prod_type]') : null;
            sync(parent, organization);
            if (organization) { organization.addEventListener('change', function () { sync(parent, organization); }); }
        });
    }

    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', start); } else { start(); }
})();
