/*
 * New / Edit Asset form: the Parent Asset picker (dojo/pro/hierarchy/forms.py). The page holds only the current
 * parent; the options are loaded from the hierarchy options endpoint, one page at a time, for the Organization chosen
 * in the form (never the asset itself or its descendants). While the user types in the picker's search box the
 * server is asked again with ?q= when there are more assets than one page; a new Organization clears the choice and
 * loads its assets. The picker stays locked until an Organization is chosen, as on Pro, and does not list
 * "Select Asset" (the Pro select's clear button empties it). The server checks the submitted id again.
 */
(function () {
    'use strict';

    function refresh(parent) {
        if (window.DDPro && DDPro.select && DDPro.select.get(parent)) { DDPro.select.refresh(parent); }
    }

    function setup(parent) {
        var organization = parent.form ? parent.form.querySelector('[name=prod_type]') : null;
        var url = parent.getAttribute('data-options-url');
        var node = parent.getAttribute('data-node');
        var locked = parent.disabled;
        var asked = null;
        var more = false;
        var timer = null;

        function keepOnly(keep) {
            Array.prototype.slice.call(parent.options).forEach(function (option) {
                if (option.value && !(keep && option.selected)) { option.remove(); }
            });
        }

        function load(q) {
            var org = organization ? organization.value : '';
            parent.disabled = !org;
            if (!org) { keepOnly(false); parent.value = ''; refresh(parent); return; }
            var params = new URLSearchParams({ mode: 'parent', organization: org });
            if (node) { params.set('node', node); }
            if (q) { params.set('q', q); }
            var key = asked = params.toString();
            fetch(url + '?' + key, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
                .then(function (response) { return response.ok ? response.json() : null; })
                .then(function (data) {
                    if (!data || asked !== key) { return; } // failed, or an older answer
                    keepOnly(true);
                    var kept = parent.value;
                    data.results.forEach(function (asset) {
                        if (String(asset.id) === kept) { return; }
                        var option = document.createElement('option');
                        option.value = asset.id;
                        option.textContent = asset.name;
                        parent.appendChild(option);
                    });
                    if (!q) { more = data.has_more; }
                    refresh(parent);
                })
                .catch(function () { /* the select keeps what it has; the server checks the choice anyway */ });
        }

        Array.prototype.forEach.call(parent.options, function (option) { if (!option.value) { option.hidden = true; } });
        if (locked) { return; }
        load('');
        if (organization) {
            organization.addEventListener('change', function () {
                keepOnly(false);
                parent.value = '';
                load('');
            });
        }
        document.addEventListener('input', function (event) {
            var listbox = window.DDPro && DDPro.select ? DDPro.select.get(parent) : null;
            if (!more || !listbox || event.target !== listbox.searchEl) { return; }
            clearTimeout(timer);
            var q = event.target.value.trim();
            timer = setTimeout(function () { load(q); }, 250);
        }, true);
    }

    function start() {
        document.querySelectorAll('select[data-pro-parent-asset]').forEach(function (parent) {
            if (parent.hasAttribute('data-pro-parent-ready')) { return; }
            parent.setAttribute('data-pro-parent-ready', 'true');
            parent.setAttribute('data-dd-search', 'true');
            // The Pro select reads data-dd-search when it is built; one built before this ran is rebuilt.
            if (window.DDPro && DDPro.select && DDPro.select.get(parent)) {
                DDPro.select.destroy(parent);
                DDPro.select.enhance(parent);
            }
            setup(parent);
        });
    }

    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', start); } else { start(); }
})();
