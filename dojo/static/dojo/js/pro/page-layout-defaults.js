/*
 * Default Profile form, Page Layouts card (P5 5.5 part 2): Add Page shows the next page's row, and a row's remove
 * button hides it again. A hidden row's selects are disabled, so the form posts nothing for that page and the
 * server clears the profile's default for it.
 */
(function () {
    'use strict';
    document.querySelectorAll('[data-ld-pl-profile]').forEach(function (box) {
        var add = box.querySelector('[data-ld-pl-add]');
        function rows() { return Array.prototype.slice.call(box.querySelectorAll('[data-ld-pl-row]')); }
        function show(row, on) {
            row.hidden = !on;
            row.querySelectorAll('select').forEach(function (s) { s.disabled = !on; });
            if (!on) { row.querySelector('[data-ld-pl-select]').value = ''; }
            if (window.DDPro && window.DDPro.select) { row.querySelectorAll('select').forEach(function (s) { window.DDPro.select.refresh(s); }); }
            add.disabled = rows().every(function (r) { return !r.hidden; });
        }
        add.disabled = rows().every(function (r) { return !r.hidden; });
        add.addEventListener('click', function () {
            var next = rows().filter(function (r) { return r.hidden; })[0];
            if (next) { show(next, true); next.querySelector('[data-ld-pl-select]').focus(); }
        });
        box.addEventListener('click', function (e) {
            var remove = e.target.closest('[data-ld-pl-remove]');
            if (remove) { show(remove.closest('[data-ld-pl-row]'), false); add.focus(); }
        });
    });
})();
