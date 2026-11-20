/*
 * Default Profile form, Page Layouts card (P5 5.5 parts 2 and 3): Add Page shows the next page's row, a row's Page
 * select moves it to another page that has no row yet, and a row's remove button hides it again. There is one row
 * per page; a hidden row's selects are disabled, so the form posts nothing for that page and the server clears the
 * profile's default for it.
 */
(function () {
    'use strict';
    document.querySelectorAll('[data-ld-pl-profile]').forEach(function (box) {
        var add = box.querySelector('[data-ld-pl-add]');
        function rows() { return Array.prototype.slice.call(box.querySelectorAll('[data-ld-pl-row]')); }
        function refresh(s) { if (window.DDPro && window.DDPro.select) { window.DDPro.select.refresh(s); } }
        // A page with a row of its own cannot be picked in another row's Page select.
        function sync() {
            var shown = rows().filter(function (r) { return !r.hidden; }).map(function (r) { return r.getAttribute('data-ld-pl-row'); });
            rows().forEach(function (r) {
                var page = r.querySelector('[data-ld-pl-page]');
                page.value = r.getAttribute('data-ld-pl-row');
                Array.prototype.forEach.call(page.options, function (o) { o.disabled = o.value !== page.value && shown.indexOf(o.value) !== -1; });
                refresh(page);
            });
            add.disabled = shown.length === rows().length;
        }
        function show(row, on) {
            row.hidden = !on;
            row.querySelectorAll('select').forEach(function (s) { s.disabled = !on; });
            if (!on) { row.querySelector('[data-ld-pl-select]').value = ''; }
            row.querySelectorAll('select').forEach(refresh);
        }
        sync();
        add.addEventListener('click', function () {
            var next = rows().filter(function (r) { return r.hidden; })[0];
            if (next) { show(next, true); sync(); next.querySelector('[data-ld-pl-select]').focus(); }
        });
        box.addEventListener('change', function (e) {
            var page = e.target.closest('[data-ld-pl-page]');
            if (!page) { return; }
            var row = page.closest('[data-ld-pl-row]');
            var target = box.querySelector('[data-ld-pl-row="' + page.value + '"]');
            if (!target || target === row || !target.hidden) { sync(); return; }
            show(row, false);
            show(target, true);
            sync();
            target.querySelector('[data-ld-pl-select]').focus();
        });
        box.addEventListener('click', function (e) {
            var remove = e.target.closest('[data-ld-pl-remove]');
            if (remove) { show(remove.closest('[data-ld-pl-row]'), false); sync(); add.focus(); }
        });
    });
})();
