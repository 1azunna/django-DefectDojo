/*
 * Settings hub filter (settings/all) and the theme control on settings/appearance.
 * Both pages work without JS: the hub is a plain list and the theme buttons submit a form.
 */
(function () {
    'use strict';

    /* ---- Settings hub: client-side filter ---- */
    var filter = document.querySelector('[data-dd-settings-filter]');
    if (filter) {
        var none = document.querySelector('[data-dd-settings-none]');
        filter.addEventListener('input', function () {
            var q = filter.value.trim().toLowerCase();
            var shown = 0;
            document.querySelectorAll('[data-dd-settings-group]').forEach(function (group) {
                var visible = 0;
                group.querySelectorAll('[data-dd-settings-tile]').forEach(function (tile) {
                    var match = !q || (tile.getAttribute('data-search') || '').indexOf(q) !== -1;
                    tile.hidden = !match;
                    if (match) { visible++; }
                });
                group.hidden = visible === 0;
                var count = group.querySelector('[data-dd-settings-count]');
                if (count) { count.textContent = String(visible); }
                shown += visible;
            });
            if (none) { none.hidden = shown !== 0; }
        });
    }

    /* ---- Appearance: theme preference ---- */
    var form = document.querySelector('[data-dd-theme-form]');
    if (form && window.DDPro) {
        var caption = form.querySelector('[data-dd-theme-caption]');
        var paint = function () {
            var t = window.DDPro.theme.get();
            form.querySelectorAll('[data-theme-value]').forEach(function (b) {
                var on = b.getAttribute('data-theme-value') === t.pref;
                b.classList.toggle('is-active', on);
                b.setAttribute('aria-checked', on ? 'true' : 'false');
            });
            if (caption) {
                var mode = caption.getAttribute(t.theme === 'dark' ? 'data-mode-dark' : 'data-mode-light');
                var tpl = caption.getAttribute(t.pref === 'system' ? 'data-caption-system' : 'data-caption-fixed');
                caption.textContent = tpl.replace('%(mode)s', mode);
            }
        };
        form.addEventListener('click', function (e) {
            var b = e.target.closest('[data-theme-value]');
            if (!b) { return; }
            e.preventDefault();
            window.DDPro.theme.set(b.getAttribute('data-theme-value'));
            paint();
        });
        document.addEventListener('dd:themechange', paint);
        document.addEventListener('dd:themepref', paint);
        paint();
    }
})();
