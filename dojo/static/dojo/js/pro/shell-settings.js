/*
 * Settings hub filter (settings/all), the theme control on settings/appearance, and the instance colour editor
 * (superusers, P5 5.6). The hub and the theme control work without JS; the colour editor needs it.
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
    /* ---- Appearance: instance colours (superuser) ----
     * Every change is saved at once (POST settings/appearance/colors). While a picker is dragged the tokens are
     * previewed on <html>; the server's answer then replaces the #dd-instance-theme block (CSS the server built
     * from its allow-list) and the preview is dropped. Text is set with textContent only. */
    var editor = document.querySelector('[data-dd-appearance]');
    var stateEl = document.getElementById('dd-appearance-state');
    if (editor && stateEl && window.DDPro) {
        var DD = window.DDPro;
        var root = document.documentElement;
        var url = editor.getAttribute('data-colors-url');
        var state = JSON.parse(stateEl.textContent);
        var HEX = /^#?([0-9a-fA-F]{6})$/;
        var previewed = {};
        var styleEl = document.getElementById('dd-instance-theme');
        if (!styleEl) {
            styleEl = document.createElement('style');
            styleEl.id = 'dd-instance-theme';
            document.head.appendChild(styleEl);
        }
        var mode = function () { return DD.theme.get().theme; };

        var clearPreview = function () {
            Object.keys(previewed).forEach(function (t) { root.style.removeProperty(t); });
            previewed = {};
        };
        var preview = function (key, value) {
            (state.tokens[key] || []).forEach(function (t) { root.style.setProperty(t, value); previewed[t] = true; });
        };

        var paintLegibility = function () {
            var card = document.querySelector('[data-dd-legibility]');
            if (!card) { return; }
            card.querySelectorAll('[data-dd-legibility-mode]').forEach(function (list) {
                var rows = state.legibility[list.getAttribute('data-dd-legibility-mode')] || [];
                list.replaceChildren();
                rows.forEach(function (row) {
                    var li = document.createElement('li');
                    li.className = 'dd-legibility__row' + (row.passes ? '' : ' is-failing');
                    var icon = document.createElement('i');
                    icon.className = 'fa-solid ' + (row.passes ? 'fa-circle-check' : 'fa-triangle-exclamation');
                    icon.setAttribute('role', 'img');
                    icon.setAttribute('aria-label', card.getAttribute(row.passes ? 'data-label-pass' : 'data-label-fail'));
                    var label = document.createElement('span');
                    label.className = 'dd-legibility__label';
                    label.textContent = row.label;
                    var ratio = document.createElement('span');
                    ratio.className = 'dd-legibility__ratio';
                    ratio.textContent = Number(row.ratio).toFixed(2) + ':1';
                    li.append(icon, label, ratio);
                    list.appendChild(li);
                });
            });
        };

        var paint = function () {
            var m = mode();
            editor.querySelectorAll('[data-dd-swatch]').forEach(function (sw) {
                var key = sw.getAttribute('data-dd-swatch');
                var value = state.colors[m][key];
                var overridden = state.overrides[m][key] !== null && state.overrides[m][key] !== undefined;
                sw.querySelector('[data-dd-swatch-picker]').value = value;
                var input = sw.querySelector('[data-dd-swatch-input]');
                input.value = value.slice(1);
                input.removeAttribute('aria-invalid');
                sw.style.setProperty('--dd-swatch', value);
                sw.querySelector('[data-dd-swatch-preset]').hidden = overridden;
                sw.querySelector('[data-dd-swatch-use-preset]').hidden = !overridden;
            });
            var text = editor.querySelector('[data-dd-edit-mode]');
            if (text) {
                text.querySelector('[data-dd-edit-mode-name]').textContent = text.getAttribute('data-name-' + m);
                text.querySelector('[data-dd-edit-mode-other]').textContent = text.getAttribute('data-other-' + m);
            }
            paintLegibility();
        };

        var busy = false;
        var send = function (body) {
            if (busy) { return; }
            busy = true;
            body.mode = mode();
            DD.fetchJSON(url, { method: 'POST', body: body })
                .then(function (data) {
                    state = data;
                    styleEl.textContent = data.css;
                })
                .catch(function (err) { DD.toast((err && err.message) || editor.getAttribute('data-failed'), 'error'); })
                .then(function () { busy = false; clearPreview(); paint(); });
        };

        var commit = function (sw, raw) {
            var key = sw.getAttribute('data-dd-swatch');
            var match = HEX.exec((raw || '').trim());
            var input = sw.querySelector('[data-dd-swatch-input]');
            if (!match) {
                input.setAttribute('aria-invalid', 'true');
                DD.toast(editor.getAttribute('data-invalid'), 'warn');
                return;
            }
            var value = '#' + match[1].toLowerCase();
            if (value === state.colors[mode()][key]) { clearPreview(); paint(); return; }
            var colors = {};
            colors[key] = value;
            send({ colors: colors });
        };

        editor.addEventListener('input', function (e) {
            var picker = e.target.closest('[data-dd-swatch-picker]');
            if (!picker) { return; }
            var sw = picker.closest('[data-dd-swatch]');
            sw.querySelector('[data-dd-swatch-input]').value = picker.value.slice(1);
            sw.style.setProperty('--dd-swatch', picker.value);
            preview(sw.getAttribute('data-dd-swatch'), picker.value);
        });
        editor.addEventListener('change', function (e) {
            var picker = e.target.closest('[data-dd-swatch-picker]');
            var input = e.target.closest('[data-dd-swatch-input]');
            if (picker) { commit(picker.closest('[data-dd-swatch]'), picker.value); }
            if (input) { commit(input.closest('[data-dd-swatch]'), input.value); }
        });
        editor.addEventListener('keydown', function (e) {
            var input = e.target.closest('[data-dd-swatch-input]');
            if (input && e.key === 'Enter') { e.preventDefault(); input.blur(); }
        });
        editor.addEventListener('click', function (e) {
            var use = e.target.closest('[data-dd-swatch-use-preset]');
            if (use) {
                var colors = {};
                colors[use.closest('[data-dd-swatch]').getAttribute('data-dd-swatch')] = null;
                send({ colors: colors });
                return;
            }
            var reset = e.target.closest('[data-dd-color-reset]');
            if (reset) { send({ reset: reset.getAttribute('data-dd-color-reset') }); }
        });
        document.addEventListener('dd:themechange', function () { clearPreview(); paint(); });
        paint();
    }
})();
