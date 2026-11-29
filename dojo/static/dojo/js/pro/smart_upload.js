/*
 * Unassigned Findings (pro/ingest/unassigned_findings.html): row selection shows Pro's bulk toolbar with the count,
 * and every action form posts the selected ids (the dialogs themselves open through connectors.js).
 */
(function () {
    'use strict';

    function boxes() { return Array.prototype.slice.call(document.querySelectorAll('[data-pro-select]')); }
    function selected() { return boxes().filter(function (box) { return box.checked; }); }

    function refresh() {
        var bar = document.querySelector('[data-pro-selection-bar]');
        if (!bar) { return; }
        var count = selected().length;
        bar.hidden = count === 0;
        var label = bar.querySelector('[data-pro-selection-count]');
        if (label) { label.textContent = count + ' ' + (bar.getAttribute('data-label') || 'selected'); }
        var all = document.querySelector('[data-pro-select-all]');
        if (all) {
            var total = boxes().length;
            all.checked = total > 0 && count === total;
            all.indeterminate = count > 0 && count < total;
        }
    }

    document.addEventListener('change', function (event) {
        var target = event.target;
        if (target.matches && target.matches('[data-pro-select-all]')) {
            boxes().forEach(function (box) { box.checked = target.checked; });
        }
        if (target.matches && (target.matches('[data-pro-select]') || target.matches('[data-pro-select-all]'))) {
            refresh();
        }
    });

    document.addEventListener('submit', function (event) {
        var form = event.target;
        if (!form.matches || !form.matches('[data-pro-selection-form]')) { return; }
        Array.prototype.slice.call(form.querySelectorAll('input[name="ids"]')).forEach(function (input) { input.remove(); });
        var ids = selected();
        if (!ids.length) { event.preventDefault(); return; }
        ids.forEach(function (box) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'ids';
            input.value = box.value;
            form.appendChild(input);
        });
    }, true);

    document.addEventListener('DOMContentLoaded', refresh);
}());
