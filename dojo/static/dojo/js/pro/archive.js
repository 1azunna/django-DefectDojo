/*
 * Pro: the findings list's bulk Archive ([data-pro-archive-selected]): posts the checked input.select_one rows to the
 * Archive page ([data-pro-archive-form]), which previews them and asks for a reason before anything is archived.
 */
(function () {
    'use strict';
    if (window.DDProArchive) { return; }
    window.DDProArchive = true;

    document.addEventListener('click', function (event) {
        var button = event.target.closest('[data-pro-archive-selected]');
        if (!button) { return; }
        event.preventDefault();
        var form = document.querySelector('[data-pro-archive-form]');
        var ids = Array.prototype.map.call(document.querySelectorAll('input[type=checkbox].select_one:checked'),
            function (input) { return parseInt(input.id, 10); }).filter(function (id) { return id > 0; });
        if (!form) { return; }
        if (!ids.length) {
            var message = button.getAttribute('data-pro-archive-empty');
            if (window.DDPro && window.DDPro.toast) { window.DDPro.toast(message, 'warn'); } else { window.alert(message); }
            return;
        }
        Array.prototype.forEach.call(form.querySelectorAll('input[name=finding]'), function (input) { input.remove(); });
        ids.forEach(function (id) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'finding';
            input.value = String(id);
            form.appendChild(input);
        });
        form.submit();
    });
}());
