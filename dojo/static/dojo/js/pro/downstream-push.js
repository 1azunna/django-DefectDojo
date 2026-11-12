/*
 * Pro: Push to Connector on the OSS finding page ([data-pro-push-findings="<id>"]) and the findings list bulk
 * actions ([data-pro-push-selected], the checked input.select_one rows). Posts the finding ids and shows Pro's
 * push result as a toast; the server queues the push, it never waits for the vendor.
 */
(function () {
    'use strict';
    if (window.DDProDownstreamPush) { return; }
    window.DDProDownstreamPush = true;

    function notify(title, message, severity) {
        var text = title + (message ? ': ' + message : '');
        if (window.DDPro && window.DDShell && window.DDShell.toast) { window.DDPro.toast(text, severity); } else { window.alert(text); }
    }

    function push(url, ids) {
        window.DDPro.fetchJSON(url, { method: 'POST', body: { finding_ids: ids } }).then(function (data) {
            notify(data.title, data.message, data.severity === 'success' ? 'success' : 'warn');
        }).catch(function (err) {
            notify('Finding Not Sent to Connector', (err.data && err.data.detail) || err.message, 'error');
        });
    }

    document.addEventListener('click', function (event) {
        var single = event.target.closest('[data-pro-push-findings]');
        if (single) {
            event.preventDefault();
            push(single.getAttribute('data-pro-push-url'), [parseInt(single.getAttribute('data-pro-push-findings'), 10)]);
            return;
        }
        var bulk = event.target.closest('[data-pro-push-selected]');
        if (bulk) {
            event.preventDefault();
            var ids = Array.prototype.map.call(document.querySelectorAll('input[type=checkbox].select_one:checked'),
                function (input) { return parseInt(input.id, 10); }).filter(function (id) { return id > 0; });
            if (!ids.length) { notify(bulk.getAttribute('data-pro-push-empty'), '', 'warn'); return; }
            push(bulk.getAttribute('data-pro-push-url'), ids);
        }
    });
}());
