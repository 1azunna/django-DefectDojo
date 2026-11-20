/*
 * Global shell behaviour (base.html): navigation rail, pins, collapsible sections and
 * groups, collapsed rail with flyouts, mobile drawer, rail popovers (account, language,
 * alerts), theme toggle and the toast stack.
 *
 * Shell preferences are server-side (UserContactInfo.user_state_details["shell"]) and
 * rendered into the page, so nothing here runs before first paint. Changes are batched
 * and POSTed to the prefs endpoint after 600 ms, like Pro.
 *
 * window.DDShell: { prefs, savePrefs(patch), togglePin(key), isPinned(key), navEntry(key),
 *                   navIndex, toast(text, severity, opts), isEditableTarget(event) }
 *
 * Also starts DDPro.select (pro/core.js), which enhances every native <select> on the page.
 */
(function () {
    'use strict';

    var root = document.documentElement;
    var isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent || '');

    function readJSON(id) {
        var el = document.getElementById(id);
        if (!el) { return null; }
        try { return JSON.parse(el.textContent); } catch (e) { return null; }
    }

    function isEditableTarget(e) {
        var t = e.target;
        if (!t || t === document.body) { return false; }
        if (t.isContentEditable) { return true; }
        var tag = (t.tagName || '').toLowerCase();
        return tag === 'input' || tag === 'textarea' || tag === 'select';
    }

    var config = readJSON('dd-shell-config') || {};
    var navIndex = readJSON('dd-nav-index') || [];
    var navByKey = {};
    navIndex.forEach(function (entry) { navByKey[entry.k] = entry; });

    var DDShell = window.DDShell = {
        prefs: config.prefs || { pins: [], collapsed_sections: [], rail_collapsed: false, theme: 'system' },
        navIndex: navIndex,
        isEditableTarget: isEditableTarget,
        isMac: isMac,
        config: config
    };

    /* ---------------- modifier key labels ---------------- */

    document.querySelectorAll('[data-dd-mod-key]').forEach(function (el) {
        if (!isMac) { el.textContent = el.getAttribute('data-dd-mod-key') === 'short' ? 'Ctrl' : 'Ctrl K'; }
    });
    document.querySelectorAll('[data-dd-alt-key]').forEach(function (el) { if (!isMac) { el.textContent = 'Alt'; } });

    /* ---------------- preference sync ---------------- */

    var pending = {};
    var saveTimer = null;

    function flushPrefs() {
        saveTimer = null;
        if (!config.prefsUrl || !window.DDPro || !Object.keys(pending).length) { return; }
        var patch = pending;
        pending = {};
        window.DDPro.fetchJSON(config.prefsUrl, { method: 'POST', body: patch })
            .then(function (data) { if (data && data.prefs) { DDShell.prefs = data.prefs; } })
            .catch(function (err) {
                if (window.console) { console.warn('Shell preferences were not saved:', err.message); }
                DDShell.toast(err.message || 'Your layout preference could not be saved.', 'warn');
            });
    }

    DDShell.savePrefs = function (patch) {
        Object.keys(patch).forEach(function (k) { pending[k] = patch[k]; DDShell.prefs[k] = patch[k]; });
        if (saveTimer) { clearTimeout(saveTimer); }
        saveTimer = setTimeout(flushPrefs, 600);
    };
    window.addEventListener('pagehide', function () {
        if (saveTimer && config.prefsUrl && navigator.sendBeacon && window.DDPro) {
            // Best effort on navigation; sendBeacon cannot set headers, so use a keepalive fetch.
            clearTimeout(saveTimer);
            var patch = pending; pending = {}; saveTimer = null;
            try {
                fetch(config.prefsUrl, {
                    method: 'POST', keepalive: true, credentials: 'same-origin',
                    headers: { 'Content-Type': 'application/json', 'X-CSRFToken': window.DDPro.csrfToken() },
                    body: JSON.stringify(patch)
                });
            } catch (e) { /* ignore */ }
        }
    });

    /* ---------------- theme toggle ---------------- */

    function syncThemeButtons() {
        var dark = root.classList.contains('dojo-dark');
        document.querySelectorAll('[data-dd-theme-toggle]').forEach(function (btn) {
            var label = dark ? btn.getAttribute('data-label-light') : btn.getAttribute('data-label-dark');
            btn.setAttribute('aria-label', label);
            btn.setAttribute('data-dd-tip', label);
        });
    }
    syncThemeButtons();
    document.addEventListener('dd:themechange', syncThemeButtons);
    document.addEventListener('click', function (e) {
        var btn = e.target.closest('[data-dd-theme-toggle]');
        if (!btn || !window.DDPro) { return; }
        window.DDPro.theme.set(root.classList.contains('dojo-dark') ? 'light' : 'dark');
    });

    /* ---------------- sections and groups ---------------- */

    // Sections and the Pinned block (data-section="pinned") fold the same way and share collapsed_sections.
    function setSectionCollapsed(section, collapsed) {
        section.classList.toggle('is-collapsed', collapsed);
        section.querySelector(':scope > .dd-nav-section__toggle').setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        var keys = [];
        document.querySelectorAll('.dd-nav-section.is-collapsed').forEach(function (s) { keys.push(s.getAttribute('data-section')); });
        DDShell.savePrefs({ collapsed_sections: keys });
    }

    document.addEventListener('click', function (e) {
        var sectionBtn = e.target.closest('.dd-nav-section__toggle');
        if (sectionBtn) {
            var section = sectionBtn.closest('.dd-nav-section');
            setSectionCollapsed(section, !section.classList.contains('is-collapsed'));
            return;
        }
        var groupBtn = e.target.closest('.dd-nav-group');
        if (groupBtn && !root.classList.contains('dd-rail-collapsed')) {
            var li = groupBtn.closest('.dd-nav-li');
            var open = !li.classList.contains('is-open');
            li.classList.toggle('is-open', open);
            groupBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
    });

    // Locked items are not links; keep keyboard users from activating them.
    document.addEventListener('keydown', function (e) {
        if ((e.key === 'Enter' || e.key === ' ') && e.target.classList && e.target.classList.contains('is-locked') && e.target.tagName === 'SPAN') {
            e.preventDefault();
        }
    });

    /* ---------------- pins ---------------- */

    function pinKeyOf(entry) {
        var q = entry.q || {};
        var keys = Object.keys(q).sort();
        return entry.to + (keys.length ? '?' + keys.map(function (k) { return k + '=' + q[k]; }).join('&') : '');
    }

    function pinnedKeys() {
        var byPin = {};
        navIndex.forEach(function (entry) { if (entry.to) { byPin[pinKeyOf(entry)] = entry.k; } });
        return (DDShell.prefs.pins || []).map(function (p) {
            var keys = Object.keys(p.query || {}).sort();
            return byPin[p.to + (keys.length ? '?' + keys.map(function (k) { return k + '=' + p.query[k]; }).join('&') : '')];
        }).filter(Boolean);
    }

    DDShell.navEntry = function (key) { return navByKey[key] || null; };
    DDShell.isPinned = function (key) { return pinnedKeys().indexOf(key) !== -1; };

    function pinLabel(entry) {
        return entry.p && entry.p.length > 1 ? entry.p[entry.p.length - 1] + ' › ' + entry.l : entry.l;
    }

    function buildPinnedRow(entry, template) {
        var li = document.createElement('li');
        li.className = 'dd-nav-li';
        li.setAttribute('data-key', entry.k);
        var a = document.createElement('a');
        a.className = 'dd-nav-item';
        a.href = entry.h;
        a.setAttribute('data-depth', '0');
        a.setAttribute('data-dd-tip', entry.l);
        a.setAttribute('data-nav-key', entry.k);
        if (template && template.classList.contains('is-active')) { a.classList.add('is-active'); a.setAttribute('aria-current', 'page'); }
        var icon = document.createElement('i');
        icon.className = entry.i + ' fa-fw dd-nav-item__icon';
        icon.setAttribute('aria-hidden', 'true');
        var text = document.createElement('span');
        text.className = 'dd-nav-item__text';
        var label = document.createElement('span');
        label.className = 'dd-nav-item__label';
        label.textContent = pinLabel(entry);
        text.appendChild(label);
        a.appendChild(icon);
        a.appendChild(text);
        li.appendChild(a);
        li.appendChild(buildPinButton(entry, true));
        return li;
    }

    function buildPinButton(entry, pinned) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'dd-pin';
        btn.setAttribute('data-dd-pin', entry.k);
        setPinButtonState(btn, entry, pinned);
        var i = document.createElement('i');
        i.className = 'fa-solid fa-thumbtack';
        i.setAttribute('aria-hidden', 'true');
        btn.appendChild(i);
        return btn;
    }

    var pinText = (function () {
        var block = document.querySelector('[data-dd-pinned]');
        return {
            pin: (block && block.getAttribute('data-title-pin')) || 'Pin to sidebar',
            unpin: (block && block.getAttribute('data-title-unpin')) || 'Unpin from sidebar'
        };
    })();

    function setPinButtonState(btn, entry, pinned) {
        btn.classList.toggle('is-pinned', pinned);
        btn.setAttribute('aria-pressed', pinned ? 'true' : 'false');
        btn.setAttribute('title', pinned ? pinText.unpin : pinText.pin);
        btn.setAttribute('aria-label', pinned ? 'Unpin ' + entry.l + ' from the sidebar' : 'Pin ' + entry.l + ' to the sidebar');
    }

    function renderPins() {
        var block = document.querySelector('[data-dd-pinned]');
        var list = block && block.querySelector('[data-dd-pinned-list]');
        if (!list) { return; }
        var keys = pinnedKeys();
        list.replaceChildren();
        keys.forEach(function (key) {
            var entry = navByKey[key];
            var source = document.querySelector('.dd-menu-root [data-nav-key="' + CSS.escape(key) + '"]');
            if (entry) { list.appendChild(buildPinnedRow(entry, source)); }
        });
        block.classList.toggle('is-empty', keys.length === 0);
        document.querySelectorAll('.dd-menu-root [data-dd-pin]').forEach(function (btn) {
            var entry = navByKey[btn.getAttribute('data-dd-pin')];
            if (entry) { setPinButtonState(btn, entry, keys.indexOf(entry.k) !== -1); }
        });
    }

    DDShell.togglePin = function (key) {
        var entry = navByKey[key];
        if (!entry || !entry.to) { return false; }
        // Layout customization restricted to administrators (Defaults): the server refuses pins too.
        if (config.pinsLocked) { DDShell.toast('Layout customization is restricted to administrators.', 'warn'); return false; }
        var pins = (DDShell.prefs.pins || []).slice();
        var target = pinKeyOf(entry);
        var idx = -1;
        pins.forEach(function (p, i) {
            var keys = Object.keys(p.query || {}).sort();
            var k = p.to + (keys.length ? '?' + keys.map(function (q) { return q + '=' + p.query[q]; }).join('&') : '');
            if (k === target) { idx = i; }
        });
        var pinned;
        if (idx === -1) {
            if (pins.length >= 30) { DDShell.toast('You can pin at most 30 pages.', 'warn'); return false; }
            pins.push({ to: entry.to, query: entry.q || {} });
            pinned = true;
        } else {
            pins.splice(idx, 1);
            pinned = false;
        }
        DDShell.savePrefs({ pins: pins });
        renderPins();
        // A page pinned while Pinned is folded would land out of sight: unfold it.
        var block = document.querySelector('[data-dd-pinned]');
        if (pinned && block && block.classList.contains('is-collapsed')) { setSectionCollapsed(block, false); }
        return pinned;
    };

    document.addEventListener('click', function (e) {
        var btn = e.target.closest('[data-dd-pin]');
        if (!btn) { return; }
        e.preventDefault();
        DDShell.togglePin(btn.getAttribute('data-dd-pin'));
    });

    /* ---------------- rail collapse (>= 992px) ---------------- */

    var desktop = window.matchMedia('(min-width: 992px)');

    function setRailCollapsed(collapsed, persist) {
        root.classList.toggle('dd-rail-collapsed', collapsed);
        document.querySelectorAll('[data-dd-rail-toggle]').forEach(function (btn) {
            btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            var label = collapsed ? btn.getAttribute('data-label-expand') : btn.getAttribute('data-label-collapse');
            btn.setAttribute('aria-label', label);
            btn.setAttribute('data-dd-tip', label + (isMac ? ' (⌘B)' : ' (Ctrl B)'));
        });
        closeFlyouts();
        if (persist) { DDShell.savePrefs({ rail_collapsed: collapsed }); }
    }
    setRailCollapsed(root.classList.contains('dd-rail-collapsed'), false);

    document.addEventListener('click', function (e) {
        if (e.target.closest('[data-dd-rail-toggle]')) {
            setRailCollapsed(!root.classList.contains('dd-rail-collapsed'), true);
        }
    });

    /* ---------------- flyouts + tooltips in the collapsed rail ---------------- */

    var flyoutTimer = null;
    function closeFlyouts(except) {
        document.querySelectorAll('.dd-nav-li--group.is-flyout').forEach(function (li) {
            if (li !== except) {
                li.classList.remove('is-flyout');
                var btn = li.querySelector(':scope > .dd-nav-group');
                if (btn) { btn.setAttribute('aria-expanded', li.classList.contains('is-open') ? 'true' : 'false'); }
            }
        });
    }

    function openFlyout(li) {
        if (!root.classList.contains('dd-rail-collapsed') || !desktop.matches) { return; }
        clearTimeout(flyoutTimer);
        closeFlyouts(li);
        var btn = li.querySelector(':scope > .dd-nav-group');
        var sub = li.querySelector(':scope > .dd-nav-sub');
        if (!btn || !sub) { return; }
        li.classList.add('is-flyout');
        btn.setAttribute('aria-expanded', 'true');
        var rect = btn.getBoundingClientRect();
        var maxTop = window.innerHeight - sub.offsetHeight - 8;
        sub.style.top = Math.max(8, Math.min(rect.top - 6, maxTop)) + 'px';
        hideTip();
    }

    var rail = document.getElementById('dd-sidebar');
    if (rail) {
        rail.addEventListener('mouseover', function (e) {
            var li = e.target.closest('.dd-menu-root > .dd-nav-section > .dd-nav-list > .dd-nav-li--group');
            if (li) { openFlyout(li); return; }
            if (!e.target.closest('.dd-nav-sub')) {
                clearTimeout(flyoutTimer);
                flyoutTimer = setTimeout(function () { closeFlyouts(); }, 180);
            }
        });
        rail.addEventListener('mouseleave', function () {
            clearTimeout(flyoutTimer);
            flyoutTimer = setTimeout(function () { closeFlyouts(); }, 220);
        });
        rail.addEventListener('focusin', function (e) {
            var li = e.target.closest('.dd-menu-root > .dd-nav-section > .dd-nav-list > .dd-nav-li--group');
            if (li) { openFlyout(li); } else if (!e.target.closest('.dd-nav-sub')) { closeFlyouts(); }
        });
        rail.addEventListener('click', function (e) {
            var btn = e.target.closest('.dd-nav-group');
            if (btn && root.classList.contains('dd-rail-collapsed') && desktop.matches) {
                var li = btn.closest('.dd-nav-li--group');
                if (li.classList.contains('is-flyout')) { closeFlyouts(); } else { openFlyout(li); }
            }
        });
    }

    var tip = null;
    function showTip(target) {
        var text = target.getAttribute('data-dd-tip');
        if (!text) { return; }
        if (!tip) {
            tip = document.createElement('div');
            tip.className = 'dd-tooltip';
            tip.setAttribute('role', 'tooltip');
            document.body.appendChild(tip);
        }
        tip.textContent = text;
        var r = target.getBoundingClientRect();
        tip.style.left = (r.right + 8) + 'px';
        tip.style.top = (r.top + r.height / 2) + 'px';
        tip.classList.add('is-visible');
    }
    function hideTip() { if (tip) { tip.classList.remove('is-visible'); } }

    document.addEventListener('mouseover', function (e) {
        var target = e.target.closest('[data-dd-tip]');
        if (!target || !rail || !rail.contains(target)) { hideTip(); return; }
        var inStrip = root.classList.contains('dd-rail-collapsed') && desktop.matches;
        // Expanded rail: only the icon-only action buttons need a tooltip; nav items show their labels.
        if (!inStrip && !target.matches('.dd-rail__actions [data-dd-tip], [data-dd-rail-toggle]')) { hideTip(); return; }
        if (target.closest('.dd-nav-li--group.is-flyout > .dd-nav-sub')) { hideTip(); return; }
        if (target.matches('.dd-nav-group')) { hideTip(); return; }
        showTip(target);
    });
    document.addEventListener('focusout', hideTip);
    window.addEventListener('scroll', hideTip, true);

    /* ---------------- mobile drawer (< 992px) ---------------- */

    function setDrawer(open) {
        root.classList.toggle('dd-drawer-open', open);
        document.querySelectorAll('[data-dd-drawer-toggle]').forEach(function (b) { b.setAttribute('aria-expanded', open ? 'true' : 'false'); });
        if (open && rail) {
            var first = rail.querySelector('a, button');
            if (first) { first.focus(); }
        }
    }
    document.addEventListener('click', function (e) {
        if (e.target.closest('[data-dd-drawer-toggle]')) { setDrawer(!root.classList.contains('dd-drawer-open')); return; }
        if (e.target.closest('[data-dd-drawer-close]')) { setDrawer(false); }
    });
    desktop.addEventListener && desktop.addEventListener('change', function () { setDrawer(false); closeFlyouts(); });

    /* ---------------- popovers (account, language, alerts) ---------------- */

    var openPopover = null;

    function popoverItems(pop) {
        return Array.prototype.slice.call(pop.querySelectorAll('a[href], button:not([disabled])'));
    }

    function closePopover(returnFocus) {
        if (!openPopover) { return; }
        var pop = openPopover.pop;
        var btn = openPopover.btn;
        pop.hidden = true;
        pop.classList.remove('is-fixed');
        btn.setAttribute('aria-expanded', 'false');
        openPopover = null;
        if (returnFocus) { btn.focus(); }
    }

    function positionPopover(btn, pop) {
        var collapsed = root.classList.contains('dd-rail-collapsed') && desktop.matches;
        pop.classList.toggle('is-fixed', collapsed);
        if (collapsed) {
            var r = btn.getBoundingClientRect();
            pop.style.left = (r.right + 8) + 'px';
            pop.style.bottom = Math.max(8, window.innerHeight - r.bottom) + 'px';
        } else {
            pop.style.left = '';
            pop.style.bottom = '';
        }
    }

    function togglePopover(btn) {
        var pop = document.getElementById(btn.getAttribute('data-dd-popover'));
        if (!pop) { return; }
        if (openPopover && openPopover.pop === pop) { closePopover(false); return; }
        closePopover(false);
        pop.hidden = false;
        positionPopover(btn, pop);
        btn.setAttribute('aria-expanded', 'true');
        openPopover = { btn: btn, pop: pop };
        hideTip();
        if (pop.id === 'alerts-dropdown' && !pop.getAttribute('data-loaded') && window.htmx) {
            pop.setAttribute('data-loaded', '1');
            window.htmx.trigger(document.getElementById('dd-alerts-list'), 'loadAlerts');
        }
        var items = popoverItems(pop);
        var current = pop.querySelector('[aria-checked="true"]');
        (current || items[0] || pop).focus();
    }

    document.addEventListener('click', function (e) {
        var btn = e.target.closest('[data-dd-popover]');
        if (btn) { togglePopover(btn); return; }
        if (openPopover && !openPopover.pop.contains(e.target)) { closePopover(false); }
    });

    document.addEventListener('keydown', function (e) {
        if (!openPopover) { return; }
        var pop = openPopover.pop;
        if (e.key === 'Escape') { e.preventDefault(); closePopover(true); return; }
        if (!pop.contains(document.activeElement)) { return; }
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
            var items = popoverItems(pop);
            if (!items.length) { return; }
            e.preventDefault();
            var i = items.indexOf(document.activeElement);
            if (e.key === 'Home') { i = 0; } else if (e.key === 'End') { i = items.length - 1; } else { i = (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length; }
            items[i].focus();
        } else if (e.key === 'Tab') {
            closePopover(false);
        }
    });

    /* ---------------- alert count badge ---------------- */

    function syncAlertBadge() {
        var badge = document.getElementById('alert_count');
        if (!badge) { return; }
        var n = parseInt(badge.textContent, 10);
        badge.classList.toggle('is-zero', !n);
    }
    syncAlertBadge();
    document.addEventListener('htmx:afterSwap', function (e) { if (e.target && e.target.id === 'alert_count') { syncAlertBadge(); } });

    /* ---------------- What's New (P5 5.6) ---------------- */
    // The account menu gets a "What's New" item (after Documentation, as in Pro) and, while this release's notes are
    // unread, the rail footer a button with the entry count. Either opens the server-rendered (autoescaped) panel in
    // the drawer; opening it marks the release seen through the prefs endpoint. Labels come from the server config
    // and are set with textContent.
    var whatsNew = config.whatsNew;
    if (whatsNew && whatsNew.url && window.DDPro) {
        var whatsNewButton = null;
        var giftIcon = function () {
            var i = document.createElement('i');
            i.className = 'fa-solid fa-gift fa-fw';
            i.setAttribute('aria-hidden', 'true');
            return i;
        };
        var accountMenu = document.getElementById('dd-account-menu');
        if (accountMenu) {
            var menuItem = document.createElement('button');
            menuItem.type = 'button';
            menuItem.className = 'dd-menu__item';
            menuItem.setAttribute('role', 'menuitem');
            menuItem.setAttribute('data-dd-whats-new', '');
            menuItem.append(giftIcon(), document.createTextNode(' ' + whatsNew.label));
            accountMenu.insertBefore(menuItem, accountMenu.querySelector('.dd-menu__sep'));
        }
        var railActions = document.querySelector('.dd-rail__actions');
        if (whatsNew.unseen && railActions) {
            whatsNewButton = document.createElement('button');
            whatsNewButton.type = 'button';
            whatsNewButton.className = 'dd-rail-btn dd-rail-btn--whats-new';
            whatsNewButton.setAttribute('data-dd-whats-new', '');
            whatsNewButton.setAttribute('aria-label', whatsNew.unseenLabel);
            whatsNewButton.setAttribute('data-dd-tip', whatsNew.label);
            var label = document.createElement('span');
            label.className = 'dd-rail-btn__label';
            label.textContent = whatsNew.label;
            var count = document.createElement('span');
            count.className = 'dd-count-badge';
            count.setAttribute('aria-hidden', 'true');
            count.textContent = whatsNew.badge;
            whatsNewButton.append(giftIcon(), label, count);
            railActions.insertBefore(whatsNewButton, railActions.firstChild);
        }
        document.addEventListener('click', function (e) {
            if (!e.target.closest('[data-dd-whats-new]')) { return; }
            e.preventDefault();
            closePopover(false);
            setDrawer(false);
            window.DDPro.drawer.open(whatsNew.url, { title: whatsNew.label });
            if (whatsNew.unseen) {
                whatsNew.unseen = false;
                DDShell.savePrefs({ whats_new_seen: whatsNew.version });
                if (whatsNewButton) { whatsNewButton.remove(); whatsNewButton = null; hideTip(); }
            }
        });
    }

    /* ---------------- keyboard: Cmd/Ctrl+B ---------------- */

    document.addEventListener('keydown', function (e) {
        if (e.isComposing || e.keyCode === 229) { return; }
        var mod = isMac ? e.metaKey : e.ctrlKey;
        if (mod && !e.altKey && !e.shiftKey && (e.key === 'b' || e.key === 'B')) {
            if (isEditableTarget(e) || !desktop.matches || !rail) { return; }
            e.preventDefault();
            setRailCollapsed(!root.classList.contains('dd-rail-collapsed'), true);
        }
        if (e.key === 'Escape' && root.classList.contains('dd-drawer-open')) { setDrawer(false); }
    });

    /* ---------------- scroll current item into view ---------------- */

    var current = document.querySelector('.dd-menu-root .dd-nav-item.is-active');
    if (current && rail) {
        var nav = rail.querySelector('.dd-rail__nav');
        if (nav) {
            var r = current.getBoundingClientRect();
            var n = nav.getBoundingClientRect();
            if (r.top < n.top || r.bottom > n.bottom) { nav.scrollTop += r.top - n.top - n.height / 3; }
        }
    }

    /* ---------------- toasts ---------------- */

    var TIMEOUTS = { success: 6000, info: 6000, warn: 9000, error: 0 };

    function stack() {
        var s = document.getElementById('dd-toasts');
        if (!s) {
            s = document.createElement('div');
            s.id = 'dd-toasts';
            s.className = 'dd-toast-stack';
            s.setAttribute('role', 'region');
            s.setAttribute('aria-label', 'Notifications');
            s.setAttribute('aria-live', 'polite');
        }
        if (s.parentNode !== document.body) { document.body.appendChild(s); }
        s.classList.add('is-floating');
        return s;
    }

    function dismiss(toast) {
        if (!toast || toast.classList.contains('is-leaving')) { return; }
        toast.classList.add('is-leaving');
        setTimeout(function () { if (toast.parentNode) { toast.parentNode.removeChild(toast); } }, 220);
    }

    function arm(toast, timeout) {
        var severity = toast.getAttribute('data-severity') || 'info';
        var ms = timeout !== undefined ? timeout : TIMEOUTS[severity];
        if (!ms) { return; }
        var bar = document.createElement('div');
        bar.className = 'dd-toast__progress';
        bar.style.animationDuration = ms + 'ms';
        bar.addEventListener('animationend', function () { dismiss(toast); });
        toast.appendChild(bar);
    }

    DDShell.toast = function (text, severity, opts) {
        severity = ['success', 'info', 'warn', 'error'].indexOf(severity) === -1 ? 'info' : severity;
        var icons = { success: 'fa-circle-check', info: 'fa-circle-info', warn: 'fa-triangle-exclamation', error: 'fa-circle-xmark' };
        var toast = document.createElement('div');
        toast.className = 'dd-toast dd-toast--' + severity;
        toast.setAttribute('role', severity === 'error' ? 'alert' : 'status');
        toast.setAttribute('data-severity', severity);
        var icon = document.createElement('i');
        icon.className = 'dd-toast__icon fa-solid ' + icons[severity];
        icon.setAttribute('aria-hidden', 'true');
        var body = document.createElement('div');
        body.className = 'dd-toast__body';
        body.textContent = text;
        var close = document.createElement('button');
        close.type = 'button';
        close.className = 'dd-toast__close';
        close.setAttribute('data-dd-toast-close', '');
        close.setAttribute('aria-label', 'Close');
        var x = document.createElement('i');
        x.className = 'fa-solid fa-xmark';
        x.setAttribute('aria-hidden', 'true');
        close.appendChild(x);
        toast.appendChild(icon);
        toast.appendChild(body);
        toast.appendChild(close);
        stack().appendChild(toast);
        arm(toast, opts && opts.timeout);
        return toast;
    };

    document.addEventListener('click', function (e) {
        var close = e.target.closest('[data-dd-toast-close]');
        if (close) { dismiss(close.closest('.dd-toast')); }
    });

    /* ---------------- Pro select for every native <select> ---------------- */

    // After the page's own ready handlers, so a page can still set DDPro.select.auto = false.
    function startSelects() { if (window.DDPro && window.DDPro.select) { window.DDPro.select.start(); } }
    if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', startSelects); } else { startSelects(); }

    var initial = document.getElementById('dd-toasts');
    if (initial) {
        stack();
        initial.querySelectorAll('.dd-toast').forEach(function (t) { arm(t); });
    }

    /* ---------------- View As: Stop on the banner (dojo/pro/rbac/view_as.py) ---------------- */

    var viewAs = config.viewAs;
    var viewAsBanner = viewAs && document.querySelector('[data-source="pro_rbac_view_as"]');
    if (viewAsBanner && !viewAsBanner.querySelector('[data-pro-view-as-stop]')) {
        var stopForm = document.createElement('form');
        stopForm.method = 'post';
        stopForm.action = viewAs.stopUrl;
        stopForm.className = 'dd-view-as-stop';
        var csrf = document.createElement('input');
        csrf.type = 'hidden';
        csrf.name = 'csrfmiddlewaretoken';
        csrf.value = window.DDPro && window.DDPro.csrfToken ? window.DDPro.csrfToken() : '';
        var stopButton = document.createElement('button');
        stopButton.type = 'submit';
        stopButton.className = 'dd-btn dd-btn--secondary dd-btn--sm';
        stopButton.setAttribute('data-pro-view-as-stop', '');
        var stopIcon = document.createElement('i');
        stopIcon.className = 'fa-solid fa-user-secret';
        stopIcon.setAttribute('aria-hidden', 'true');
        stopButton.appendChild(stopIcon);
        stopButton.appendChild(document.createTextNode(' ' + viewAs.label));
        stopForm.appendChild(csrf);
        stopForm.appendChild(stopButton);
        viewAsBanner.appendChild(stopForm);
    }
})();
