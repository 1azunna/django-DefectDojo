/*
 * Wall View (TV Kiosk)
 *
 * Rotates through slides (Command Center scene and saved dashboard layouts),
 * updates dwell bar indicator, refreshes data periodically, indicates connection
 * losses, polls for critical finding arrivals to pin on the scene for 90s,
 * and reloads the page every 8 hours.
 */
(function () {
    'use strict';

    function readJSON(id) {
        var node = document.getElementById(id);
        if (!node) { return null; }
        try { return JSON.parse(node.textContent); } catch (e) { return null; }
    }

    var cfg = readJSON('dd-dash-kiosk');
    if (!cfg || !cfg.slides || !cfg.slides.length) { return; }

    var titleEl = document.getElementById('dd-kiosk-title');
    var updatedEl = document.getElementById('dd-kiosk-updated');
    var clockEl = document.getElementById('dd-kiosk-clock');
    var statusEl = document.getElementById('dd-kiosk-status');
    var dwellBar = document.getElementById('dd-kiosk-dwell-bar');
    var slideElements = document.querySelectorAll('.dd-kiosk-slide');

    var currentIndex = 0;
    var mountedDashboards = {};
    var rotateInterval = Number(cfg.rotate) || 0;
    var refreshInterval = Math.max(60, Number(cfg.refresh) || 300);
    var rotateTimer = null;
    var dwellTimer = null;
    var isPinned = false;
    var unpinTimer = null;
    var lastCriticalId = null;
    var lastSuccessTime = new Date();

    function formatTime(date) {
        try {
            return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true });
        } catch (e) {
            return date.toTimeString().split(' ')[0];
        }
    }

    function formatShortTime(date) {
        try {
            return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: true });
        } catch (e) {
            return date.toTimeString().slice(0, 5);
        }
    }

    function setStatus(text, isError) {
        if (!statusEl) { return; }
        statusEl.textContent = text || '';
        statusEl.classList.toggle('is-error', !!isError);
    }

    function clearStatus() {
        if (!statusEl) { return; }
        statusEl.textContent = '';
        statusEl.classList.remove('is-error');
    }

    function stamp() {
        lastSuccessTime = new Date();
        if (updatedEl) {
            updatedEl.textContent = 'updated ' + formatTime(lastSuccessTime);
        }
        clearStatus();
    }

    function mountLayout(slide) {
        if (slide.kind !== 'layout' || !slide.layoutId) { return null; }
        var id = String(slide.layoutId);
        if (mountedDashboards[id]) { return mountedDashboards[id]; }
        var grid = document.getElementById('dd-dash-grid-' + id);
        var layoutPayload = cfg.layouts ? cfg.layouts[id] : null;
        var dataUrl = cfg.dataUrls ? cfg.dataUrls[id] : null;
        if (grid && layoutPayload && window.DDDashboards && window.DDDashboards.mount) {
            mountedDashboards[id] = window.DDDashboards.mount(grid, layoutPayload, {
                dataUrl: dataUrl,
                widgetTypes: cfg.widgetTypes,
                staticTypes: cfg.staticTypes,
                keepLastRender: true
            });
            return mountedDashboards[id];
        }
        return null;
    }

    function startDwell() {
        if (!dwellBar) { return; }
        dwellBar.style.transition = 'none';
        dwellBar.style.width = '0%';
        if (rotateInterval <= 0 || cfg.slides.length <= 1 || isPinned) {
            return;
        }
        void dwellBar.offsetWidth; // force reflow
        dwellBar.style.transition = 'width ' + rotateInterval + 's linear';
        dwellBar.style.width = '100%';
    }

    function resetDwell() {
        if (!dwellBar) { return; }
        dwellBar.style.transition = 'none';
        dwellBar.style.width = '0%';
    }

    function showSlide(index) {
        if (index < 0 || index >= cfg.slides.length) { index = 0; }
        currentIndex = index;
        var slideInfo = cfg.slides[index];

        slideElements.forEach(function (el, i) {
            el.classList.toggle('is-active', i === index);
        });

        if (titleEl && slideInfo) {
            titleEl.textContent = slideInfo.title;
        }

        if (slideInfo && slideInfo.kind === 'layout') {
            mountLayout(slideInfo);
        }

        if (rotateTimer) {
            clearTimeout(rotateTimer);
            rotateTimer = null;
        }

        if (rotateInterval > 0 && cfg.slides.length > 1 && !isPinned) {
            startDwell();
            rotateTimer = setTimeout(function () {
                showSlide((currentIndex + 1) % cfg.slides.length);
            }, rotateInterval * 1000);
        } else {
            resetDwell();
        }
    }

    function pinScene(durationSec) {
        var sceneIndex = -1;
        for (var i = 0; i < cfg.slides.length; i++) {
            if (cfg.slides[i].kind === 'scene') {
                sceneIndex = i;
                break;
            }
        }
        if (sceneIndex === -1) { return; }

        isPinned = true;
        if (rotateTimer) {
            clearTimeout(rotateTimer);
            rotateTimer = null;
        }
        resetDwell();
        showSlide(sceneIndex);

        if (unpinTimer) {
            clearTimeout(unpinTimer);
        }
        unpinTimer = setTimeout(function () {
            isPinned = false;
            unpinTimer = null;
            showSlide((currentIndex + 1) % cfg.slides.length);
        }, durationSec * 1000);
    }

    function refreshAllSlides() {
        var promises = [];
        cfg.slides.forEach(function (slide) {
            if (slide.kind === 'scene') {
                if (window.DDCommandCenter && window.DDCommandCenter.refresh) {
                    var p = window.DDCommandCenter.refresh();
                    if (p && p.then) { promises.push(p); }
                }
            } else if (slide.kind === 'layout' && slide.layoutId) {
                var dash = mountLayout(slide);
                if (dash && dash.loadAll) {
                    var p2 = dash.loadAll({ rethrow: true });
                    if (p2 && p2.then) { promises.push(p2); }
                }
            }
        });

        if (promises.length > 0) {
            Promise.all(promises).then(function () {
                stamp();
            }).catch(function () {
                setStatus('Connection lost, showing data from ' + formatShortTime(lastSuccessTime), true);
            });
        }
    }

    function checkPulse() {
        if (!cfg.pulseUrl) { return; }
        fetch(cfg.pulseUrl, { credentials: 'same-origin' })
            .then(function (res) {
                if (!res.ok) { throw new Error('Pulse response not ok'); }
                return res.json();
            })
            .then(function (data) {
                if (!data) { return; }
                var latestId = data.latest_critical_id;
                if (latestId !== undefined && latestId !== null) {
                    if (lastCriticalId !== null && latestId > lastCriticalId) {
                        pinScene(90);
                    }
                    lastCriticalId = latestId;
                }
            })
            .catch(function () {
                // Background pulse failures are non-fatal
            });
    }

    function clockTick() {
        if (!clockEl) { return; }
        clockEl.textContent = formatTime(new Date());
    }

    // Initialize wall: one clock, the server's render time, until the first refresh
    if (cfg.generatedAt) {
        var generated = new Date(cfg.generatedAt);
        if (!isNaN(generated.getTime())) {
            lastSuccessTime = generated;
            if (updatedEl) { updatedEl.textContent = 'updated ' + formatTime(lastSuccessTime); }
        }
    }
    showSlide(0);
    clockTick();
    setInterval(clockTick, 1000);
    setInterval(refreshAllSlides, refreshInterval * 1000);

    // Initial pulse check, then poll every 30 seconds
    checkPulse();
    setInterval(checkPulse, 30000);

    // Reload after 8 hours
    setTimeout(function () {
        window.location.reload();
    }, 8 * 3600 * 1000);
})();
