/*
 * Prioritization Engines pages.
 *  - [data-pro-autosubmit] selects submit their form on change (page size).
 *  - The engine form: two segmented controls pick a multiplier, one slider edits it (0-200 %), and a
 *    compute-only POST to the preview endpoint refreshes the Minimum / Medium / Maximum table and the
 *    recommended thresholds. All values are written with textContent / value, never as HTML.
 */
(function () {
    "use strict";

    document.querySelectorAll("[data-pro-autosubmit]").forEach(function (select) {
        select.addEventListener("change", function () {
            if (select.form) {
                select.form.submit();
            }
        });
    });

    // Kebab / gear menus are <details data-pro-menu>: close them on an outside click or Escape.
    function closeMenus(except) {
        document.querySelectorAll("details[data-pro-menu][open]").forEach(function (menu) {
            if (menu !== except) {
                menu.removeAttribute("open");
            }
        });
    }
    document.addEventListener("click", function (event) {
        closeMenus(event.target.closest ? event.target.closest("details[data-pro-menu]") : null);
    });
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            closeMenus(null);
        }
    });
    // Menus sit inside scrolling tables, so the open panel is positioned against the viewport.
    document.querySelectorAll("details[data-pro-menu]").forEach(function (menu) {
        menu.addEventListener("toggle", function () {
            var panel = menu.querySelector(".dd-menu");
            var summary = menu.querySelector("summary");
            if (!menu.open || !panel || !summary) {
                return;
            }
            var anchor = summary.getBoundingClientRect();
            panel.style.position = "fixed";
            panel.style.right = "auto";
            panel.style.top = (anchor.bottom + 4) + "px";
            var width = panel.offsetWidth;
            var left = menu.hasAttribute("data-align-end") ? anchor.right - width : anchor.left;
            panel.style.left = Math.max(8, Math.min(left, window.innerWidth - width - 8)) + "px";
        });
    });
    window.addEventListener("scroll", function () {
        closeMenus(null);
    }, true);

    var form = document.querySelector("[data-pro-engine-form]");
    if (!form) {
        return;
    }

    var slider = form.querySelector("[data-pro-slider]");
    var caption = form.querySelector("[data-pro-slider-caption]");
    var segments = Array.prototype.slice.call(form.querySelectorAll("[data-pro-scalar]"));
    var table = form.querySelector("[data-pro-preview-table]");
    var recommendedText = form.querySelector("[data-pro-recommended]");
    var useRecommended = form.querySelector("[data-pro-use-recommended]");
    var thresholdInputs = Array.prototype.slice.call(form.querySelectorAll("[data-pro-threshold]"));
    var csrf = form.querySelector("input[name=csrfmiddlewaretoken]");
    var follow = form.getAttribute("data-follow-recommendation") === "true";
    var current = segments.length ? segments[0] : null;
    var recommendation = null;
    var timer = null;
    var requestSeq = 0;

    var number = new Intl.NumberFormat(undefined, {minimumFractionDigits: 2, maximumFractionDigits: 2});

    function hidden(name) {
        return form.querySelector("input[type=hidden][name='" + name + "']");
    }

    function scalars() {
        var values = {};
        segments.forEach(function (segment) {
            var name = segment.getAttribute("data-pro-scalar");
            var input = hidden(name);
            values[name] = input ? parseFloat(input.value || "1") : 1;
        });
        return values;
    }

    function percentOf(name) {
        var input = hidden(name);
        var value = input ? parseFloat(input.value || "1") : 1;
        return Math.round((isNaN(value) ? 1 : value) * 100);
    }

    function renderCaption() {
        if (!current || !caption) {
            return;
        }
        var text = caption.getAttribute("data-template") || "__LABEL__ Multiplier Value: __VALUE__%";
        caption.textContent = text.replace("__LABEL__", current.getAttribute("data-label"))
            .replace("__VALUE__", String(slider.value));
    }

    function select(segment) {
        current = segment;
        segments.forEach(function (other) {
            var active = other === segment;
            other.classList.toggle("is-active", active);
            other.setAttribute("aria-selected", active ? "true" : "false");
        });
        slider.value = String(percentOf(segment.getAttribute("data-pro-scalar")));
        renderCaption();
    }

    function thresholdsMatchRecommendation(previous) {
        return thresholdInputs.every(function (input) {
            var name = input.getAttribute("data-pro-threshold");
            return Math.abs(parseFloat(input.value) - previous[name]) < 0.005;
        });
    }

    function applyRecommendation() {
        if (!recommendation) {
            return;
        }
        thresholdInputs.forEach(function (input) {
            var name = input.getAttribute("data-pro-threshold");
            if (recommendation[name] !== undefined) {
                input.value = Number(recommendation[name]).toFixed(2);
            }
        });
    }

    function render(data) {
        if (table) {
            table.querySelectorAll("tr[data-severity]").forEach(function (row) {
                var values = data[row.getAttribute("data-severity")] || {};
                row.querySelectorAll("td[data-col]").forEach(function (cell) {
                    var value = values[cell.getAttribute("data-col")];
                    cell.textContent = value === undefined ? "—" : number.format(value);
                });
            });
        }
        var previous = recommendation;
        recommendation = data.risk_thresholds || null;
        if (recommendation && recommendedText) {
            recommendedText.textContent = [
                recommendation.low_risk_threshold, recommendation.medium_risk_threshold,
                recommendation.needs_action_risk_threshold, recommendation.urgent_risk_threshold,
            ].map(function (v) { return number.format(v); }).join(" / ");
        }
        // On a new engine, thresholds follow the recommendation until the user types their own.
        if (follow && previous && thresholdsMatchRecommendation(previous)) {
            applyRecommendation();
        }
    }

    function refresh() {
        var seq = ++requestSeq;
        fetch(form.getAttribute("data-preview-url"), {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": csrf ? csrf.value : "",
                "Accept": "application/json",
            },
            body: JSON.stringify(scalars()),
        }).then(function (response) {
            if (!response.ok) {
                throw new Error("HTTP " + response.status);
            }
            return response.json();
        }).then(function (data) {
            if (seq === requestSeq) {
                render(data);
            }
        }).catch(function () {
            if (recommendedText) {
                recommendedText.textContent = "—";
            }
        });
    }

    function scheduleRefresh() {
        window.clearTimeout(timer);
        timer = window.setTimeout(refresh, 150);
    }

    segments.forEach(function (segment) {
        segment.addEventListener("click", function () {
            select(segment);
        });
    });

    slider.addEventListener("input", function () {
        if (!current) {
            return;
        }
        var input = hidden(current.getAttribute("data-pro-scalar"));
        if (input) {
            input.value = (parseInt(slider.value, 10) / 100).toFixed(2);
        }
        renderCaption();
        scheduleRefresh();
    });

    var reset = form.querySelector("[data-pro-reset]");
    if (reset) {
        reset.addEventListener("click", function () {
            segments.forEach(function (segment) {
                var input = hidden(segment.getAttribute("data-pro-scalar"));
                if (input) {
                    input.value = "1.00";
                }
            });
            if (current) {
                select(current);
            }
            scheduleRefresh();
        });
    }

    if (useRecommended) {
        useRecommended.addEventListener("click", applyRecommendation);
    }

    if (current) {
        select(current);
    }
    refresh();
})();
