/*
 * Risk gauge tooltip ("Risk Score of N" with the band bracket), Pro's finding-risk-tip.
 * Each gauge carries its tooltip as server-rendered, auto-escaped markup in a <template>; this script
 * only clones that template into one fixed-position tooltip, so it is never clipped by scrolling tables.
 * Safe to load more than once.
 */
(function () {
    "use strict";
    if (window.__ddProRiskTip) {
        return;
    }
    window.__ddProRiskTip = true;

    var tip = null;
    var owner = null;

    function ensureTip() {
        if (tip) {
            return tip;
        }
        tip = document.createElement("div");
        tip.id = "dd-pro-risk-tip";
        tip.setAttribute("role", "tooltip");
        tip.className = "dd-hovercard pro-risk-tip fixed z-[1100] pointer-events-none rounded-lg border border-border bg-surface text-text shadow-lg px-3 pt-2.5 pb-3";
        tip.hidden = true;
        document.body.appendChild(tip);
        return tip;
    }

    function show(el) {
        var template = el.querySelector("template[data-pro-risk-tip]");
        if (!template) {
            return;
        }
        var t = ensureTip();
        t.replaceChildren(template.content.cloneNode(true));
        t.hidden = false;
        owner = el;
        el.setAttribute("aria-describedby", t.id);
        var anchor = el.getBoundingClientRect();
        var box = t.getBoundingClientRect();
        var top = anchor.top - box.height - 8;
        if (top < 8) {
            top = anchor.bottom + 8;
        }
        var left = anchor.left + anchor.width / 2 - box.width / 2;
        left = Math.max(8, Math.min(left, window.innerWidth - box.width - 8));
        t.style.top = top + "px";
        t.style.left = left + "px";
    }

    function hide() {
        if (tip) {
            tip.hidden = true;
        }
        if (owner) {
            owner.removeAttribute("aria-describedby");
        }
        owner = null;
    }

    function gaugeOf(target) {
        return target && target.closest ? target.closest("[data-pro-risk]") : null;
    }

    document.addEventListener("mouseover", function (event) {
        var el = gaugeOf(event.target);
        if (el && el !== owner) {
            show(el);
        } else if (!el && owner) {
            hide();
        }
    });
    document.addEventListener("focusin", function (event) {
        var el = gaugeOf(event.target);
        if (el) {
            show(el);
        }
    });
    document.addEventListener("focusout", function (event) {
        if (gaugeOf(event.target) === owner) {
            hide();
        }
    });
    document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            hide();
        }
    });
    window.addEventListener("scroll", hide, true);
})();
