"""
Instance colours for the Appearance page (PRO-FEATURE-MAP.md P5 5.6; platform-settings.md "Appearance").

Pure functions over an allow-list. ``SWATCHES`` maps each Pro swatch to the design tokens it overrides
(components/tailwind.css). Stored colours are ``#rrggbb`` only; ``css()`` builds the override block from the allow-list
and validated values alone, so nothing a user typed reaches CSS unchecked.

Scopes: a "mode" swatch keeps one colour per theme (Pro: "each mode keeps its own colors"); a "shared" swatch has one
colour for both (Pro's Primary, severity, risk, grade and CVSS colours). The tokens live in ``@layer base``, so the
unlayered override block wins without raising specificity: shared tokens go on ``:root``, light-only ones on
``html:not(.dojo-dark)`` and dark-only ones on ``html.dojo-dark``.
"""
import re
from dataclasses import dataclass, field

from django.utils.translation import gettext_lazy as _

HEX = re.compile(r"^#[0-9a-f]{6}$")
MODES = ("light", "dark")
SHARED = "shared"
MODE = "mode"

# WCAG 2.x: 4.5:1 for text; 3:1 for a non-text colour against its background (1.4.11), which is how Pro passes
# "Primary Color Against the Page" at 4.23:1.
TEXT_CONTRAST = 4.5
NON_TEXT_CONTRAST = 3.0

# The two button-text colours an overridden Primary picks between (the preset's light and dark on-accent).
ON_ACCENT_LIGHT = "#fff8f0"
ON_ACCENT_DARK = "#001215"


@dataclass(frozen=True)
class Swatch:
    key: str
    label: str
    card: str
    scope: str
    tokens: tuple[str, ...]
    light: str  # the preset's resolved value in each theme (what the editor shows while unchanged)
    dark: str
    help: str = ""
    tag: str = ""  # a dd-tag modifier recoloured from this swatch, for the live preview tags
    tag_selectors: tuple[str, ...] = field(default_factory=tuple)

    def default(self, mode: str) -> str:
        return self.light if mode == "light" else self.dark


@dataclass(frozen=True)
class Card:
    key: str
    title: str
    reset_label: str
    help: str


CARDS = (
    Card("primary", _("Primary Color"), _("Reset Primary Color"),
         _("The accent for buttons, links in the navigation, focus rings and selected items, in both modes.")),
    Card("surfaces", _("Surfaces"), _("Reset Surfaces"), _("The backgrounds the interface is built from.")),
    Card("text", _("Text"), _("Reset Text"), _("Body and secondary text, including the navigation.")),
    Card("components", _("Components"), _("Reset Components"),
         _("Form fields, menus and dialogs, and selected text.")),
    Card("status", _("Operational Status"), _("Reset Operational Status"),
         _("Healthy, degraded and down states, such as connector and ingestion health.")),
    Card("severity", _("Severity Colors"), _("Reset Severity"), _("The colours of finding severities, in both modes.")),
    Card("risk", _("Risk Colors"), _("Reset Risk"), _("The colours of risk categories, in both modes.")),
    Card("grade", _("Grade Colors"), _("Reset Grade"), _("The colours of asset grades, in both modes.")),
    Card("cvss", _("CVSS Score Colors"), _("Reset CVSS Score"), _("The colours of CVSS score bands, in both modes.")),
)
CARD_KEYS = tuple(card.key for card in CARDS)
TAGGED_CARDS = ("severity", "risk", "grade", "cvss")  # their swatches show a preview tag, as in Pro


def _sev(key, label, card, token, hex_value, tag="", tag_selectors=()):
    return Swatch(key, label, card, SHARED, (token,), hex_value, hex_value, tag=tag, tag_selectors=tag_selectors)


SWATCHES = (
    Swatch("primary", _("Primary"), "primary", SHARED, ("--p-primary-color",), "#cc3a00", "#ff6b35"),
    Swatch("app_frame", _("App Frame"), "surfaces", MODE, ("--dd-bg",), "#fff8f0", "#002328",
           help=_("The navigation sidebar and the page header band.")),
    Swatch("page_background", _("Page Background"), "surfaces", MODE, ("--dd-ground",), "#f8f7f4", "#001215",
           help=_("Behind the cards on every page.")),
    Swatch("cards", _("Cards and Panels"), "surfaces", MODE, ("--dd-panel", "--dd-card-bg"), "#ffffff", "#002328",
           help=_("Cards, tables and panels.")),
    Swatch("hover_raised", _("Hover and Raised"), "surfaces", MODE, ("--dd-elev",), "#fdf3e8", "#0d2e32",
           help=_("Hovered rows and raised areas inside cards.")),
    Swatch("borders", _("Borders"), "surfaces", MODE, ("--dd-line", "--dd-card-border", "--p-content-border-color"),
           "#ecdecc", "#1c3a3e", help=_("Card outlines and dividers.")),
    Swatch("body_text", _("Body Text"), "text", MODE, ("--dd-text", "--p-text-color", "--dd-nav-text"),
           "#003038", "#fff8f0", help=_("Most text, including the navigation.")),
    Swatch("secondary_text", _("Secondary Text"), "text", MODE, ("--dd-muted", "--p-text-muted-color"),
           "#55666a", "#a8b4b1", help=_("Captions, hints and section labels.")),
    Swatch("field_bg", _("Field Background"), "components", MODE, ("--dd-field-bg", "--dd-select-bg"),
           "#ffffff", "#002328"),
    Swatch("field_border", _("Field Border"), "components", MODE, ("--dd-field-border", "--dd-select-border"),
           "#b9a888", "#334e50"),
    Swatch("menus", _("Menus and Dialogs"), "components", MODE, ("--dd-overlay",), "#ffffff", "#062a2f"),
    Swatch("menu_hover", _("Menu Hover"), "components", MODE, ("--dd-hover",), "#f7e9d9", "#0d2e32"),
    Swatch("selection", _("Selection"), "components", MODE, ("--dd-selection-bg",), "#ffc2a9", "#a62f00"),
    Swatch("selection_text", _("Selection Text"), "components", MODE, ("--dd-selection-text",), "#003038", "#fff8f0"),
    Swatch("healthy", _("Healthy"), "status", MODE, ("--dd-success",), "#4a8033", "#62a744"),
    Swatch("degraded", _("Degraded"), "status", MODE, ("--dd-warning",), "#8f6200", "#ffb71b"),
    Swatch("down", _("Down"), "status", MODE, ("--dd-danger",), "#b3261e", "#ff6b6b"),
    _sev("severity_critical", _("Critical"), "severity", "--dojo-severity-critical", "#e5484d", "critical",
         (".dd-tag--critical",)),
    _sev("severity_high", _("High"), "severity", "--dojo-severity-high", "#f97316", "high", (".dd-tag--high",)),
    _sev("severity_medium", _("Medium"), "severity", "--dojo-severity-medium", "#eab308", "medium",
         (".dd-tag--medium",)),
    _sev("severity_low", _("Low"), "severity", "--dojo-severity-low", "#5a83c9", "low", (".dd-tag--low",)),
    _sev("severity_info", _("Info"), "severity", "--dojo-severity-info", "#6b7280", "info", (".dd-tag--info",)),
    _sev("risk_urgent", _("Urgent"), "risk", "--dojo-risk-urgent", "#e5484d", "urgent", (".dd-tag--urgent",)),
    _sev("risk_needs_action", _("Needs Action"), "risk", "--dojo-risk-needs-action", "#f97316", "needs-action",
         (".dd-tag--needs-action",)),
    _sev("risk_medium", _("Medium"), "risk", "--dojo-risk-medium", "#eab308", "risk-medium", (".dd-tag--risk-medium",)),
    _sev("risk_low", _("Low"), "risk", "--dojo-risk-low", "#62a744", "risk-low", (".dd-tag--risk-low",)),
    _sev("grade_a", _("Grade A"), "grade", "--dojo-grade-a", "#62a744"),
    _sev("grade_b", _("Grade B"), "grade", "--dojo-grade-b", "#eab308"),
    _sev("grade_c", _("Grade C"), "grade", "--dojo-grade-c", "#f97316"),
    _sev("grade_d", _("Grade D"), "grade", "--dojo-grade-d", "#e5484d"),
    _sev("grade_f", _("Grade F"), "grade", "--dojo-grade-f", "#e5484d"),
    _sev("cvss_none", _("None (0.0)"), "cvss", "--dojo-cvss-none", "#5a83c9"),
    _sev("cvss_low", _("Low (0.1 to 3.9)"), "cvss", "--dojo-cvss-low", "#62a744"),
    _sev("cvss_medium", _("Medium (4.0 to 6.9)"), "cvss", "--dojo-cvss-medium", "#eab308"),
    _sev("cvss_high", _("High (7.0 to 8.9)"), "cvss", "--dojo-cvss-high", "#f97316"),
    _sev("cvss_critical", _("Critical (9.0 to 10.0)"), "cvss", "--dojo-cvss-critical", "#e5484d"),
)
TOKENS = {swatch.key: swatch for swatch in SWATCHES}

# The navigation text keeps its own preset colour until Body Text is changed (body_text also sets --dd-nav-text).
NAV_TEXT_DEFAULT = {"light": "#3d5155", "dark": "#fff8f0"}
ON_ACCENT_DEFAULT = {"light": "#fff8f0", "dark": "#001215"}

# (label, foreground, background, minimum ratio), in Pro's order.
LEGIBILITY_CHECKS = (
    (_("Body Text on Cards"), "body_text", "cards", TEXT_CONTRAST),
    (_("Secondary Text on Cards"), "secondary_text", "cards", TEXT_CONTRAST),
    (_("Body Text on the Page Background"), "body_text", "page_background", TEXT_CONTRAST),
    (_("Navigation Text on the App Frame"), "nav_text", "app_frame", TEXT_CONTRAST),
    (_("Section Labels on the App Frame"), "secondary_text", "app_frame", TEXT_CONTRAST),
    (_("Button Text on the Primary Color"), "on_accent", "primary", TEXT_CONTRAST),
    (_("Primary Color Against the Page"), "primary", "page_background", NON_TEXT_CONTRAST),
)


class AppearanceError(ValueError):
    pass


def empty_theme() -> dict:
    return {SHARED: {}, "light": {}, "dark": {}}


def validate_color(key, value) -> str:
    """``value`` as a lower-case ``#rrggbb`` for swatch ``key``; raises AppearanceError otherwise."""
    if not isinstance(key, str) or key not in TOKENS:
        raise AppearanceError(_("Unknown color."))
    if not isinstance(value, str) or not HEX.match(value.lower()):
        raise AppearanceError(_("A color must be six hexadecimal digits, such as #ff6b35."))
    return value.lower()


def validate(theme) -> dict:
    """A clean theme ``{shared, light, dark}``: every key allow-listed, in its own scope, every value ``#rrggbb``."""
    if not isinstance(theme, dict) or set(theme) - {SHARED, *MODES}:
        raise AppearanceError(_("Unknown color scope."))
    clean = empty_theme()
    for scope, colors in theme.items():
        if not isinstance(colors, dict):
            raise AppearanceError(_("Unknown color scope."))
        for key, raw in colors.items():
            value = validate_color(key, raw)
            if (TOKENS[key].scope == SHARED) != (scope == SHARED):
                raise AppearanceError(_("Unknown color."))
            clean[scope][key] = value
    return clean


def coerce(raw) -> dict:
    """Whatever is stored, reduced to its valid entries (a stored value is never trusted into CSS)."""
    clean = empty_theme()
    if not isinstance(raw, dict):
        return clean
    for scope in clean:
        colors = raw.get(scope)
        if not isinstance(colors, dict):
            continue
        for key, stored in colors.items():
            try:
                value = validate_color(key, stored)
            except AppearanceError:
                continue
            if (TOKENS[key].scope == SHARED) == (scope == SHARED):
                clean[scope][key] = value
    return clean


def override(theme: dict, key: str, mode: str) -> str | None:
    swatch = TOKENS[key]
    return theme[SHARED].get(key) if swatch.scope == SHARED else theme[mode].get(key)


def resolved(theme: dict, mode: str) -> dict:
    """Every swatch's colour in ``mode``: the override, else the preset."""
    return {key: override(theme, key, mode) or swatch.default(mode) for key, swatch in TOKENS.items()}


def apply_change(theme: dict, *, mode, colors=None, reset=None) -> dict:
    """
    ``theme`` with one change from the page: ``colors`` sets swatches (a null value returns one to the preset), or
    ``reset`` returns a card ("all" for every colour in both modes) to the preset. A mode swatch changes in ``mode``
    only; a shared swatch in both.
    """
    if mode not in MODES:
        raise AppearanceError(_("Unknown mode."))
    if (colors is None) == (reset is None):
        raise AppearanceError(_("Send either colors or reset."))
    theme = coerce(theme)
    if reset is not None:
        if reset == "all":
            return empty_theme()
        if reset not in CARD_KEYS:
            raise AppearanceError(_("Unknown card."))
        for key, swatch in TOKENS.items():
            if swatch.card == reset:
                theme[SHARED if swatch.scope == SHARED else mode].pop(key, None)
        return theme
    if not isinstance(colors, dict) or not colors or len(colors) > len(TOKENS):
        raise AppearanceError(_("Send at least one color."))
    for key, value in colors.items():
        if not isinstance(key, str) or key not in TOKENS:
            raise AppearanceError(_("Unknown color."))
        scope = SHARED if TOKENS[key].scope == SHARED else mode
        if value is None:
            theme[scope].pop(key, None)
        else:
            theme[scope][key] = validate_color(key, value)
    return theme


# ---------- contrast ----------

def _channel(c: int) -> float:
    s = c / 255
    return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4


def luminance(hex_value: str) -> float:
    r, g, b = (int(hex_value[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * _channel(r) + 0.7152 * _channel(g) + 0.0722 * _channel(b)


def contrast(a: str, b: str) -> float:
    """The WCAG 2.x contrast ratio of two ``#rrggbb`` colours, rounded to two places (1.0 to 21.0)."""
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return round((hi + 0.05) / (lo + 0.05), 2)


def on_accent(primary: str) -> str:
    """The button-text colour for a Primary: whichever of the preset's two reads better on it."""
    return ON_ACCENT_LIGHT if contrast(ON_ACCENT_LIGHT, primary) >= contrast(ON_ACCENT_DARK, primary) else ON_ACCENT_DARK


def _check_colors(theme: dict, mode: str) -> dict:
    colors = resolved(theme, mode)
    colors["nav_text"] = override(theme, "body_text", mode) or NAV_TEXT_DEFAULT[mode]
    primary = override(theme, "primary", mode)
    colors["on_accent"] = on_accent(primary) if primary else ON_ACCENT_DEFAULT[mode]
    return colors


def legibility(theme: dict) -> dict:
    """Pro's seven checks per mode: ``{mode: [{label, ratio, minimum, passes}]}``."""
    result = {}
    for mode in MODES:
        colors = _check_colors(theme, mode)
        rows = []
        for label, fg, bg, minimum in LEGIBILITY_CHECKS:
            ratio = contrast(colors[fg], colors[bg])
            rows.append({"label": str(label), "ratio": ratio, "minimum": minimum, "passes": ratio >= minimum})
        result[mode] = rows
    return result


# ---------- CSS ----------

def _declarations(theme: dict, scope: str) -> list[str]:
    out = []
    for key, value in sorted(theme[scope].items()):
        out.extend(f"{token}:{value}" for token in TOKENS[key].tokens)
        if key == "primary":
            out += [f"--p-primary-hover-color:color-mix(in srgb,{value} 85%,var(--dd-text))",
                    f"--p-primary-active-color:color-mix(in srgb,{value} 72%,var(--dd-text))",
                    f"--p-primary-contrast-color:{on_accent(value)}"]
    return out


def css(theme) -> str:
    """
    The override block for ``theme``, or "" when nothing is overridden. Built from the allow-list and ``coerce``d
    values only: selectors and token names are constants, and every value matched ``#[0-9a-f]{6}``.
    """
    theme = coerce(theme)
    blocks = []
    for selector, scope in ((":root", SHARED), ("html:not(.dojo-dark)", "light"), ("html.dojo-dark", "dark")):
        if decls := _declarations(theme, scope):
            blocks.append(f"{selector}{{{';'.join(decls)}}}")
    for key, value in sorted(theme[SHARED].items()):
        blocks.extend(f"{selector}{{--dd-tag-bg:color-mix(in srgb,{value} 18%,var(--dd-panel));"
                      f"--dd-tag-fg:color-mix(in srgb,{value} 55%,var(--dd-text))}}"
                      for selector in TOKENS[key].tag_selectors)
    return "".join(blocks)
