"""Theme-token helpers for opaque-box UI tests.

The desktop theme lives in `apps/desktop/src/styles/tokens.css` and changes with the design.
Instead of hard-coding hex values, resolve the CSS custom properties through the browser and
compare them with what the page actually paints.
"""

from __future__ import annotations

import re
from typing import Any

PALETTE_SELECTORS = "html, body, main, aside, nav, header, footer, div, section"

_TOKENS_JS = """() => {
    const probe = document.createElement('div');
    probe.style.cssText = 'position:fixed;left:-9999px;top:0;width:1px;height:1px;border:1px solid transparent;';
    document.body.appendChild(probe);
    const read = (prop, token) => {
        probe.style[prop] = 'var(' + token + ')';
        return getComputedStyle(probe)[prop];
    };
    const out = {
        canvas: read('backgroundColor', '--bg-canvas'),
        surface: read('backgroundColor', '--bg-surface'),
        border: read('borderTopColor', '--border-hairline'),
    };
    probe.remove();
    return out;
}"""

_SCAN_JS = """(selectors) => {
    const bgs = new Set(), borders = new Set();
    for (const el of document.querySelectorAll(selectors)) {
        const cs = getComputedStyle(el);
        if (cs.backgroundColor) bgs.add(cs.backgroundColor);
        for (const side of ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor']) {
            if (cs[side]) borders.add(cs[side]);
        }
    }
    return { bgs: Array.from(bgs), borders: Array.from(borders) };
}"""


def read_theme_tokens(page: Any) -> dict[str, str]:
    """Resolve `--bg-canvas`, `--bg-surface` and `--border-hairline` to computed colour strings."""
    return page.evaluate(_TOKENS_JS)


def scan_palette(page: Any, selectors: str = PALETTE_SELECTORS) -> tuple[set[str], set[str]]:
    """Return the computed background and border colours painted by layout elements."""
    res = page.evaluate(_SCAN_JS, selectors)
    return set(res["bgs"]), set(res["borders"])


def _luminance(color: str) -> float:
    m = re.match(r"rgba?\(\s*(\d+(?:\.\d+)?)[ ,]+(\d+(?:\.\d+)?)[ ,]+(\d+(?:\.\d+)?)", color)
    if not m:
        raise AssertionError(f"Cannot parse CSS colour {color!r}")
    r, g, b = (float(x) / 255.0 for x in m.groups())
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def is_light_color(color: str) -> bool:
    return _luminance(color) > 0.5


def palette_renders_tokens(page: Any, *, light: bool) -> bool:
    """True when the current theme is light/dark AND the page paints its canvas and hairline tokens."""
    tokens = read_theme_tokens(page)
    if is_light_color(tokens["canvas"]) != light:
        return False
    bgs, borders = scan_palette(page)
    return tokens["canvas"] in bgs and tokens["border"] in borders


def describe_palette(page: Any) -> str:
    bgs, borders = scan_palette(page)
    return f"tokens={read_theme_tokens(page)!r} bgs={sorted(bgs)!r} borders={sorted(borders)!r}"
