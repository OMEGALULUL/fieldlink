"""Keeps the app readable: contrast is worked out from style.css itself."""
import re
from pathlib import Path

CSS = (Path(__file__).parent.parent / "app/static/style.css").read_text()


def themes():
    head = CSS[:CSS.index("*{box-sizing")]
    out, light = {}, {}
    for block in re.finditer(r":root([^{]*)\{([^}]*--steel[^}]*)\}", head):
        colours = dict(re.findall(r"--([\w-]+):(#[0-9a-f]{6})", block[2]))
        light = light or colours
        out[f"{block[1] or 'light'} #{len(out)}"] = {**light, **colours}
    return out


def contrast(a, b):
    def lum(h):
        v = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        v = [x / 12.92 if x <= .03928 else ((x + .055) / 1.055) ** 2.4 for x in v]
        return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + .05) / (lo + .05)


def test_contrast():
    found = themes()
    assert len(found) == 6
    for name, t in found.items():
        for text in ("ink", "soft", "act", "good", "fair", "bad"):
            for surface in ("steel", "sheet", "tint"):
                assert contrast(t[text], t[surface]) >= 7, (name, text, surface, round(contrast(t[text], t[surface]), 2))
        assert contrast(t["act-ink"], t["act"]) >= 7 and contrast(t["mast-soft"], t["mast"]) >= 7 and contrast("#111111", t["hazard"]) >= 7, name
        assert min(contrast(t["edge"], t["steel"]), contrast(t["edge"], t["sheet"])) >= 3, name


def test_text_follows_the_phones_size():
    sizes = re.findall(r"font(?:-size)?:[^;}]*?(\d+(?:\.\d+)?)(px|rem)\b", CSS)
    assert sizes and all(unit == "rem" for _, unit in sizes)
    assert min(float(n) for n, _ in sizes) >= 1  # nothing under 16px
