#!/usr/bin/env python3
"""Hogg Legal branding renderer. Deep navy + gold, column-and-scales mark.
Copyright (c) 2027 Matthew Hogg. All rights reserved."""
from PIL import Image, ImageDraw, ImageFont
import os

OUT = os.path.dirname(os.path.abspath(__file__))
NAVY = (13, 24, 41)        # #0d1829
NAVY2 = (20, 36, 59)       # #14243b
GOLD = (201, 162, 39)      # #c9a227
GOLD_LT = (226, 196, 106)
CREAM = (244, 241, 234)
MUTED = (176, 186, 200)
SERIF_B = "/usr/share/fonts/truetype/noto/NotoSerif-Bold.ttf"
SERIF = "/usr/share/fonts/truetype/noto/NotoSerif-Regular.ttf"
SANS = "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"
SANS_B = "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf"


def draw_mark(d, cx, cy, s):
    """Column-and-scales mark centred at (cx,cy), half-width s."""
    # pediment
    d.polygon([(cx - s, cy - 0.92 * s), (cx + s, cy - 0.92 * s),
               (cx, cy - 1.42 * s)], fill=GOLD)
    d.ellipse([cx - 0.09 * s, cy - 1.22 * s, cx + 0.09 * s, cy - 1.04 * s], fill=NAVY)
    # entablature
    d.rectangle([cx - s, cy - 0.86 * s, cx + s, cy - 0.72 * s], fill=CREAM)
    # side columns
    for dx in (-0.78 * s, 0.78 * s):
        d.rectangle([cx + dx - 0.11 * s, cy - 0.62 * s,
                     cx + dx + 0.11 * s, cy + 0.72 * s], fill=CREAM)
        d.rectangle([cx + dx - 0.17 * s, cy - 0.62 * s,
                     cx + dx + 0.17 * s, cy - 0.48 * s], fill=GOLD)
        d.rectangle([cx + dx - 0.17 * s, cy + 0.58 * s,
                     cx + dx + 0.17 * s, cy + 0.72 * s], fill=GOLD)
    # centre pillar of the scales
    d.rectangle([cx - 0.055 * s, cy - 0.62 * s, cx + 0.055 * s, cy + 0.72 * s], fill=GOLD)
    d.ellipse([cx - 0.13 * s, cy - 0.75 * s, cx + 0.13 * s, cy - 0.49 * s], fill=GOLD)
    # balance beam
    beam_y = cy - 0.38 * s
    d.line([cx - 0.52 * s, beam_y, cx + 0.52 * s, beam_y], fill=GOLD, width=max(3, int(0.05 * s)))
    # pans
    for dx in (-0.52 * s, 0.52 * s):
        px = cx + dx
        py = cy + 0.06 * s
        for ox in (-0.24 * s, 0.24 * s):
            d.line([px, beam_y, px + ox, py], fill=GOLD_LT, width=max(2, int(0.028 * s)))
        d.pieslice([px - 0.30 * s, py - 0.30 * s, px + 0.30 * s, py + 0.30 * s],
                   start=0, end=180, fill=GOLD)
    # base steps
    d.rectangle([cx - s, cy + 0.82 * s, cx + s, cy + 0.96 * s], fill=CREAM)
    d.rectangle([cx - 1.12 * s, cy + 1.04 * s, cx + 1.12 * s, cy + 1.16 * s], fill=GOLD)


def tracked(d, cx, y, text, font, fill, tracking=0):
    widths = [d.textlength(ch, font=font) for ch in text]
    total = sum(widths) + tracking * (len(text) - 1)
    x = cx - total / 2
    for ch, w in zip(text, widths):
        d.text((x, y), ch, font=font, fill=fill)
        x += w + tracking
    return total


def logo(size=1024):
    img = Image.new("RGB", (size, size), NAVY)
    d = ImageDraw.Draw(img)
    # gold keyline frame
    m = int(size * 0.045)
    d.rectangle([m, m, size - m, size - m], outline=GOLD, width=max(3, size // 256))
    draw_mark(d, size / 2, size * 0.40, size * 0.21)
    f = ImageFont.truetype(SERIF_B, int(size * 0.105))
    tracked(d, size / 2, size * 0.735, "HOGG LEGAL", f, CREAM, tracking=int(size * 0.018))
    # rule with diamond
    y = size * 0.875
    d.line([size * 0.30, y, size * 0.46, y], fill=GOLD, width=max(2, size // 340))
    d.line([size * 0.54, y, size * 0.70, y], fill=GOLD, width=max(2, size // 340))
    r = size * 0.016
    d.polygon([(size/2, y - r), (size/2 + r, y), (size/2, y + r), (size/2 - r, y)], fill=GOLD)
    f2 = ImageFont.truetype(SANS, int(size * 0.034))
    tracked(d, size / 2, size * 0.905, "LAW-FIRM PRACTICE SOFTWARE", f2, MUTED,
            tracking=int(size * 0.012))
    return img


def banner(w=1280, h=640):
    img = Image.new("RGB", (w, h), NAVY)
    d = ImageDraw.Draw(img)
    # subtle right panel
    d.rectangle([w * 0.62, 0, w, h], fill=NAVY2)
    d.line([w * 0.62, 0, w * 0.62, h], fill=GOLD, width=3)
    draw_mark(d, w * 0.81, h * 0.46, h * 0.24)
    f = ImageFont.truetype(SERIF_B, 92)
    tracked(d, w * 0.31, h * 0.13, "HOGG LEGAL", f, CREAM, tracking=10)
    d.line([w * 0.07, h * 0.335, w * 0.55, h * 0.335], fill=GOLD, width=3)
    lines = [
        ("Email at the centre of the practice.", SANS_B, 37, GOLD_LT),
        ("Per-case access grants and ethical walls,", SANS, 33, CREAM),
        ("deny by default. Whole-team logins.", SANS, 33, CREAM),
        ("AI assistant, approval-gated, audit-logged.", SANS, 33, CREAM),
        ("macOS and Windows · One Rust binary · No cloud", SANS, 30, MUTED),
    ]
    y = h * 0.40
    for text, path, px, fill in lines:
        d.text((w * 0.07, y), text, font=ImageFont.truetype(path, px), fill=fill)
        y += px + 22
    return img


def social(size=1080):
    img = Image.new("RGB", (size, size), NAVY)
    d = ImageDraw.Draw(img)
    m = int(size * 0.04)
    d.rectangle([m, m, size - m, size - m], outline=GOLD, width=4)
    draw_mark(d, size / 2, size * 0.34, size * 0.20)
    f = ImageFont.truetype(SERIF_B, int(size * 0.10))
    tracked(d, size / 2, size * 0.64, "HOGG LEGAL", f, CREAM, tracking=int(size * 0.016))
    f2 = ImageFont.truetype(SANS, int(size * 0.038))
    for i, t in enumerate(["Email-centred law-firm software.",
                            "Ethical walls. Deny by default.",
                            "Beta testing open to law firms."]):
        tracked(d, size / 2, size * (0.78 + 0.062 * i), t, f2,
                GOLD_LT if i == 2 else MUTED, tracking=2)
    return img


if __name__ == "__main__":
    lg = logo(1024)
    lg.save(os.path.join(OUT, "hogg-legal-logo.png"))
    lg.resize((512, 512), Image.LANCZOS).save(os.path.join(OUT, "hogg-legal-logo-512.png"))
    lg.resize((256, 256), Image.LANCZOS).save(os.path.join(OUT, "hogg-legal-logo-256.png"))
    banner().save(os.path.join(OUT, "hogg-legal-banner.png"))
    social().save(os.path.join(OUT, "hogg-legal-social-square.png"))
    print("branding rendered")
