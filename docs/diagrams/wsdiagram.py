"""The style of WeiStack's diagrams: boxes, icons, arrows and text, as SVG.

Text becomes outlines, so a diagram looks the same on every device; the
words stay in <title> and <desc>. See README.md."""
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from xml.sax.saxutils import escape
import os

HERE = os.path.dirname(os.path.abspath(__file__))
INK = "#111418"
BLUE, DEEP, PANEL = "#e6f1fd", "#cbe3fd", "#e4f0fe"
SKY = "#f4f9ff"
CREAM, LILAC, YELLOW, GREEN, GREY, WHITE = "#fef5e7", "#ebe3f8", "#fdf0c4", "#e6f4dc", "#f1f2f4", "#ffffff"


class Font:
    def __init__(self, name, prefix):
        f = TTFont(os.path.join(HERE, name))
        self.g, self.cmap, self.upm = f.getGlyphSet(), f.getBestCmap(), f["head"].unitsPerEm
        self.prefix, self.used = prefix, {}

    def draw(self, s, x, y, size, color=INK):
        """One <use> for each letter; every letter's outline is defined once."""
        out, at = [], 0
        for c in s:
            n = self.cmap[ord(c)]
            if c != " ":
                if n not in self.used:
                    p = SVGPathPen(self.g)
                    self.g[n].draw(p)
                    self.used[n] = p.getCommands()
                out.append(f'<use href="#{self.prefix}{n}" x="{at}"/>')
            at += self.g[n].width
        k = size / self.upm
        return f'<g transform="translate({x:.1f} {y:.1f}) scale({k:.4f} -{k:.4f})" fill="{color}">{"".join(out)}</g>'

    def defs(self):
        return "".join(f'<path id="{self.prefix}{n}" d="{d}"/>' for n, d in sorted(self.used.items()))

    def width(self, s, size):
        return sum(self.g[self.cmap[ord(c)]].width for c in s) * size / self.upm


FONTS = {False: Font("JetBrainsMono-Regular.ttf", "r-"), True: Font("JetBrainsMono-Bold.ttf", "b-")}


class Diagram:
    def __init__(self, w, h, title, desc):
        self.w, self.h, self.title, self.desc, self.o = w, h, title, desc, []
        for f in FONTS.values():
            f.used = {}

    def add(self, s):
        self.o.append(s)

    def box(self, x, y, w, h, fill=WHITE, r=14, sw=2.4, stroke=INK, dash=False):
        self.add(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"' + (' stroke-dasharray="9 7"' if dash else "") + "/>")

    def text(self, x, y, s, size=20, bold=False, anchor="start", room=None, color=INK):
        f = FONTS[bold]
        w = f.width(s, size)
        if room and w > room:
            raise SystemExit(f"{s!r} is {w:.0f} wide, room {room}")
        x -= {"start": 0, "middle": w / 2, "end": w}[anchor]
        self.add(f.draw(s, x, y, size, color))

    def card(self, x, y, w, h, fill, icon, lines, size=20, bold_first=False, tx=88):
        self.box(x, y, w, h, fill)
        tall = 98 if icon == "servers" else 58
        self.icon(icon, x + tx / 2 + 4, y + h / 2, min(1, (h - 14) / tall))
        lh = size * 1.4
        y0 = y + h / 2 - lh * (len(lines) - 1) / 2 + size * 0.36
        for i, s in enumerate(lines):
            self.text(x + tx, y0 + i * lh, s, size, bold_first and i == 0, room=w - tx - 12)

    def lines(self, x, y, lines, size=18, anchor="start", bold_first=False, room=None):
        for i, s in enumerate(lines):
            self.text(x, y + i * size * 1.4, s, size, bold_first and i == 0, anchor, room)

    def panel(self, x, y, w, h, title, fill=WHITE, size=20, right=False, dash=False, tab=GREY):
        """A frame with its title on the top edge."""
        self.box(x, y, w, h, fill, r=20, dash=dash)
        tw = FONTS[False].width(title, size) + 36
        self.label(x + w - 26 - tw if right else x + 26, y - 21, tw, 42, title, size, tab)

    def cloud(self, x, y, w, h, title="Huawei Cloud, emulated by WeiStack"):
        """The cloud's outer border. Global services go directly inside it."""
        self.panel(x, y, w, h, title, SKY, tab=DEEP)

    def region(self, x, y, w, h, name, right=False, size=20):
        """A region, dashed, inside the cloud. What belongs to one region but
        to no VPC goes directly inside it."""
        self.panel(x, y, w, h, "region " + name, WHITE, size, dash=True, right=right)

    def save(self, name):
        with open(os.path.join(HERE, name), "w", encoding="utf-8") as f:
            f.write(self.svg())

    def label(self, x, y, w, h, s, size=28, fill=GREY, bold=False):
        self.box(x, y, w, h, fill, r=10)
        self.text(x + w / 2, y + h / 2 + size * 0.36, s, size, bold, "middle", room=w - 12)

    def line(self, pts, arrow=False, r=12, dash=False):
        d = f"M{pts[0][0]} {pts[0][1]}"
        for i in range(1, len(pts) - 1):
            (ax, ay), (bx, by), (cx, cy) = pts[i - 1], pts[i], pts[i + 1]
            s = lambda a, b: (a > b) - (a < b)
            d += f"L{bx + s(ax, bx) * r} {by + s(ay, by) * r}Q{bx} {by} {bx + s(cx, bx) * r} {by + s(cy, by) * r}"
        (ax, ay), (bx, by) = pts[-2], pts[-1]
        ux, uy = (bx > ax) - (bx < ax), (by > ay) - (by < ay)
        ex, ey = (bx - ux * 14, by - uy * 14) if arrow else (bx, by)
        d += f"L{ex} {ey}"
        self.add(f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="2.8" stroke-linecap="round"' + (' stroke-dasharray="3 8"' if dash else "") + "/>")
        if arrow:
            px, py = -uy, ux
            self.add(f'<path d="M{bx} {by}L{bx - ux * 18 + px * 9} {by - uy * 18 + py * 9}L{bx - ux * 18 - px * 9} {by - uy * 18 - py * 9}Z" fill="{INK}"/>')

    def icon(self, name, cx, cy, k=1.0):
        self.add(f'<g transform="translate({cx} {cy}) scale({k})" fill="none" stroke="{INK}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</g>')

    def svg(self):
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" role="img" aria-labelledby="t d">'
                f'<title id="t">{escape(self.title)}</title><desc id="d">{escape(self.desc)}</desc>'
                f'<rect width="{self.w}" height="{self.h}" rx="16" fill="#fff"/>' + "<defs>" + "".join(f.defs() for f in FONTS.values()) + "</defs>\n" + "\n".join(self.o) + "</svg>\n")


ICONS = {
    "person": '<circle cx="0" cy="-12" r="10"/><path d="M-20 22v-4a14 14 0 0 1 14-14h12a14 14 0 0 1 14 14v4z"/>',
    "robot": '<rect x="-19" y="-12" width="38" height="30" rx="7"/><path d="M0-12v-8"/><circle cx="0" cy="-23" r="3"/><circle cx="-8" cy="1" r="2.6" fill="#111418"/><circle cx="8" cy="1" r="2.6" fill="#111418"/><path d="M-7 10h14M-24-1v8M24-1v8"/>',
    "operator": '<circle cx="0" cy="-17" r="9"/><path d="M-21 4a13 13 0 0 1 12-7H9A13 13 0 0 1 21 4"/><path d="M-16 21V7a3 3 0 0 1 3-3h26a3 3 0 0 1 3 3v14M-25 21h50"/>',
    "servers": ''.join(f'<rect x="-36" y="{y}" width="72" height="28" rx="7" fill="#fff"/><circle cx="-24" cy="{y+14}" r="2" fill="#111418"/><circle cx="-15" cy="{y+14}" r="2" fill="#111418"/><path d="M6 {y+14}h18"/>' for y in (-46, -14, 18)),
    "bucket": '<ellipse cx="0" cy="-18" rx="23" ry="7"/><path d="M-23-18l6 38c1 4 8 6 17 6s16-2 17-6l6-38"/>',
    "topic": '<circle cx="0" cy="-15" r="9"/><circle cx="-17" cy="15" r="9"/><circle cx="17" cy="15" r="9"/><path d="M-4.500-7L-12.500 7M4.500-7L12.500 7"/>',
    "bell": '<path d="M-19 14c5-5 5-11 5-17a14 14 0 0 1 28 0c0 6 0 12 5 17z"/><path d="M-5 20a5.500 5.500 0 0 0 10 0M0-17v-5M17-19l5-6M22-11l7-3"/>',
    "document": '<path d="M-20-28h26l14 14v42h-40z"/><path d="M6-28v14h14M-11-6h12M-11 5h22M-11 16h17"/>',
    "globe": '<circle r="24"/><ellipse rx="10" ry="24"/><path d="M-24 0h48M-21-12h42M-21 12h42"/>',
    "key": '<circle cx="-12" cy="0" r="11"/><path d="M-1 0h25v9M14 0v7"/>',
    "database": '<ellipse cx="0" cy="-17" rx="20" ry="7"/><path d="M-20-17v34c0 4 9 7 20 7s20-3 20-7v-34M-20-6c0 4 9 7 20 7s20-3 20-7M-20 6c0 4 9 7 20 7s20-3 20-7"/>',
    "server": '<rect x="-23" y="-20" width="46" height="18" rx="5"/><rect x="-23" y="3" width="46" height="18" rx="5"/><circle cx="-14" cy="-11" r="1.800" fill="#111418"/><circle cx="-14" cy="12" r="1.800" fill="#111418"/><path d="M2-11h12M2 12h12"/>',
    "balancer": '<circle cx="-16" cy="0" r="7"/><circle cx="17" cy="-16" r="6"/><circle cx="17" cy="16" r="6"/><path d="M-10-3L11-13M-10 3L11 13"/>',
    "nat": '<rect x="-23" y="-15" width="46" height="30" rx="7"/><path d="M-13 0h25M5-7l7 7-7 7"/>',
    "secret": '<rect x="-18" y="-4" width="36" height="26" rx="6"/><path d="M-11-4v-7a11 11 0 0 1 22 0v7M0 6v6"/>',
    "shield": '<path d="M0-25l21 8v14c0 13-9 21-21 27-12-6-21-14-21-27v-14z"/><path d="M-9 0l7 7 12-13"/>',
    "terminal": '<rect x="-25" y="-20" width="50" height="40" rx="7"/><path d="M-15-8l8 8-8 8M0 9h13"/>',
    "clock": '<circle r="22"/><path d="M0-13v13l9 6"/>',
}
