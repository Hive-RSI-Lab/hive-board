"""Draws the app icon (1024 px, no alpha): a honey hexagon with a pen stroke across a white sheet. python3 tools/icon.py"""
import math, os, sys
from PIL import Image, ImageDraw, ImageFilter

S = 1024
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "HiveBoard", "Assets.xcassets", "AppIcon.appiconset", "icon-1024.png")
im = Image.new("RGB", (S, S), (24, 26, 33))
d = ImageDraw.Draw(im)
# soft vertical gradient
for y in range(S):
    t = y / S
    d.line([(0, y), (S, y)], fill=(int(30 + 10 * t), int(32 + 8 * t), int(42 + 6 * t)))
# hexagon (honey)
cx, cy, r = S / 2, S / 2, 400
hexp = [(cx + r * math.cos(math.radians(60 * i - 90)), cy + r * math.sin(math.radians(60 * i - 90))) for i in range(6)]
d.polygon(hexp, fill=(246, 184, 52))
r2 = 330
inner = [(cx + r2 * math.cos(math.radians(60 * i - 90)), cy + r2 * math.sin(math.radians(60 * i - 90))) for i in range(6)]
d.polygon(inner, fill=(252, 250, 244))
# a hand-drawn stroke: a smooth wave in ink, drawn big and downsampled for smooth edges
big = Image.new("L", (S * 4, S * 4), 0)
bd = ImageDraw.Draw(big)
pts = []
for i in range(0, 1201):
    t = i / 1200
    x = 300 + 424 * t
    y = 540 - 95 * math.sin(t * 2.2 * math.pi) * (1 - 0.35 * t) - 40 * t
    pts.append((x * 4, y * 4))
for k, p in enumerate(pts):   # stamped round nib, a little thinner at the ends like a Pencil stroke
    w = (16 + 10 * math.sin(math.pi * k / (len(pts) - 1))) * 4
    bd.ellipse([p[0] - w, p[1] - w, p[0] + w, p[1] + w], fill=255)
mask = big.resize((S, S), Image.LANCZOS)
ink = Image.new("RGB", (S, S), (34, 52, 110))
im.paste(ink, (0, 0), mask)
im.save(out, "PNG")
print(out)
