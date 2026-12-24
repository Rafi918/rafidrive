#!/usr/bin/env python3
"""Generate SAFE marketing screenshots for RafiDrive (demo data only).

Every pixel is drawn programmatically with Pillow: abstract gradient
tiles, invented demo labels, no real photos, no real file names, no
account data. Glassy pink / violet / cyan identity, no green.

Output: ../docs/screenshots/{01-gallery,02-upload,03-details}.png
Requires Pillow built with libraqm for correct Arabic shaping.
"""
import math
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1080, 2340
PINK = (255, 94, 138)
VIOLET = (139, 92, 246)
CYAN = (0, 194, 255)
DEEP = (24, 16, 48)
WHITE = (255, 255, 255)

FONT_CANDIDATES = [
    (Path.home() / ".local/share/fonts/Cairo-Bold.ttf",
     Path.home() / ".local/share/fonts/Cairo-Regular.ttf"),
    (Path("/usr/share/fonts/truetype/noto/NotoSansArabic-Bold.ttf"),
     Path("/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf")),
    (Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
     Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")),
]


def font(size, bold=True):
    for b, r in FONT_CANDIDATES:
        p = b if bold else r
        if p.exists():
            return ImageFont.truetype(str(p), size)
    return ImageFont.load_default()


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient(w, h, stops=(PINK, VIOLET, CYAN), dark=0.0):
    """Diagonal 3-stop gradient, built small then upscaled smooth."""
    sw, sh = 256, 256
    small = Image.new("RGB", (sw, sh))
    px = small.load()
    for y in range(sh):
        for x in range(sw):
            t = (x + y) / (2 * sw)
            c = lerp(stops[0], stops[1], t * 2) if t < 0.5 \
                else lerp(stops[1], stops[2], (t - 0.5) * 2)
            if dark:
                c = lerp(c, DEEP, dark)
            px[x, y] = c
    return small.resize((w, h), Image.BICUBIC)


def glow(img, cx, cy, r, color, alpha=110):
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(layer).ellipse([cx - r, cy - r, cx + r, cy + r],
                                  fill=color + (alpha,))
    img.alpha_composite(layer.filter(ImageFilter.GaussianBlur(r // 2)))


def glass(img, box, radius=36, fill=(255, 255, 255, 34),
          outline=(255, 255, 255, 90), width=2):
    """Translucent panel: must composite, Pillow RGBA draw replaces alpha."""
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    ImageDraw.Draw(layer).rounded_rectangle(box, radius, fill=fill,
                                            outline=outline, width=width)
    img.alpha_composite(layer)


def text(draw, xy, s, size, bold=True, fill=WHITE + (255,), anchor="mm"):
    rtl = any("\u0600" <= ch <= "\u06ff" for ch in s)
    draw.text(xy, s, font=font(size, bold), fill=fill, anchor=anchor,
              direction="rtl" if rtl else "ltr",
              language="ar" if rtl else "en")


def abstract_tile(w, h, seed):
    """Invented 'photo': gradient sky + sun + mountains/waves. No real image."""
    rng = random.Random(seed)
    palettes = [((255, 94, 138), (139, 92, 246), (0, 194, 255)),
                ((255, 140, 66), (255, 94, 138), (139, 92, 246)),
                ((0, 194, 255), (59, 130, 246), (139, 92, 246)),
                ((168, 85, 247), (255, 94, 138), (255, 180, 84)),
                ((34, 211, 238), (139, 92, 246), (255, 94, 138))]
    tile = gradient(w, h, palettes[seed % len(palettes)]).convert("RGBA")
    d = ImageDraw.Draw(tile, "RGBA")
    sx, sy, sr = rng.randint(w // 4, 3 * w // 4), rng.randint(h // 5, h // 2), \
        rng.randint(w // 9, w // 6)
    glow(tile, sx, sy, sr * 2, (255, 220, 160), 90)
    d.ellipse([sx - sr, sy - sr, sx + sr, sy + sr], fill=(255, 240, 200, 235))
    for i in range(3):  # mountain ridges, darkest last
        base = h * (0.55 + 0.15 * i)
        pts = [(0, h)]
        for x in range(0, w + 1, max(1, w // 5)):
            pts.append((x, base - rng.randint(0, h // 5)))
        pts.append((w, h))
        d.polygon(pts, fill=lerp(VIOLET, DEEP, 0.25 + 0.25 * i) + (150 + 35 * i,))
    for _ in range(14):  # sparkle stars
        x, y, r = rng.randint(0, w), rng.randint(0, h // 2), rng.randint(2, 5)
        d.ellipse([x - r, y - r, x + r, y + r], fill=(255, 255, 255, 200))
    return tile


def paste_rounded(base, tile, box, radius=28):
    mask = Image.new("L", tile.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, tile.width - 1, tile.height - 1],
                                           radius, fill=255)
    base.paste(tile, (box[0], box[1]), mask)


def phone(canvas, screen_draw):
    """Draw iPhone frame; screen_draw(img, box) fills the screen area."""
    pw, ph = 800, 1640
    x0, y0 = (W - pw) // 2, 560
    x1, y1 = x0 + pw, y0 + ph
    shadow = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle([x0, y0 + 26, x1, y1 + 26], 120,
                                             fill=(0, 0, 0, 150))
    canvas.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(40)))
    d = ImageDraw.Draw(canvas, "RGBA")
    d.rounded_rectangle([x0, y0, x1, y1], 120, fill=(12, 12, 18, 255),
                        outline=(255, 255, 255, 160), width=3)
    d.rounded_rectangle([x0 - 5, y0 + 330, x0, y0 + 440], 4, fill=(60, 60, 75, 255))
    d.rounded_rectangle([x1, y0 + 300, x1 + 5, y0 + 470], 4, fill=(60, 60, 75, 255))
    box = (x0 + 22, y0 + 22, x1 - 22, y1 - 22)
    screen = gradient(box[2] - box[0], box[3] - box[1], dark=0.62).convert("RGBA")
    glow(screen, 120, 180, 320, PINK, 80)
    glow(screen, screen.width - 80, 520, 340, CYAN, 70)
    glow(screen, screen.width // 2, screen.height - 160, 380, VIOLET, 80)
    screen_draw(screen)
    sd = ImageDraw.Draw(screen, "RGBA")
    text(sd, (86, 58), "9:41", 40, fill=WHITE + (240,))
    sd.rounded_rectangle([screen.width // 2 - 105, 34,
                          screen.width // 2 + 105, 84], 25, fill=(0, 0, 0, 255))
    for i in range(4):  # signal bars
        sd.rounded_rectangle([screen.width - 168 + i * 18, 66 - i * 9,
                              screen.width - 158 + i * 18, 72], 3,
                             fill=WHITE + (230,))
    sd.rounded_rectangle([screen.width - 82, 46, screen.width - 34, 70], 7,
                         outline=WHITE + (200,), width=3)
    sd.rounded_rectangle([screen.width - 78, 50, screen.width - 46, 66], 4,
                         fill=WHITE + (230,))
    sd.rounded_rectangle([screen.width // 2 - 90, screen.height - 34,
                          screen.width // 2 + 90, screen.height - 24], 5,
                         fill=WHITE + (200,))
    paste_rounded(canvas, screen, box, radius=100)


def tab_bar(screen, active=0):
    d = ImageDraw.Draw(screen, "RGBA")
    w, h = screen.size
    glass(screen, [36, h - 196, w - 36, h - 64], 48,
          fill=(255, 255, 255, 30), outline=(255, 255, 255, 80))
    labels = ["المعرض", "الرفع", "الألبومات", "الإعدادات"]
    for i, label in enumerate(labels):
        cx = int(w * (0.85 - 0.2333 * i))  # RTL order, inset from corners
        col = WHITE + (255,) if i == active else (255, 255, 255, 150)
        if i == 1:  # prominent upload button
            d.ellipse([cx - 52, h - 238, cx + 52, h - 134], fill=PINK + (255,))
            d.polygon([(cx, h - 216), (cx - 26, h - 176), (cx - 10, h - 176),
                       (cx - 10, h - 152), (cx + 10, h - 152),
                       (cx + 10, h - 176), (cx + 26, h - 176)], fill=WHITE + (255,))
        elif i == 0:
            for r in range(2):
                for c in range(2):
                    d.rounded_rectangle([cx - 30 + c * 34, h - 176 + r * 34,
                                         cx - 4 + c * 34, h - 150 + r * 34], 7,
                                        fill=col)
        elif i == 2:
            d.rounded_rectangle([cx - 34, h - 168, cx + 34, h - 116], 10,
                                outline=col, width=6)
            d.rounded_rectangle([cx - 34, h - 180, cx + 2, h - 156], 8, fill=col)
        else:
            for k in range(3):
                d.ellipse([cx - 30 + k * 24, h - 152, cx - 14 + k * 24, h - 136],
                          fill=col)
        text(d, (cx, h - 92), label, 26, bold=(i == active), fill=col)


def header(screen, title, sub):
    d = ImageDraw.Draw(screen, "RGBA")
    w = screen.width
    text(d, (w - 48, 168), title, 64, anchor="rm")
    text(d, (w - 48, 226), sub, 34, bold=False, fill=(255, 255, 255, 190),
         anchor="rm")
    d.ellipse([48, 126, 132, 210], fill=(88, 66, 130, 255),
              outline=(255, 255, 255, 110), width=2)
    # mini vault mark: ring + arrow
    d.ellipse([68, 146, 112, 190], outline=WHITE + (255,), width=6)
    d.polygon([(90, 156), (76, 176), (84, 176), (84, 186), (96, 186),
               (96, 176), (104, 176)], fill=WHITE + (255,))


def screen_gallery(screen):
    d = ImageDraw.Draw(screen, "RGBA")
    w = screen.width
    header(screen, "RafiDrive", "المعرض • مشفّر AES-256")
    glass(screen, [40, 272, w - 40, 352], 40)
    text(d, (w - 76, 312), "بحث في ملفاتك…", 36, bold=False,
         fill=(255, 255, 255, 180), anchor="rm")
    d.ellipse([64, 296, 96, 328], outline=(255, 255, 255, 200), width=5)
    d.line([90, 322, 108, 340], fill=(255, 255, 255, 200), width=6)
    chips = ["الكل", "صور", "فيديو", "ألبومات"]
    x = w - 40
    for i, chip in enumerate(chips):
        cw = 150 if i else 120
        glass(screen, [x - cw, 382, x, 452], 35,
              fill=PINK + (235,) if i == 0 else (255, 255, 255, 30))
        text(d, (x - cw // 2, 417), chip, 34)
        x -= cw + 20
    gap, cols = 14, 3
    tw = (w - 80 - gap * (cols - 1)) // cols
    y = 492
    for row in range(4):
        for col in range(cols):
            seed = row * cols + col + 1
            tx = 40 + col * (tw + gap)
            paste_rounded(screen, abstract_tile(tw, 205, seed), (tx, y), 24)
            if seed % 4 == 0:  # video badge
                d.ellipse([tx + tw // 2 - 30, y + 72,
                           tx + tw // 2 + 30, y + 132],
                          fill=(0, 0, 0, 110))
                d.polygon([(tx + tw // 2 - 10, y + 86),
                           (tx + tw // 2 - 10, y + 118),
                           (tx + tw // 2 + 18, y + 102)], fill=WHITE + (255,))
        y += 205 + gap
    tab_bar(screen, active=0)


def progress_ring(d, cx, cy, r, frac, width=26):
    d.arc([cx - r, cy - r, cx + r, cy + r], 0, 360, fill=(84, 70, 128, 255),
          width=width)
    d.arc([cx - r, cy - r, cx + r, cy + r], -90, -90 + 360 * frac,
          fill=CYAN + (255,), width=width)


def screen_upload(screen):
    d = ImageDraw.Draw(screen, "RGBA")
    w = screen.width
    header(screen, "الرفع", "بالخلفية • يستأنف وحده")
    glass(screen, [40, 280, w - 40, 706], 48)
    progress_ring(d, w // 2, 462, 138, 0.72)
    d.polygon([(w // 2, 384), (w // 2 - 54, 466), (w // 2 - 20, 466),
               (w // 2 - 20, 546), (w // 2 + 20, 546), (w // 2 + 20, 466),
               (w // 2 + 54, 466)], fill=WHITE + (255,))
    text(d, (w // 2, 648), "72%", 54)
    rows = [("صورة تجريبية ١", "4.2 MB", 1.0, "موثّق"),
            ("فيديو تجريبي", "86 MB", 0.72, "يرفع…"),
            ("صورة تجريبية ٢", "3.8 MB", 0.35, "بالانتظار")]
    y = 736
    for i, (name, size, frac, state) in enumerate(rows):
        glass(screen, [40, y, w - 40, y + 152], 40)
        paste_rounded(screen, abstract_tile(104, 104, 21 + i), (w - 160, y + 24), 24)
        text(d, (w - 204, y + 52), name, 38, anchor="rm")
        text(d, (w - 204, y + 102), size, 30, bold=False,
             fill=(255, 255, 255, 180), anchor="rm")
        text(d, (76, y + 52), state, 32,
             fill=(140, 240, 255, 255) if frac == 1 else WHITE + (230,),
             anchor="lm")
        d.rounded_rectangle([76, y + 122, w - 204, y + 140], 9,
                            fill=(84, 70, 128, 255))
        d.rounded_rectangle([76, y + 122, 76 + int((w - 280) * frac), y + 140], 9,
                            fill=lerp(PINK, CYAN, frac) + (255,))
        y += 172
    d.rounded_rectangle([40, y + 2, w - 40, y + 98], 48, fill=PINK + (255,))
    text(d, (w // 2, y + 50), "رفع جديد  +", 42)
    tab_bar(screen, active=1)


def screen_details(screen):
    d = ImageDraw.Draw(screen, "RGBA")
    w = screen.width
    paste_rounded(screen, abstract_tile(w - 80, 640, 7), (40, 130), 44)
    d.ellipse([64, 156, 140, 232], fill=(0, 0, 0, 90))
    text(d, (102, 194), "›", 56)
    glass(screen, [w - 252, 156, w - 64, 232], 38, fill=(0, 0, 0, 90))
    text(d, (w - 158, 194), "AES-256", 32)
    text(d, (w - 48, 842), "صورة تجريبية", 54, anchor="rm")
    text(d, (w - 48, 904), "Demo photo • 4.2 MB", 34, bold=False,
         fill=(255, 255, 255, 190), anchor="rm")
    rows = [("الحالة", "موثّق بعد الرفع"), ("التشفير", "AES-256-GCM"),
            ("الإصدارات", "٢ محفوظة"), ("المجلد", "تجريبي")]
    y = 956
    for k, v in rows:
        glass(screen, [40, y, w - 40, y + 92], 34)
        text(d, (w - 76, y + 46), k, 36, anchor="rm",
             fill=(255, 255, 255, 200))
        text(d, (76, y + 46), v, 36, anchor="lm")
        y += 110
    actions = [("تنزيل", PINK), ("مشاركة", None), ("حذف", None)]
    bw = (w - 80 - 32) // 3
    for i, (label, fill) in enumerate(actions):
        x = w - 40 - (i + 1) * bw - i * 16
        if fill:
            d.rounded_rectangle([x, y + 14, x + bw, y + 126], 56, fill=fill + (255,))
        else:
            glass(screen, [x, y + 14, x + bw, y + 126], 56)
        text(d, (x + bw // 2, y + 70), label, 38)


SCREENS = [
    ("01-gallery.png", "معرضك كله، مشفّر", "Your whole gallery, encrypted", screen_gallery),
    ("02-upload.png", "يرفع بالخلفية ويتحقق", "Background upload, verified", screen_upload),
    ("03-details.png", "كل ملف موثّق ومحمي", "Every file verified & protected", screen_details),
]


def marketing(title_ar, title_en, screen_draw):
    canvas = gradient(W, H, dark=0.30).convert("RGBA")
    glow(canvas, 140, 260, 420, PINK, 100)
    glow(canvas, W - 120, 700, 460, CYAN, 85)
    glow(canvas, W // 2, H - 200, 520, VIOLET, 90)
    d = ImageDraw.Draw(canvas, "RGBA")
    text(d, (W // 2, 190), "RafiDrive", 92)
    text(d, (W // 2, 322), title_ar, 76)
    text(d, (W // 2, 412), title_en, 42, bold=False, fill=(255, 255, 255, 215))
    phone(canvas, screen_draw)
    text(d, (W // 2, H - 62), "بيانات تجريبية مرسومة برمجياً • Demo data, drawn in code",
         32, bold=False, fill=(255, 255, 255, 205))
    return canvas.convert("RGB")


def main():
    out = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
    out.mkdir(parents=True, exist_ok=True)
    for name, ar, en, draw_fn in SCREENS:
        path = out / name
        marketing(ar, en, draw_fn).save(path, optimize=True)
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
