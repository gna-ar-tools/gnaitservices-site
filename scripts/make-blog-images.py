#!/usr/bin/env python3
"""Build branded 1200x630 blog header images and split Open Graph cards."""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[1]
IMAGES = ROOT / "blog" / "images"
LOGO = IMAGES / "gna-logo.png"
SOURCE = ROOT / "scripts" / "blog-illustrations"

NAVY = (15, 42, 92)
BLUE = (47, 111, 214)
MUTED = (90, 102, 118)
ALT = (244, 247, 251)
LINE = (225, 231, 239)
PILL_BG = (234, 242, 253)

POSTS = [
    {
        "slug": "business-email-compromise-payment-fraud",
        "category": "Payments and email",
        "og_title": "Compromised Email & Payment Fraud",
        "chip": "top-right",
        "og_crop_bias": 0.78,
    },
    {
        "slug": "wisp-guide-tax-accounting-offices",
        "category": "Tax and accounting practices",
        "og_title": "WISP Guide for Tax Offices",
        "chip": "bottom-right",
    },
    {
        "slug": "small-business-security-review",
        "category": "The $149 review",
        "og_title": "Small Business Security Review",
        "chip": "bottom-right",
    },
]


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    name = "LiberationSans-Bold.ttf" if bold else "LiberationSans-Regular.ttf"
    path = Path("/usr/share/fonts/truetype/liberation") / name
    if not path.is_file():
        fallback = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
        path = Path("/usr/share/fonts/truetype/dejavu") / fallback
    return ImageFont.truetype(str(path), size)


def load_logo(width: int) -> Image.Image:
    logo = Image.open(LOGO).convert("RGBA")
    height = round(logo.height * (width / logo.width))
    return logo.resize((width, height), Image.Resampling.LANCZOS)


def rounded_rect(draw: ImageDraw.ImageDraw, box, radius: int, fill, outline=None, width: int = 1) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def make_header(slug: str, illustration: Path, chip: str) -> Path:
    base = Image.open(illustration).convert("RGBA")
    if base.size != (1200, 630):
        base = base.resize((1200, 630), Image.Resampling.LANCZOS)

    chip_w, chip_h, radius = 250, 96, 14
    if chip == "top-left":
        x, y = 40, 32
    elif chip == "top-right":
        x, y = 1200 - 40 - chip_w, 32
    else:
        x, y = 1200 - 40 - chip_w, 630 - 32 - chip_h

    shadow = Image.new("RGBA", base.size, (0, 0, 0, 0))
    shadow_draw = ImageDraw.Draw(shadow)
    shadow_draw.rounded_rectangle((x, y + 4, x + chip_w, y + chip_h + 4), radius=radius, fill=(15, 42, 92, 40))
    shadow = shadow.filter(ImageFilter.GaussianBlur(8))
    base = Image.alpha_composite(base, shadow)

    overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    draw.rounded_rectangle((x, y, x + chip_w, y + chip_h), radius=radius, fill=(255, 255, 255, 240), outline=LINE + (255,), width=1)
    logo = load_logo(200)
    lx = x + (chip_w - logo.width) // 2
    ly = y + (chip_h - logo.height) // 2
    overlay.alpha_composite(logo, (lx, ly))
    out = Image.alpha_composite(base, overlay).convert("RGB")

    dest = IMAGES / f"{slug}.jpg"
    out.save(dest, "JPEG", quality=86, optimize=True, progressive=True)
    return dest


def wrap_title(draw: ImageDraw.ImageDraw, text: str, face: ImageFont.FreeTypeFont, max_width: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current = ""
    for word in words:
        trial = word if not current else f"{current} {word}"
        if draw.textlength(trial, font=face) <= max_width:
            current = trial
        else:
            if current:
                lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines[:4]


def make_og(slug: str, illustration: Path, title: str, category: str, crop_bias: float = 0.5) -> Path:
    canvas = Image.new("RGB", (1200, 630), ALT)
    draw = ImageDraw.Draw(canvas)
    draw.rectangle((654, 0, 659, 629), fill=BLUE)

    logo = load_logo(230)
    canvas.paste(logo, (64, 56), logo)

    pill_font = font(20, bold=True)
    pill_text = category.upper()
    pill_w = int(draw.textlength(pill_text, font=pill_font)) + 28
    rounded_rect(draw, (64, 200, 64 + pill_w, 240), 20, PILL_BG)
    draw.text((78, 208), pill_text, font=pill_font, fill=BLUE)

    title_font = font(52, bold=True)
    lines = wrap_title(draw, title, title_font, 540)
    y = 264
    for line in lines:
        draw.text((64, y), line, font=title_font, fill=NAVY)
        y += 62

    draw.text((64, 560), "Plain-English guide  ·  gnaitservices.com", font=font(22), fill=MUTED)

    art = Image.open(illustration).convert("RGB")
    # Cover-crop the right panel, centered on the illustration's main subject.
    target_w, target_h = 540, 630
    scale = max(target_w / art.width, target_h / art.height)
    resized = art.resize((round(art.width * scale), round(art.height * scale)), Image.Resampling.LANCZOS)
    left = max(0, min(resized.width - target_w, round((resized.width - target_w) * crop_bias)))
    top = max(0, (resized.height - target_h) // 2)
    crop = resized.crop((left, top, left + target_w, top + target_h))
    canvas.paste(crop, (660, 0))

    dest = IMAGES / f"{slug}-og.jpg"
    canvas.save(dest, "JPEG", quality=86, optimize=True, progressive=True)
    return dest


def main() -> None:
    if not LOGO.is_file():
        raise SystemExit(f"missing logo {LOGO}")
    for post in POSTS:
        source = SOURCE / f"{post['slug']}.jpg"
        if not source.is_file():
            raise SystemExit(f"missing source illustration {source}")
        header = make_header(post["slug"], source, post["chip"])
        og = make_og(post["slug"], source, post["og_title"], post["category"], post.get("og_crop_bias", 0.5))
        print(f"{header.name}: {header.stat().st_size} bytes")
        print(f"{og.name}: {og.stat().st_size} bytes")


if __name__ == "__main__":
    main()
