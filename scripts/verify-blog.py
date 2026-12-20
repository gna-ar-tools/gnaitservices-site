#!/usr/bin/env python3
"""Verify the /blog section: word counts, JSON-LD, links, sitemap, and copy rules."""
from __future__ import annotations

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
HOST = "https://www.gnaitservices.com"
ARTICLES = [
    "business-email-compromise-payment-fraud",
    "wisp-guide-tax-accounting-offices",
    "small-business-security-review",
]
BIO = "20+ years in business technology and IT management, including information security."
LOCATION = "Based in Staten Island, NY. Serving small businesses nationwide, all remote."


class TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style"} and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def text_of(html: str) -> str:
    parser = TextExtractor()
    parser.feed(html)
    return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()


def extract_article_body(html: str) -> str:
    match = re.search(r'<div class="article-body">(.*?)</div>\s*<aside class="author-bio"', html, re.S)
    if not match:
        raise SystemExit("article-body not found")
    return match.group(1)


def json_ld_blocks(html: str) -> list[dict]:
    blocks = re.findall(
        r'<script type="application/ld\+json">(.*?)</script>', html, re.S
    )
    parsed = []
    for block in blocks:
        parsed.append(json.loads(block))
    return parsed


def fail(errors: list[str], message: str) -> None:
    errors.append(message)


def check_page_meta(html: str, path: str, errors: list[str]) -> None:
    if not re.search(r"<title>[^<]+</title>", html):
        fail(errors, f"{path}: missing title")
    if not re.search(r'<meta name="description" content="[^"]+"', html):
        fail(errors, f"{path}: missing meta description")
    canon = f'{HOST}{path}' if path != "/" else f"{HOST}/"
    if f'<link rel="canonical" href="{canon}">' not in html:
        fail(errors, f"{path}: canonical mismatch, expected {canon}")
    for prop in ["og:type", "og:title", "og:description", "og:url", "og:site_name", "og:image"]:
        if f'property="{prop}"' not in html:
            fail(errors, f"{path}: missing {prop}")
    for name in ["twitter:card", "twitter:title", "twitter:description", "twitter:image"]:
        if f'name="{name}"' not in html:
            fail(errors, f"{path}: missing {name}")
    if 'href="/blog"' not in html:
        fail(errors, f"{path}: missing Blog nav/footer link")


def check_forbidden(html: str, path: str, errors: list[str], article: bool) -> None:
    text = text_of(html)
    lowered = text.lower()
    if "newly mandated" in lowered:
        fail(errors, f"{path}: newly mandated WISP claim")
    if "eliminate risk" in lowered:
        fail(errors, f"{path}: eliminate risks wording")
    if re.search(r"\b(fbi|ic3)\b", lowered) and article:
        # ic3.gov reporting link is allowed on the BEC article as a practical next step
        if "ic3.gov" not in html.lower() or re.search(r"\$[0-9]", text):
            if re.search(r"\$[0-9].*(billion|million)|billion.*loss", lowered):
                fail(errors, f"{path}: cybercrime loss statistics")
    if re.search(r"\d+\s*% of small businesses", lowered):
        fail(errors, f"{path}: invented small-business statistic")
    if re.search(r"googletagmanager|google-analytics|gtag\(|facebook\.net|fbq\(|meta pixel", html, re.I):
        fail(errors, f"{path}: third-party tracking found")
    if article:
        # Bare BEC: BEC not immediately preceded by the spelled-out phrase.
        for match in re.finditer(r"\bBEC\b", text):
            start = max(0, match.start() - 40)
            window = text[start:match.end() + 1]
            if "business email compromise (bec)" not in window.lower():
                fail(errors, f"{path}: bare BEC usage near: {window!r}")
        if BIO not in html:
            fail(errors, f"{path}: missing approved bio")
        if LOCATION not in html:
            fail(errors, f"{path}: missing approved location line")
        if "By Vito Russo" not in html:
            fail(errors, f"{path}: missing byline")
        if 'data-ftc-disclosure="false"' not in html:
            fail(errors, f"{path}: FTC flag is not defaulted off")
        if re.search(r'class="affiliate-link"', html):
            fail(errors, f"{path}: unexpected affiliate link on a launch article")
        # Reviews must not be called a scan or a test.
        if re.search(r"\b(scan|scanner|scanned)\b", lowered):
            fail(errors, f"{path}: scan wording")
        if re.search(r"\b(security review|our reviews?).{0,40}\b(scan|test)\b", lowered):
            fail(errors, f"{path}: review called a scan or test")
        if re.search(r"\b(scan|test) of (your|the) ", lowered):
            fail(errors, f"{path}: review described as scan/test")


def jpeg_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    if data[:2] != b"\xff\xd8":
        raise ValueError(f"{path} is not a JPEG")
    i = 2
    while i < len(data) - 8:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
            height = int.from_bytes(data[i + 5 : i + 7], "big")
            width = int.from_bytes(data[i + 7 : i + 9], "big")
            return width, height
        if marker in {0xD8, 0xD9, 0x01} or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        seglen = int.from_bytes(data[i + 2 : i + 4], "big")
        i += 2 + seglen
    raise ValueError(f"{path}: JPEG size not found")


def img_tags(html: str) -> list[dict[str, str]]:
    tags = []
    for raw in re.findall(r"<img\b[^>]*>", html, re.I):
        attrs = dict(re.findall(r'([a-zA-Z0-9:_-]+)="([^"]*)"', raw))
        tags.append(attrs)
    return tags


def check_article_images(index_html: str, errors: list[str]) -> None:
    if 'property="og:image" content="https://www.gnaitservices.com/og-image.png"' not in index_html:
        fail(errors, "/blog: index og:image should stay the site default")
    if 'name="twitter:image" content="https://www.gnaitservices.com/og-image.png"' not in index_html:
        fail(errors, "/blog: index twitter:image should stay the site default")

    for slug in ARTICLES:
        rel = f"/blog/images/{slug}.jpg"
        og_rel = f"/blog/images/{slug}-og.jpg"
        abs_url = f"{HOST}{og_rel}"
        for check_rel in (rel, og_rel):
            image_path = ROOT / check_rel.lstrip("/")
            if not image_path.is_file():
                fail(errors, f"missing image {check_rel}")
                continue
            if image_path.stat().st_size > 150 * 1024:
                fail(errors, f"{check_rel}: larger than 150 KB")
            try:
                width, height = jpeg_size(image_path)
            except ValueError as exc:
                fail(errors, str(exc))
                continue
            if (width, height) != (1200, 630):
                fail(errors, f"{check_rel}: expected 1200x630, got {width}x{height}")
        image_path = ROOT / "blog" / "images" / f"{slug}.jpg"
        if not image_path.is_file():
            continue

        card_imgs = [
            img
            for img in img_tags(index_html)
            if img.get("src") == rel
        ]
        if not card_imgs:
            fail(errors, f"/blog: missing card thumbnail {rel}")
        else:
            img = card_imgs[0]
            if img.get("width") != "1200" or img.get("height") != "630":
                fail(errors, f"/blog: card thumbnail {rel} missing 1200x630 dimensions")
            if not img.get("alt", "").strip():
                fail(errors, f"/blog: card thumbnail {rel} missing alt text")

        path = f"/blog/{slug}"
        html = (ROOT / "blog" / f"{slug}.html").read_text()
        header = re.search(r"<header>(.*?)</header>", html, re.S)
        if not header:
            fail(errors, f"{path}: missing article header")
        else:
            header_imgs = [img for img in img_tags(header.group(1)) if img.get("src") == rel]
            if not header_imgs:
                fail(errors, f"{path}: missing header image {rel}")
            else:
                img = header_imgs[0]
                if img.get("width") != "1200" or img.get("height") != "630":
                    fail(errors, f"{path}: header image missing 1200x630 dimensions")
                if not img.get("alt", "").strip():
                    fail(errors, f"{path}: header image missing alt text")
        if "5–50 staff" not in html:
            fail(errors, f"{path}: pilot note should say 5–50 staff")
        if "3–50 staff" in html:
            fail(errors, f"{path}: pilot note still says 3–50 staff")
        if "See the $149 Security Review" not in html:
            fail(errors, f"{path}: missing end CTA label")
        if 'href="/#book-call"' not in html:
            fail(errors, f"{path}: missing 30-minute call link")
        if slug == "business-email-compromise-payment-fraud":
            if "<h1>Compromised Email &amp; Payment Fraud Guide for Small Offices</h1>" not in html and "<h1>Compromised Email & Payment Fraud Guide for Small Offices</h1>" not in html:
                fail(errors, f"{path}: Post 1 headline is not the approved wording")
        if f'property="og:image" content="{abs_url}"' not in html:
            fail(errors, f"{path}: og:image is not {abs_url}")
        if 'property="og:image:width" content="1200"' not in html:
            fail(errors, f"{path}: og:image:width is not 1200")
        if 'property="og:image:height" content="630"' not in html:
            fail(errors, f"{path}: og:image:height is not 630")
        alt_match = re.search(r'property="og:image:alt" content="([^"]+)"', html)
        if not alt_match or not alt_match.group(1).strip():
            fail(errors, f"{path}: og:image:alt missing")
        if f'name="twitter:image" content="{abs_url}"' not in html:
            fail(errors, f"{path}: twitter:image is not {abs_url}")
        ld_blocks = json_ld_blocks(html)
        if ld_blocks and ld_blocks[0].get("image") != abs_url:
            fail(errors, f"{path}: JSON-LD image is not {abs_url}")


def check_internal_links(html: str, path: str, errors: list[str]) -> None:
    ids = set(re.findall(r'\sid="([^"]+)"', html))
    for href in re.findall(r'href="([^"]+)"', html):
        if href.startswith("#"):
            if href[1:] not in ids:
                fail(errors, f"{path}: missing anchor {href}")
            continue
        if href.startswith("mailto:") or href.startswith("http") or href.startswith("data:"):
            continue
        parsed = urlparse(href)
        target = parsed.path
        if not target:
            continue
        if target == "/":
            continue
        candidates = [
            ROOT / target.lstrip("/"),
            ROOT / (target.lstrip("/") + ".html"),
            ROOT / target.lstrip("/") / "index.html",
        ]
        if not any(c.exists() for c in candidates):
            fail(errors, f"{path}: broken internal link {href}")


def main() -> int:
    errors: list[str] = []
    counts: dict[str, int] = {}

    index_html = (ROOT / "blog" / "index.html").read_text()
    check_page_meta(index_html, "/blog", errors)
    check_forbidden(index_html, "/blog", errors, article=False)
    check_internal_links(index_html, "/blog", errors)
    check_article_images(index_html, errors)
    if "Compromised Email &amp; Payment Fraud Guide for Small Offices" not in index_html and "Compromised Email & Payment Fraud Guide for Small Offices" not in index_html:
        fail(errors, "/blog: Post 1 card title is not the approved wording")
    index_ld = json_ld_blocks(index_html)
    if not index_ld:
        fail(errors, "/blog: missing JSON-LD")
    else:
        types = index_ld[0].get("@type")
        type_list = types if isinstance(types, list) else [types]
        if "Blog" not in type_list or "CollectionPage" not in type_list:
            fail(errors, "/blog: JSON-LD must include Blog and CollectionPage")

    for slug in ARTICLES:
        path = f"/blog/{slug}"
        html = (ROOT / "blog" / f"{slug}.html").read_text()
        check_page_meta(html, path, errors)
        check_forbidden(html, path, errors, article=True)
        check_internal_links(html, path, errors)
        body = extract_article_body(html)
        words = text_of(body).split()
        counts[slug] = len(words)
        if len(words) < 1800:
            fail(errors, f"{path}: word count {len(words)} is below 1800")
        ld_blocks = json_ld_blocks(html)
        if not ld_blocks:
            fail(errors, f"{path}: missing JSON-LD")
        else:
            ld = ld_blocks[0]
            required = [
                "headline",
                "description",
                "author",
                "publisher",
                "datePublished",
                "dateModified",
                "mainEntityOfPage",
            ]
            if ld.get("@type") != "Article":
                fail(errors, f"{path}: JSON-LD @type is not Article")
            for key in required:
                if key not in ld:
                    fail(errors, f"{path}: JSON-LD missing {key}")
            if ld.get("author", {}).get("name") != "Vito Russo":
                fail(errors, f"{path}: JSON-LD author is not Vito Russo")
            if ld.get("publisher", {}).get("name") != "GNA Global Services, LLC":
                fail(errors, f"{path}: JSON-LD publisher mismatch")
        toc_hrefs = re.findall(r'<aside class="article-toc".*?</aside>', html, re.S)
        if not toc_hrefs:
            fail(errors, f"{path}: missing table of contents")
        else:
            for href in re.findall(r'href="#([^"]+)"', toc_hrefs[0]):
                if f'id="{href}"' not in html:
                    fail(errors, f"{path}: TOC target #{href} missing")
        if "/#checklist" not in html:
            fail(errors, f"{path}: missing free checklist CTA")
        if "/security-review" not in html:
            fail(errors, f"{path}: missing $149 Security Review CTA")
        if "$497" not in html or "$1,997" not in html:
            fail(errors, f"{path}: missing next-step services")
        if slug == "small-business-security-review":
            if 'href="/sample-report">/sample-report</a>' in html:
                fail(errors, f"{path}: sample report link still uses the raw path as link text")
            if 'href="/sample-report">sample Security Review report</a>' not in html:
                fail(errors, f"{path}: missing sample Security Review report link text")

    sitemap = (ROOT / "sitemap.xml").read_text()
    for loc in ["/blog"] + [f"/blog/{s}" for s in ARTICLES]:
        needle = f"<loc>{HOST}{loc}</loc>"
        if needle not in sitemap:
            fail(errors, f"sitemap missing {loc}")
        if f"<loc>{HOST}{loc}/</loc>" in sitemap:
            fail(errors, f"sitemap has trailing slash for {loc}")

    print("Word counts:")
    for slug, count in counts.items():
        print(f"  {slug}: {count}")
    if errors:
        print("FAILED:")
        for err in errors:
            print(" -", err)
        return 1
    print("All blog checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
