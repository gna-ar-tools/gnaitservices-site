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
