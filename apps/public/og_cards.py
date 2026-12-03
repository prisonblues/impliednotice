"""Disk-cached Pillow 1200x630 Open Graph card renderer for Implied Notice.

All cards are rendered strictly from vendored OFL TTF fonts in
``apps/static/fonts/`` with zero runtime network requests. Public status and
check counts stay on the live site. Published Event Cards have previews based
on their observation date, evidence and reviewed classification.
"""

from __future__ import annotations

import hashlib
import os
import re
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING

from flask import Blueprint, abort, current_app, send_file

from apps import expensive_limit
from apps.models import Event, Source

if TYPE_CHECKING:
    from PIL import Image, ImageDraw, ImageFont

blueprint = Blueprint("og_cards", __name__)

WIDTH = 1200
HEIGHT = 630
RENDER_VERSION = 3

# Institutional broadsheet forest-ink palette
FOREST_GROUND = (18, 51, 40)  # #123328
FOREST_PANEL = (23, 62, 49)  # #173e31
FOREST_FRAME = (47, 93, 78)  # #2f5d4e
FOREST_MUTED = (168, 198, 187)  # #a8c6bb
PAPER = (247, 245, 240)  # #f7f5f0
PAPER_SOFT = (223, 232, 227)  # #dfe8e3
INK = (22, 27, 34)  # #161b22
MINT_TILE = (230, 240, 236)  # #e6f0ec
FOREST_MARK = (29, 78, 62)  # #1d4e3e

SIGNIFICANCE_PILLS: dict[str, tuple[str, tuple[int, int, int]]] = {
    "confirmed": ("CONFIRMED COMPROMISE", (164, 35, 35)),  # #a42323
    "urgent": ("2 · MAJOR SHIFT", (164, 35, 35)),  # #a42323
    "notable": ("1 · NOTABLE SHIFT", (143, 83, 13)),  # #8f530d
    "watch": ("1 · NOTABLE SHIFT", (143, 83, 13)),  # #8f530d
    "routine": ("ROUTINE OBSERVATION", (29, 78, 62)),  # #1d4e3e
}

FEED_DISPLAY: dict[str, str] = {
    "sign-ins": "SIGN-INS · OIDC / JWKS",
    "certificates": "CERTIFICATES · WEBPKI",
    "secure-connections": "SECURE CONNECTIONS · TLS / SSH",
    "dnssec": "SOVEREIGN & ROOT DNSSEC",
}

FONTS_DIR = Path(__file__).resolve().parent.parent / "static" / "fonts"
FONT_SERIF_BOLD = FONTS_DIR / "Merriweather-Bold.ttf"
FONT_SERIF_REG = FONTS_DIR / "Merriweather-Regular.ttf"
FONT_SANS_BOLD = FONTS_DIR / "LiberationSans-Bold.ttf"
FONT_SANS_REG = FONTS_DIR / "LiberationSans-Regular.ttf"
FONT_MONO_BOLD = FONTS_DIR / "LiberationMono-Bold.ttf"
FONT_MONO_REG = FONTS_DIR / "LiberationMono-Regular.ttf"

_SAFE_SLUG_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")


def _safe_cache_name(raw: str) -> str:
    if _SAFE_SLUG_RE.match(raw):
        return raw
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def _cache_root() -> Path:
    return Path(current_app.config.get("OG_IMAGE_CACHE_DIR", "/tmp/impliednotice-og"))


@lru_cache(maxsize=64)
def _load_font(path: Path, size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    from PIL import ImageFont

    try:
        return ImageFont.truetype(str(path), size)
    except OSError:
        return ImageFont.load_default()


def _content_hash(*parts: str) -> str:
    payload = "|".join([f"v{RENDER_VERSION}", *(str(p) for p in parts)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _card_digest(kind: str, *parts: str) -> str:
    return _content_hash(
        kind, current_app.config["BRAND_NAME"], current_app.config["SITE_DOMAIN"], *parts
    )


def _source_digest(source: Source) -> str:
    return _card_digest("source", source.slug, source.name, source.operator, source.feed)


def _event_art(event: Event) -> dict[str, str]:
    snap = event.after_snapshot or event.before_snapshot
    return {
        "significance": event.significance,
        "feed": event.feed,
        "operator": event.source.operator if event.source else "Cross-operator",
        "title": event.title,
        "observed_str": event.observed_at.strftime("%Y-%m-%d %H:%M UTC"),
        "snapshot_prefix": snap.sha256[:12] if snap else "",
    }


def version_tag(kind: str, *, slug: str | None = None) -> str:
    """Short deterministic cache-buster query tag for ``?v=...``."""
    if kind == "event" and slug:
        event = Event.query.filter_by(slug=slug, status="published").first()
        if event is not None:
            return _card_digest(kind, slug, *_event_art(event).values())[:8]
    if kind == "source" and slug:
        source = Source.query.filter_by(slug=slug).first()
        if source is not None:
            return _source_digest(source)[:8]
    return _card_digest(kind, slug or "")[:8] if slug else _card_digest(kind)[:8]


def _get_or_create_png(namespace: str, name: str, digest: str, render_fn) -> Path:
    cache_dir = _cache_root() / f"v{RENDER_VERSION}" / namespace
    cache_dir.mkdir(parents=True, exist_ok=True)
    safe = _safe_cache_name(name)
    image_path = cache_dir / f"{safe}-{digest[:16]}.png"
    if image_path.is_file():
        return image_path

    with NamedTemporaryFile(dir=cache_dir, suffix=".png", delete=False) as output:
        temporary_path = Path(output.name)
        try:
            render_fn().save(output, "PNG", optimize=True)
            output.flush()
            os.replace(temporary_path, image_path)
        except ModuleNotFoundError as exc:
            if exc.name != "PIL":
                raise
            current_app.logger.error("Pillow is missing from the environment. Sync dependencies.")
            abort(503, description="Social preview images are temporarily unavailable.")
        finally:
            temporary_path.unlink(missing_ok=True)
    return image_path


def render_brand_mark_rgba(size: int, *, supersample: int = 4) -> Image.Image:
    """Render the Keyhole / Ledger Split mark matching ``apps/static/img/favicon.svg``."""
    from PIL import Image, ImageDraw

    s = max(size * supersample, 128)
    scale = s / 32.0
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    def pt(v: float) -> float:
        return v * scale

    # Outer rounded ledger square
    draw.rounded_rectangle(
        [pt(3.5), pt(3.5), pt(28.5), pt(28.5)],
        radius=pt(3.0),
        fill=(*MINT_TILE, 255),
        outline=(*INK, 255),
        width=max(1, round(pt(2.0))),
    )
    # Horizontal ledger split line
    draw.line(
        [(pt(3.5), pt(16.0)), (pt(28.5), pt(16.0))],
        fill=(*INK, 255),
        width=max(1, round(pt(1.6))),
    )
    # Forest keyhole head circle
    cx, cy, r = pt(16.0), pt(11.6), pt(3.6)
    draw.ellipse(
        [cx - r, cy - r, cx + r, cy + r],
        fill=(*FOREST_MARK, 255),
    )
    # Dark ink keyhole trapezoid slot
    draw.polygon(
        [
            (pt(14.2), pt(16.0)),
            (pt(13.0), pt(24.2)),
            (pt(19.0), pt(24.2)),
            (pt(17.8), pt(16.0)),
        ],
        fill=(*INK, 255),
    )
    # Ledger side ticks at 45% opacity
    tick_color = (*INK, 115)
    tick_w = max(1, round(pt(1.5)))
    draw.line([(pt(7.0), pt(21.5)), (pt(10.5), pt(21.5))], fill=tick_color, width=tick_w)
    draw.line([(pt(21.5), pt(21.5)), (pt(25.0), pt(21.5))], fill=tick_color, width=tick_w)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def _wrap_text(
    text: str,
    font: ImageFont.FreeTypeFont | ImageFont.ImageFont,
    max_width: int,
    draw: ImageDraw.ImageDraw,
) -> list[str]:
    words = text.split()
    lines: list[str] = []
    current: list[str] = []
    for word in words:
        candidate = " ".join([*current, word])
        bbox = draw.textbbox((0, 0), candidate, font=font)
        if (bbox[2] - bbox[0]) <= max_width:
            current.append(word)
        else:
            if current:
                lines.append(" ".join(current))
            current = [word]
    if current:
        lines.append(" ".join(current))
    return lines


def _fit_headline(
    text: str,
    draw: ImageDraw.ImageDraw,
    *,
    max_width: int,
    max_height: int,
    sizes: tuple[int, ...],
    max_lines: int,
    font_path: Path = FONT_SERIF_BOLD,
    line_ratio: float = 1.24,
) -> tuple[ImageFont.FreeTypeFont | ImageFont.ImageFont, list[str], int]:
    for size in sizes:
        font = _load_font(font_path, size)
        lines = _wrap_text(text, font, max_width, draw)
        line_h = round(size * line_ratio)
        if len(lines) <= max_lines and line_h * len(lines) <= max_height:
            widths_ok = all(
                (draw.textbbox((0, 0), ln, font=font)[2] - draw.textbbox((0, 0), ln, font=font)[0])
                <= max_width
                for ln in lines
            )
            if widths_ok:
                return font, lines, line_h

    size = sizes[-1]
    font = _load_font(font_path, size)
    lines = _wrap_text(text, font, max_width, draw)[:max_lines]
    if lines:
        while lines[-1] and (
            draw.textbbox((0, 0), lines[-1] + "…", font=font)[2]
            - draw.textbbox((0, 0), lines[-1] + "…", font=font)[0]
            > max_width
        ):
            if " " in lines[-1]:
                lines[-1] = lines[-1].rsplit(" ", 1)[0]
            else:
                lines[-1] = lines[-1][:-1]
        lines[-1] = lines[-1].rstrip(" ,;:—–-") + "…"
    return font, lines, round(size * line_ratio)


def _new_broadsheet_canvas() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    from PIL import Image, ImageDraw

    img = Image.new("RGB", (WIDTH, HEIGHT), FOREST_GROUND)
    draw = ImageDraw.Draw(img)
    # Subtle outer frame + crisp hairline inner border
    draw.rectangle([24, 24, WIDTH - 24, HEIGHT - 24], outline=FOREST_FRAME, width=2)
    # Subtle bottom ledger strip backdrop
    draw.rectangle([26, HEIGHT - 96, WIDTH - 26, HEIGHT - 26], fill=FOREST_PANEL)
    draw.line([(26, HEIGHT - 96), (WIDTH - 26, HEIGHT - 96)], fill=FOREST_FRAME, width=2)
    return img, draw


def _draw_top_right_brand(img: Image.Image, draw: ImageDraw.ImageDraw, brand_name: str) -> None:
    font = _load_font(FONT_SERIF_BOLD, 24)
    bbox = draw.textbbox((0, 0), brand_name, font=font)
    text_w = bbox[2] - bbox[0]
    text_h = bbox[3] - bbox[1]
    mark_size = 38
    right_x = WIDTH - 64
    mark_x = right_x - mark_size
    mark_y = 54
    mark = render_brand_mark_rgba(mark_size)
    img.paste(mark, (mark_x, mark_y), mark)
    text_x = mark_x - 14 - text_w
    text_y = mark_y + (mark_size - text_h) // 2 - bbox[1]
    draw.text((text_x, text_y), brand_name, font=font, fill=PAPER)


def _draw_footer(draw: ImageDraw.ImageDraw, left_text: str, right_text: str = "") -> None:
    font = _load_font(FONT_MONO_REG, 20)
    left_bbox = draw.textbbox((0, 0), left_text, font=font)
    text_y = HEIGHT - 96 + (70 - (left_bbox[3] - left_bbox[1])) // 2 - left_bbox[1]
    draw.text((64, text_y), left_text, font=font, fill=FOREST_MUTED)
    if right_text:
        right_bbox = draw.textbbox((0, 0), right_text, font=font)
        right_x = WIDTH - 64 - (right_bbox[2] - right_bbox[0])
        draw.text((right_x, text_y), right_text, font=font, fill=PAPER_SOFT)


def _render_brand_card(brand_name: str, site_domain: str) -> Image.Image:
    img, draw = _new_broadsheet_canvas()

    # Brand mark + kicker top left
    mark = render_brand_mark_rgba(62)
    img.paste(mark, (64, 56), mark)
    kicker_font = _load_font(FONT_MONO_BOLD, 20)
    draw.text((144, 75), brand_name.upper(), font=kicker_font, fill=FOREST_MUTED)

    # Display headline (tightened for WhatsApp thumbnail readability)
    headline = f"If cryptography weakens, this is your {brand_name}."
    h_font, h_lines, h_line_h = _fit_headline(
        headline,
        draw,
        max_width=WIDTH - 128,
        max_height=230,
        sizes=(60, 56, 52, 48, 44),
        max_lines=3,
    )
    y = 166
    for line in h_lines:
        draw.text((64, y), line, font=h_font, fill=PAPER)
        y += h_line_h

    # Subtitle
    subtitle = "We track changes to the cryptography behind sign-ins, websites and DNS."
    s_font = _load_font(FONT_SANS_REG, 27)
    s_lines = _wrap_text(subtitle, s_font, WIDTH - 128, draw)[:2]
    sy = max(y + 22, 392)
    for line in s_lines:
        draw.text((64, sy), line, font=s_font, fill=PAPER_SOFT)
        sy += 38

    _draw_footer(draw, f"{site_domain} · Public Cryptographic Canary", "SHA-256 Evidence Archive")
    return img


def _render_house_card(
    *,
    kicker: str,
    headline: str,
    subtitle: str,
    footer_left: str,
    footer_right: str,
    brand_name: str,
) -> Image.Image:
    img, draw = _new_broadsheet_canvas()
    _draw_top_right_brand(img, draw, brand_name)

    kicker_font = _load_font(FONT_MONO_BOLD, 20)
    draw.text((64, 62), kicker.upper(), font=kicker_font, fill=FOREST_MUTED)
    draw.line([(64, 102), (WIDTH - 64, 102)], fill=FOREST_FRAME, width=1)

    h_font, h_lines, h_line_h = _fit_headline(
        headline,
        draw,
        max_width=WIDTH - 128,
        max_height=240,
        sizes=(58, 54, 50, 46, 42, 38),
        max_lines=3,
    )
    y = 148
    for line in h_lines:
        draw.text((64, y), line, font=h_font, fill=PAPER)
        y += h_line_h

    if subtitle:
        s_font = _load_font(FONT_SANS_REG, 26)
        s_lines = _wrap_text(subtitle, s_font, WIDTH - 128, draw)[:2]
        sy = max(y + 24, 384)
        for line in s_lines:
            draw.text((64, sy), line, font=s_font, fill=PAPER_SOFT)
            sy += 36

    _draw_footer(draw, footer_left, footer_right)
    return img


def _render_event_card(
    *,
    significance: str,
    feed: str,
    operator: str,
    title: str,
    observed_str: str,
    snapshot_prefix: str,
    brand_name: str,
    site_domain: str,
) -> Image.Image:
    img, draw = _new_broadsheet_canvas()
    _draw_top_right_brand(img, draw, brand_name)

    # High-contrast significance pill top left
    pill_label, pill_rgb = SIGNIFICANCE_PILLS.get(
        (significance or "routine").lower(), SIGNIFICANCE_PILLS["routine"]
    )
    pill_font = _load_font(FONT_SANS_BOLD, 21)
    pb = draw.textbbox((0, 0), pill_label, font=pill_font)
    pill_w = (pb[2] - pb[0]) + 34
    pill_h = 42
    pill_x, pill_y = 64, 54
    draw.rounded_rectangle(
        [pill_x, pill_y, pill_x + pill_w, pill_y + pill_h],
        radius=8,
        fill=pill_rgb,
    )
    draw.text(
        (pill_x + 17, pill_y + (pill_h - (pb[3] - pb[1])) // 2 - pb[1]),
        pill_label,
        font=pill_font,
        fill=PAPER,
    )

    # Feed / operator mono kicker next to pill
    kicker_parts = [feed.upper()]
    if operator:
        kicker_parts.append(operator.upper())
    kicker_text = " · ".join(kicker_parts)
    kicker_font = _load_font(FONT_MONO_REG, 19)
    # Keep kicker away from top-right brand mark
    max_kicker_w = WIDTH - 64 - 300 - (pill_x + pill_w + 20)
    while kicker_text and (
        draw.textbbox((0, 0), kicker_text, font=kicker_font)[2] > max(120, max_kicker_w)
    ):
        kicker_text = kicker_text[:-2].rstrip(" ·") + "…"
    kb = draw.textbbox((0, 0), kicker_text, font=kicker_font)
    draw.text(
        (pill_x + pill_w + 20, pill_y + (pill_h - (kb[3] - kb[1])) // 2 - kb[1]),
        kicker_text,
        font=kicker_font,
        fill=FOREST_MUTED,
    )

    draw.line([(64, 114), (WIDTH - 64, 114)], fill=FOREST_FRAME, width=1)

    # Auto-sized bold serif headline (max 3 lines, legible at thumbnail size)
    h_font, h_lines, h_line_h = _fit_headline(
        title,
        draw,
        max_width=WIDTH - 128,
        max_height=340,
        sizes=(58, 54, 50, 46, 42, 38, 34),
        max_lines=3,
    )
    block_h = h_line_h * len(h_lines)
    band_top = 136
    band_bottom = HEIGHT - 116
    y = band_top + max(0, (band_bottom - band_top - block_h) // 2)
    for line in h_lines:
        draw.text((64, y), line, font=h_font, fill=PAPER)
        y += h_line_h

    # Evidence strip at bottom (strictly immutable observed facts)
    left_parts = [f"Observed {observed_str}"]
    if snapshot_prefix:
        left_parts.append(f"SHA-256 {snapshot_prefix}")
    _draw_footer(draw, " · ".join(left_parts), site_domain)
    return img


def _send_png(path: Path, *, max_age: int | None = 86400):
    return send_file(str(path), mimetype="image/png", max_age=max_age)


@blueprint.get("/og/brand.png")
@expensive_limit
def og_brand():
    brand_name = current_app.config["BRAND_NAME"]
    site_domain = current_app.config["SITE_DOMAIN"]
    digest = _card_digest("brand")
    path = _get_or_create_png(
        "brand",
        "brand",
        digest,
        lambda: _render_brand_card(brand_name, site_domain),
    )
    return _send_png(path)


@blueprint.get("/og/methodology.png")
@expensive_limit
def og_methodology():
    brand_name = current_app.config["BRAND_NAME"]
    site_domain = current_app.config["SITE_DOMAIN"]
    digest = _card_digest("methodology")
    path = _get_or_create_png(
        "pages",
        "methodology",
        digest,
        lambda: _render_house_card(
            kicker="Public Observation · Coverage & Limits",
            headline="Methodology, Signal Ladder & Coverage Boundaries",
            subtitle=(
                "SHA-256 snapshots · RFC 7638 thumbprints · Observation and human review"
            ),
            footer_left=f"{site_domain}/methodology · Public evidence archive",
            footer_right=site_domain,
            brand_name=brand_name,
        ),
    )
    return _send_png(path)


@blueprint.get("/og/sources/<slug>.png")
@expensive_limit
def og_source(slug: str):
    source = Source.query.filter_by(slug=slug).first()
    if source is None:
        abort(404)

    brand_name = current_app.config["BRAND_NAME"]
    site_domain = current_app.config["SITE_DOMAIN"]
    feed_label = FEED_DISPLAY.get(source.feed, source.feed.upper())

    digest = _source_digest(source)
    path = _get_or_create_png(
        "sources",
        source.slug,
        digest,
        lambda: _render_house_card(
            kicker=feed_label,
            headline=source.name,
            subtitle=f"Operator: {source.operator} · Monitored public cryptographic authority",
            footer_left=f"{site_domain}/sources/{source.slug}",
            footer_right="SHA-256 Evidence Archive",
            brand_name=brand_name,
        ),
    )
    return _send_png(path)


@blueprint.get("/og/events/<slug>.png")
@expensive_limit
def og_event(slug: str):
    # Strict editorial boundary: draft and archived events MUST 404.
    event = Event.query.filter_by(slug=slug, status="published").first()
    if event is None:
        abort(404)

    brand_name = current_app.config["BRAND_NAME"]
    site_domain = current_app.config["SITE_DOMAIN"]
    art = _event_art(event)
    digest = _card_digest("event", event.slug, *art.values())
    path = _get_or_create_png(
        "events",
        event.slug,
        digest,
        lambda: _render_event_card(
            brand_name=brand_name,
            site_domain=site_domain,
            **art,
        ),
    )
    return _send_png(path)
