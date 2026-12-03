"""Canonical URLs and social image URL builders for Implied Notice.

One URL per thing, stated once. ``canonical_url()`` strips all query strings
(``?sector=``, ``?region=``, ``?role=``, ``?page=``, ``?utm_*``) and normalises
trailing slashes (keeping root ``/``), feeding BOTH ``<link rel="canonical">``
and ``<meta property="og:url">`` from the same single source of truth.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from flask import current_app, has_request_context, request


def site_base_url() -> str:
    """Configured canonical origin with no trailing slash (e.g. https://impliednotice.com)."""
    return current_app.config["BASE_URL"].rstrip("/")


def normalise_path(path: str | None) -> str:
    """Drop query strings/fragments and strip trailing slashes except root ``/``."""
    if not path:
        return "/"
    parsed = urlsplit(path)
    clean = parsed.path or "/"
    if not clean.startswith("/"):
        clean = f"/{clean}"
    if clean != "/":
        clean = clean.rstrip("/") or "/"
    return clean


def absolute_url(path: str | None = None) -> str:
    """Return an absolute URL anchored on ``BASE_URL``."""
    if path and path.startswith(("http://", "https://")):
        return path
    return f"{site_base_url()}{normalise_path(path)}"


def canonical_url(path: str | None = None) -> str:
    """Canonical absolute URL for the current request or explicit ``path``.

    Always strips query parameters and normalises trailing slashes so filter
    views (``/?sector=state``), pagination (``?page=2``), and campaign tags
    (``?utm_source=...``) resolve to one canonical URL.
    """
    if path is not None:
        return absolute_url(path)
    if has_request_context():
        return absolute_url(request.path)
    return f"{site_base_url()}/"


def og_image_url(kind: str, *, slug: str | None = None, v: str | None = None) -> str:
    """Build an absolute, cache-busted URL for a 1200x630 Pillow OG card."""
    if kind == "brand":
        path = "/og/brand.png"
    elif kind == "methodology":
        path = "/og/methodology.png"
    elif kind == "source":
        if not slug:
            raise ValueError("og_image_url('source') requires slug")
        path = f"/og/sources/{slug}.png"
    elif kind == "event":
        if not slug:
            raise ValueError("og_image_url('event') requires slug")
        path = f"/og/events/{slug}.png"
    else:
        raise ValueError(f"Unknown OG card kind: {kind!r}")

    if v is None:
        from apps.public.og_cards import version_tag

        v = version_tag(kind, slug=slug)

    url = absolute_url(path)
    if v:
        return f"{url}?v={v}"
    return url
