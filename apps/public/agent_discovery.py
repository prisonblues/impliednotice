"""Cold-agent discovery hints emitted identically in HTML ``<head>`` and HTTP ``Link`` headers.

An automated assistant handed only a public URL inspects the HTML ``<head>``
and HTTP response headers before guessing paths. One predicate drives both
surfaces so HTML ``<link>`` tags and RFC 8288 ``Link`` response headers never
drift, and every advertised ``type`` matches the exact media type the target
route serves.
"""

from __future__ import annotations

from collections.abc import Iterable

from flask import has_request_context, request

SITE_AGENT_DISCOVERY_LINKS: tuple[dict[str, str], ...] = (
    {
        "href": "/llms.txt",
        "rel": "alternate",
        "type": "text/plain",
        "title": "Agent guide (llms.txt)",
    },
    {
        "href": "/sitemap.xml",
        "rel": "sitemap",
        "type": "application/xml",
        "title": "Sitemap",
    },
    {
        "href": "/api/status.json",
        "rel": "alternate",
        "type": "application/json",
        "title": "Live status JSON",
    },
)


def is_public_html_endpoint() -> bool:
    """Return True when the active request is a public HTML route."""
    if not has_request_context():
        return False
    endpoint = request.endpoint or ""
    return endpoint.startswith("public.")


def machine_alternate_links(canonical_path: str) -> tuple[dict[str, str], ...]:
    """Per-page Markdown and structured JSON alternates for a canonical reader path."""
    clean = canonical_path.rstrip("/")
    return (
        {
            "href": f"{clean}.md",
            "rel": "alternate",
            "type": "text/markdown",
            "title": "Markdown version",
        },
        {
            "href": f"{clean}.json",
            "rel": "alternate",
            "type": "application/json",
            "title": "Structured JSON version",
        },
    )


def page_discovery_links() -> tuple[dict[str, str], ...]:
    """Return site-wide discovery links plus per-page alternates for the active route."""
    if not is_public_html_endpoint():
        return ()

    links: list[dict[str, str]] = list(SITE_AGENT_DISCOVERY_LINKS)
    endpoint = request.endpoint or ""
    view_args = request.view_args or {}

    if endpoint == "public.source_detail" and view_args.get("slug"):
        links.extend(machine_alternate_links(f"/sources/{view_args['slug']}"))
    elif endpoint == "public.event_detail" and view_args.get("slug"):
        links.extend(machine_alternate_links(f"/events/{view_args['slug']}"))

    return tuple(links)


def add_link_headers(response, links: Iterable[dict[str, str]]):
    """Append RFC 8288 ``Link`` headers without overwriting existing headers."""
    for link in links:
        response.headers.add(
            "Link",
            (
                f'<{link["href"]}>; rel="{link["rel"]}"; '
                f'type="{link["type"]}"; title="{link["title"]}"'
            ),
        )
    return response
