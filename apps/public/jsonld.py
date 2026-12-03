"""Schema.org JSON-LD ``@graph`` builders for Implied Notice.

Structured data is assembled as pure Python dictionaries and rendered via
Jinja's ``|tojson`` filter (which safely escapes ``<``, ``>``, ``&``, and ``'``
for a ``<script>`` context). Every dict passes through :func:`_clean` so
``None`` values and empty strings/containers are stripped before serialization:
absent means unknown.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from flask import current_app, has_request_context, request

from apps.models import Event, Source
from apps.public.seo import canonical_url, og_image_url, site_base_url
from apps.public.signals import CONFIRMED_COMPROMISE, get_source_profile

CONTEXT = "https://schema.org"


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(value: Any) -> Any:
    """Recursively strip None and empty strings/lists/dicts from JSON-LD nodes."""
    if isinstance(value, dict):
        cleaned = {}
        for k, v in value.items():
            cv = _clean(v)
            if cv is None or cv == "" or cv == [] or cv == {}:
                continue
            cleaned[k] = cv
        return cleaned
    if isinstance(value, list):
        items = []
        for item in value:
            ci = _clean(item)
            if ci is None or ci == "" or ci == [] or ci == {}:
                continue
            items.append(ci)
        return items
    return value


def person_node(base_url: str, author_name: str, author_url: str) -> dict[str, Any]:
    return _clean(
        {
            "@type": "Person",
            "@id": f"{base_url}/#person",
            "name": author_name,
            "url": author_url,
        }
    )


def website_node(base_url: str, brand_name: str, person_id: str) -> dict[str, Any]:
    return _clean(
        {
            "@type": "WebSite",
            "@id": f"{base_url}/#website",
            "name": brand_name,
            "url": f"{base_url}/",
            "inLanguage": "en-GB",
            "publisher": {"@id": person_id},
        }
    )


def breadcrumb_node(trail: list[tuple[str, str]]) -> dict[str, Any]:
    return _clean(
        {
            "@type": "BreadcrumbList",
            "itemListElement": [
                {
                    "@type": "ListItem",
                    "position": idx,
                    "name": name,
                    "item": url,
                }
                for idx, (name, url) in enumerate(trail, start=1)
                if name and url
            ],
        }
    )


def observatory_dataset_node(
    base_url: str, brand_name: str, person_id: str, repo_url: str
) -> dict[str, Any]:
    return _clean(
        {
            "@type": "Dataset",
            "@id": f"{base_url}/#dataset",
            "name": f"{brand_name} | Public Cryptographic Observatory",
            "description": (
                "Continuous public cryptographic canary monitoring OIDC JWKS signing keys, "
                "WebPKI revocations and CT logs, TLS 1.3 and SSH post-quantum key exchange, "
                "and root/sovereign DNSSEC with SHA-256 archived evidence."
            ),
            "url": f"{base_url}/",
            "inLanguage": "en-GB",
            "isAccessibleForFree": True,
            "creator": {"@id": person_id},
            "publisher": {"@id": person_id},
            "subjectOf": (
                {"@type": "SoftwareSourceCode", "codeRepository": repo_url} if repo_url else None
            ),
            "keywords": [
                "cryptographic canary",
                "crypto canary",
                "OIDC JWKS",
                "post-quantum",
                "ML-KEM",
                "WebPKI",
                "DNSSEC",
            ],
            "distribution": [
                {
                    "@type": "DataDownload",
                    "name": "Live status JSON",
                    "encodingFormat": "application/json",
                    "contentUrl": f"{base_url}/api/status.json",
                },
                {
                    "@type": "DataDownload",
                    "name": "Time-series telemetry JSON",
                    "encodingFormat": "application/json",
                    "contentUrl": f"{base_url}/api/charts.json",
                },
            ],
        }
    )


def source_dataset_node(
    source: Source, base_url: str, brand_name: str, person_id: str
) -> dict[str, Any]:
    profile = get_source_profile(source.slug)
    page_url = canonical_url(f"/sources/{source.slug}")
    description = profile.get("what_it_means") or source.coverage_note or None
    return _clean(
        {
            "@type": "Dataset",
            "@id": f"{page_url}#dataset",
            "name": f"{source.name} | {brand_name}",
            "description": description,
            "url": page_url,
            "inLanguage": "en-GB",
            "isAccessibleForFree": True,
            "isPartOf": {"@id": f"{base_url}/#dataset"},
            "creator": {"@id": person_id},
            "publisher": {"@id": person_id},
            "keywords": [
                source.operator,
                source.feed,
                source.kind,
                "cryptographic canary",
            ],
            "distribution": [
                {
                    "@type": "DataDownload",
                    "name": f"{source.name} structured JSON",
                    "encodingFormat": "application/json",
                    "contentUrl": f"{base_url}/sources/{source.slug}.json",
                },
                {
                    "@type": "DataDownload",
                    "name": f"{source.name} Markdown summary",
                    "encodingFormat": "text/markdown",
                    "contentUrl": f"{base_url}/sources/{source.slug}.md",
                },
            ],
        }
    )


def event_article_node(event: Event, base_url: str, person_id: str) -> dict[str, Any]:
    page_url = canonical_url(f"/events/{event.slug}")
    published = event.published_at or event.observed_at
    modified = None
    if event.updated_at and published and event.updated_at > published:
        modified = event.updated_at

    citations: list[str] = []
    if event.before_snapshot:
        citations.append(f"{base_url}/snapshots/{event.before_snapshot.sha256}.json")
    if event.after_snapshot:
        after_url = f"{base_url}/snapshots/{event.after_snapshot.sha256}.json"
        if after_url not in citations:
            citations.append(after_url)
    for link in event.official_links or []:
        if isinstance(link, dict) and link.get("url"):
            url = str(link["url"]).strip()
            if url and url not in citations:
                citations.append(url)

    return _clean(
        {
            "@type": "TechArticle",
            "@id": f"{page_url}#article",
            "headline": event.title,
            "description": event.summary,
            "articleSection": (
                "Confirmed compromise"
                if event.significance == CONFIRMED_COMPROMISE
                else "Event Cards"
            ),
            "url": page_url,
            "mainEntityOfPage": {"@type": "WebPage", "@id": page_url},
            "inLanguage": "en-GB",
            "isAccessibleForFree": True,
            "datePublished": _iso_utc(published),
            "dateModified": _iso_utc(modified),
            "author": {"@id": person_id},
            "publisher": {"@id": person_id},
            "image": og_image_url("event", slug=event.slug),
            "citation": citations,
        }
    )


def build_page_graph() -> dict[str, Any] | None:
    """Build the route-appropriate schema.org ``@graph`` for the current HTML request."""
    if not has_request_context():
        return None
    endpoint = request.endpoint or ""
    if not endpoint.startswith("public."):
        return None

    base_url = site_base_url()
    brand_name = current_app.config["BRAND_NAME"]
    author_name = current_app.config["AUTHOR_NAME"]
    author_url = current_app.config["AUTHOR_URL"]
    repo_url = current_app.config["REPO_URL"]

    person = person_node(base_url, author_name, author_url)
    person_id = person["@id"]
    website = website_node(base_url, brand_name, person_id)

    graph: list[dict[str, Any]] = [website, person]
    view_args = request.view_args or {}

    if endpoint == "public.index":
        graph.append(observatory_dataset_node(base_url, brand_name, person_id, repo_url))
    elif endpoint == "public.source_detail" and view_args.get("slug"):
        source = Source.query.filter_by(slug=view_args["slug"]).first()
        if source is not None:
            graph.append(source_dataset_node(source, base_url, brand_name, person_id))
            graph.append(
                breadcrumb_node(
                    [
                        ("Home", f"{base_url}/"),
                        (source.name, canonical_url(f"/sources/{source.slug}")),
                    ]
                )
            )
    elif endpoint == "public.event_detail" and view_args.get("slug"):
        event = Event.query.filter_by(slug=view_args["slug"], status="published").first()
        if event is not None:
            graph.append(event_article_node(event, base_url, person_id))
            graph.append(
                breadcrumb_node(
                    [
                        ("Home", f"{base_url}/"),
                        ("Events", f"{base_url}/events"),
                        (event.title, canonical_url(f"/events/{event.slug}")),
                    ]
                )
            )
    elif endpoint == "public.events_list":
        graph.append(
            breadcrumb_node([("Home", f"{base_url}/"), ("Events", canonical_url("/events"))])
        )
    elif endpoint == "public.methodology":
        graph.append(
            breadcrumb_node(
                [("Home", f"{base_url}/"), ("Methodology", canonical_url("/methodology"))]
            )
        )
    elif endpoint == "public.authenticity":
        graph.append(
            breadcrumb_node(
                [("Home", f"{base_url}/"), ("Authenticity", canonical_url("/authenticity"))]
            )
        )
    elif endpoint == "public.glossary":
        graph.append(
            breadcrumb_node([("Home", f"{base_url}/"), ("Glossary", canonical_url("/glossary"))])
        )
    elif endpoint == "public.about":
        graph.append(
            breadcrumb_node([("Home", f"{base_url}/"), ("About", canonical_url("/about"))])
        )

    return _clean({"@context": CONTEXT, "@graph": graph})
