"""Machine-facing estate for Implied Notice (crawlers, LLM-O/GEO, and structured alternates).

Serves:
- ``/favicon.ico``
- ``/robots.txt``
- ``/sitemap.xml``
- ``/llms.txt`` and ``/llms-full.txt``
- ``/api/events.json``
- ``/sources/<slug>.json`` and ``/sources/<slug>.md``
- ``/events/<slug>.json`` and ``/events/<slug>.md``

All Markdown is composed directly from structured database and registry fields
(never regex-stripped HTML). All JSON responses are explicit field-by-field
allow-lists (never ``to_dict()``). Draft/archived events and editorial metadata
(``reviewed_by``, ``/review/*``) are strictly excluded.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, abort, current_app, render_template, request, send_file
from sqlalchemy import func
from sqlalchemy.orm import joinedload

from apps import db, expensive_limit
from apps.models import Event, FetchRun, Source, utcnow
from apps.public.helpers import archive_totals, cached_payload, requested_page
from apps.public.routes import public_event_revisions
from apps.public.seo import canonical_url, site_base_url
from apps.public.signals import CONFIRMED_COMPROMISE, SIGNAL_LEVELS, SIGNIFICANCE_TO_LEVEL
from apps.public.summaries import _source_summaries

blueprint = Blueprint("machine", __name__)

DISALLOWED_PATHS: tuple[str, ...] = (
    "/review/",
    "/health",
    "/checks/",
    "/evidence/",
)
SITEMAP_EVENT_LIMIT = 5000
SOURCE_EVENT_LIMIT = 20
EVENTS_API_DEFAULT_LIMIT = 50
EVENTS_API_MAX_LIMIT = 200

FEED_LABELS: dict[str, str] = {
    "sign-ins": "Sign-Ins (OIDC / JWKS)",
    "certificates": "Certificates & WebPKI",
    "secure-connections": "Secure Connections (TLS 1.3 & SSH KEX)",
    "dnssec": "Sovereign & Root DNSSEC",
}

COVERAGE_LIMITS: str = (
    "External public vantage point only. Polling can fail, lag, or misclassify changes. "
    "0 (Normal) does not prove a cryptographic system is secure or unaffected. "
    "The numbered signals describe observed shifts. Confirmed compromise requires a public "
    "disclosure. The archive is provided as is and as available for information only."
)

_STATIC_IMG_DIR = Path(__file__).resolve().parent.parent / "static" / "img"


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _text_response(
    body: str,
    content_type: str,
    *,
    cache_control: str | None = None,
    noindex: bool = False,
    canonical_href: str | None = None,
) -> Response:
    resp = Response(body, status=200, content_type=content_type)
    if cache_control:
        resp.headers["Cache-Control"] = cache_control
    if noindex:
        resp.headers["X-Robots-Tag"] = "noindex"
    if canonical_href:
        resp.headers.add("Link", f'<{canonical_href}>; rel="canonical"')
    return resp


def _json_response(
    payload: dict[str, Any],
    *,
    cache_control: str | None = None,
    noindex: bool = False,
    canonical_href: str | None = None,
) -> Response:
    body = json.dumps(payload, indent=2, ensure_ascii=False)
    return _text_response(
        body,
        "application/json; charset=utf-8",
        cache_control=cache_control,
        noindex=noindex,
        canonical_href=canonical_href,
    )


def _published_events_by_source(sources: list[Source]) -> dict[int, list[Event]]:
    """Latest published cards per source, one query for any number of sources."""
    grouped: dict[int, list[Event]] = {source.id: [] for source in sources}
    events = Event.query.filter(
        Event.source_id.in_(grouped), Event.status == "published"
    ).order_by(Event.observed_at.desc(), Event.id.desc())
    if len(sources) > 1:
        # The many-source rollup only needs recent cards. Bound the scan.
        events = events.limit(SOURCE_EVENT_LIMIT * len(sources))
    for event in events:
        if len(grouped[event.source_id]) < SOURCE_EVENT_LIMIT:
            grouped[event.source_id].append(event)
    return grouped


def _source_machine_payloads(sources: list[Source], now: datetime) -> list[dict[str, Any]]:
    summaries = _source_summaries(sources, now)
    events = _published_events_by_source(sources)
    return [
        _source_machine_payload(source, now, summary, events[source.id])
        for source, summary in zip(sources, summaries, strict=True)
    ]


def _source_machine_payload(
    source: Source, now: datetime, summary: dict[str, Any], published_events: list[Event]
) -> dict[str, Any]:
    """Build an explicit allow-list provenance envelope for a monitored authority."""
    latest_run = summary["latest_run"]
    latest_ok = summary["latest_ok"]
    first_ok = summary["first_ok"]
    last_change = summary["last_change_run"]
    state_start = last_change or first_ok
    signal = summary["signal"]
    profile = summary["profile"]

    latest_snap = latest_ok.snapshot if (latest_ok and latest_ok.snapshot) else None
    latest_sha = latest_snap.sha256 if latest_snap else None

    return {
        "schema_version": "impliednotice.source/1",
        "brand": current_app.config["BRAND_NAME"],
        "generated_at": _iso_utc(now),
        "canonical_url": canonical_url(f"/sources/{source.slug}"),
        "markdown_url": canonical_url(f"/sources/{source.slug}.md"),
        "json_url": canonical_url(f"/sources/{source.slug}.json"),
        "slug": source.slug,
        "name": source.name,
        "operator": source.operator,
        "feed": source.feed,
        "feed_label": FEED_LABELS.get(source.feed, source.feed),
        "kind": source.kind,
        "enabled": bool(source.enabled),
        "sector": profile.get("sector"),
        "region": profile.get("region"),
        "roles": list(profile.get("roles") or []),
        "operator_org": profile.get("operator_org"),
        "infra_cluster": profile.get("infra_cluster"),
        "is_control": bool(profile.get("is_control", False)),
        "discovery_url": source.discovery_url,
        "jwks_url": source.jwks_url,
        "reference_url": source.reference_url,
        "signal_level": signal["code"],
        "signal_name": signal["name"],
        "signal_summary": signal["summary"],
        "collection_status": summary["collection_status"],
        "baseline_mature": summary["baseline_mature"],
        "baseline_building": summary["baseline_building"],
        "history_days": summary["history_days"],
        "baseline_days_required": source.baseline_days_required,
        "total_checks": summary["total_checks"],
        "error_checks": summary["error_checks"],
        "change_count": summary["change_count"],
        "first_observed_at": _iso_utc(first_ok.checked_at) if first_ok else None,
        "last_observed_at": _iso_utc(latest_ok.checked_at) if latest_ok else None,
        "last_changed_at": _iso_utc(last_change.checked_at) if last_change else None,
        "state_since": _iso_utc(state_start.checked_at) if state_start else None,
        "latest_check": (
            {
                "checked_at": _iso_utc(latest_run.checked_at),
                "outcome": latest_run.outcome,
                "http_status": latest_run.http_status,
                "latency_ms": latest_run.latency_ms,
            }
            if latest_run
            else None
        ),
        "latest_snapshot_sha256": latest_sha,
        "latest_snapshot_payload_sha256": latest_snap.payload_sha256 if latest_snap else None,
        "latest_snapshot_url": (
            canonical_url(f"/snapshots/{latest_sha}.json") if latest_sha else None
        ),
        "active_keys": [
            {
                "thumbprint": k.thumbprint,
                "kid": k.kid,
                "kty": k.kty,
                "alg": k.alg,
                "use": k.use,
                "key_size": k.key_size,
                "curve": k.curve,
                "first_seen_at": _iso_utc(k.first_seen_at),
                "last_seen_at": _iso_utc(k.last_seen_at),
            }
            for k in summary["active_keys"]
        ],
        "what_it_means": profile.get("what_it_means", ""),
        "what_we_watch": profile.get("what_we_watch", ""),
        "triggers": {code: profile["triggers"].get(code, "") for code in ("0", "1", "2")},
        "coverage_note": source.coverage_note or "",
        "published_events": [
            {
                "slug": ev.slug,
                "title": ev.title,
                "significance": ev.significance,
                "signal_level": SIGNIFICANCE_TO_LEVEL.get(ev.significance),
                "confirmed_compromise": ev.significance == CONFIRMED_COMPROMISE,
                "observed_at": _iso_utc(ev.observed_at),
                "canonical_url": canonical_url(f"/events/{ev.slug}"),
                "markdown_url": canonical_url(f"/events/{ev.slug}.md"),
                "json_url": canonical_url(f"/events/{ev.slug}.json"),
            }
            for ev in published_events
        ],
        "coverage_limits": COVERAGE_LIMITS,
    }


def _event_machine_payload(event: Event, now: datetime) -> dict[str, Any]:
    """Build an explicit allow-list payload for a PUBLISHED Event Card (never reviewed_by)."""
    official_links = [
        {
            "label": str(item.get("label") or item.get("url") or "").strip(),
            "url": str(item.get("url") or "").strip(),
        }
        for item in (event.official_links or [])
        if isinstance(item, dict) and item.get("url")
    ]
    revisions = public_event_revisions(event)
    return {
        "schema_version": "impliednotice.event/1",
        "brand": current_app.config["BRAND_NAME"],
        "generated_at": _iso_utc(now),
        "canonical_url": canonical_url(f"/events/{event.slug}"),
        "markdown_url": canonical_url(f"/events/{event.slug}.md"),
        "json_url": canonical_url(f"/events/{event.slug}.json"),
        "slug": event.slug,
        "title": event.title,
        "summary": event.summary,
        "body": event.body or "",
        "uncertainty_note": event.uncertainty_note or "",
        "legal_angle": event.legal_angle or "",
        "significance": event.significance,
        "signal_level": SIGNIFICANCE_TO_LEVEL.get(event.significance),
        "confirmed_compromise": event.significance == CONFIRMED_COMPROMISE,
        "feed": event.feed,
        "source": (
            {
                "slug": event.source.slug,
                "name": event.source.name,
                "operator": event.source.operator,
                "canonical_url": canonical_url(f"/sources/{event.source.slug}"),
            }
            if event.source
            else None
        ),
        "observed_at": _iso_utc(event.observed_at),
        "published_at": _iso_utc(event.published_at),
        "updated_at": _iso_utc(event.updated_at),
        "last_revised_at": _iso_utc(revisions[-1]["revised_at"]) if revisions else None,
        "revisions": [
            {"revised_at": _iso_utc(item["revised_at"]), "action": item["action"]}
            for item in revisions
        ],
        "before_snapshot": (
            {
                "sha256": event.before_snapshot.sha256,
                "payload_sha256": event.before_snapshot.payload_sha256,
                "key_count": event.before_snapshot.key_count,
                "url": canonical_url(f"/snapshots/{event.before_snapshot.sha256}.json"),
            }
            if event.before_snapshot
            else None
        ),
        "after_snapshot": (
            {
                "sha256": event.after_snapshot.sha256,
                "payload_sha256": event.after_snapshot.payload_sha256,
                "key_count": event.after_snapshot.key_count,
                "url": canonical_url(f"/snapshots/{event.after_snapshot.sha256}.json"),
            }
            if event.after_snapshot
            else None
        ),
        "official_links": official_links,
        "coverage_limits": COVERAGE_LIMITS,
    }


def _llms_stats() -> dict[str, Any]:
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    feed_counts = Counter(s.feed for s in sources)
    ordered_feeds = []
    for key, label in FEED_LABELS.items():
        if feed_counts.get(key):
            ordered_feeds.append({"key": key, "label": label, "count": feed_counts[key]})
    for key, count in sorted(feed_counts.items()):
        if key not in FEED_LABELS:
            ordered_feeds.append({"key": key, "label": key, "count": count})

    latest_run = FetchRun.query.order_by(FetchRun.checked_at.desc(), FetchRun.id.desc()).first()
    totals = archive_totals()
    return {
        "sources": sources,
        "enabled_sources_count": len(sources),
        "feed_breakdown": ordered_feeds,
        "total_checks": totals["checks"],
        "total_snapshots": totals["snapshots"],
        "published_events_count": Event.query.filter_by(status="published").count(),
        "last_check_utc": _iso_utc(latest_run.checked_at) if latest_run else None,
        "signal_levels": SIGNAL_LEVELS,
        "coverage_limits": COVERAGE_LIMITS,
    }


# ---- GET /favicon.ico -------------------------------------------------------


@blueprint.get("/favicon.ico")
def favicon_ico():
    icon_path = _STATIC_IMG_DIR / "favicon.ico"
    resp = send_file(str(icon_path), mimetype="image/x-icon", max_age=86400)
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


# ---- GET /robots.txt --------------------------------------------------------


@blueprint.get("/robots.txt")
def robots_txt():
    base = site_base_url()
    body = render_template(
        "machine/robots.txt",
        base_url=base,
        disallowed=DISALLOWED_PATHS,
    )
    return _text_response(
        body,
        "text/plain; charset=utf-8",
        cache_control="public, max-age=3600",
    )


# ---- GET /sitemap.xml -------------------------------------------------------


def _sitemap_entries() -> list[dict[str, str | None]]:
    """Build flat sitemap entries deriving ``lastmod`` strictly from DB timestamps."""
    base = site_base_url()
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    # Newest cards first. A sitemap file holds at most 50,000 URLs, so the list is bounded.
    published_events = (
        Event.query.filter_by(status="published")
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(SITEMAP_EVENT_LIMIT)
        .all()
    )

    latest_check_by_source: dict[int, datetime] = dict(
        db.session.query(FetchRun.source_id, func.max(FetchRun.checked_at))
        .group_by(FetchRun.source_id)
        .all()
    )

    latest_source_created = max((s.created_at for s in sources if s.created_at), default=None)
    latest_any_check = max(latest_check_by_source.values(), default=None)

    def _event_lastmod(ev: Event) -> datetime | None:
        candidates = [dt for dt in (ev.updated_at, ev.published_at, ev.observed_at) if dt]
        return max(candidates) if candidates else None

    latest_event_ts = max(
        (ts for ev in published_events if (ts := _event_lastmod(ev)) is not None),
        default=None,
    )

    home_candidates = [
        dt for dt in (latest_any_check, latest_event_ts, latest_source_created) if dt
    ]
    home_lastmod = max(home_candidates) if home_candidates else None

    entries: list[dict[str, str | None]] = [
        {"loc": f"{base}/", "lastmod": _iso_utc(home_lastmod)},
        {"loc": f"{base}/events", "lastmod": _iso_utc(latest_event_ts)},
        {"loc": f"{base}/methodology", "lastmod": None},
        {"loc": f"{base}/authenticity", "lastmod": None},
        {"loc": f"{base}/glossary", "lastmod": None},
        {"loc": f"{base}/about", "lastmod": None},
    ]

    for src in sources:
        src_ts = latest_check_by_source.get(src.id) or src.created_at
        entries.append({"loc": f"{base}/sources/{src.slug}", "lastmod": _iso_utc(src_ts)})

    for ev in published_events:
        entries.append(
            {"loc": f"{base}/events/{ev.slug}", "lastmod": _iso_utc(_event_lastmod(ev))}
        )

    return entries


@blueprint.get("/sitemap.xml")
def sitemap_xml():
    body = render_template("machine/sitemap.xml", entries=_sitemap_entries())
    return _text_response(
        body,
        "application/xml; charset=utf-8",
        cache_control="public, max-age=300",
    )


# ---- GET /llms.txt & /llms-full.txt ----------------------------------------


@blueprint.get("/llms.txt")
def llms_txt():
    stats = _llms_stats()
    body = render_template("machine/llms.txt", **stats)
    return _text_response(
        body,
        "text/plain; charset=utf-8",
        cache_control="public, max-age=3600",
    )


@blueprint.get("/llms-full.txt")
@expensive_limit
def llms_full_txt():
    return _text_response(
        cached_payload("llms-full", (), _render_llms_full),
        "text/plain; charset=utf-8",
        cache_control="public, max-age=60",
    )


def _render_llms_full() -> str:
    now = utcnow()
    stats = _llms_stats()
    published_events = (
        Event.query.options(
            joinedload(Event.source),
            joinedload(Event.before_snapshot),
            joinedload(Event.after_snapshot),
        )
        .filter_by(status="published")
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(50)
        .all()
    )
    return render_template(
        "machine/llms_full.txt",
        generated_at=_iso_utc(now),
        source_rows=_source_machine_payloads(stats["sources"], now),
        event_rows=[_event_machine_payload(ev, now) for ev in published_events],
        **stats,
    )


# ---- GET /api/events.json ---------------------------------------------------


@blueprint.get("/api/events.json")
def api_events_json():
    now = utcnow()
    page = requested_page()
    raw_limit = request.args.get("limit", str(EVENTS_API_DEFAULT_LIMIT)).strip()
    if not raw_limit.isdigit() or int(raw_limit) < 1:
        abort(400)
    limit = min(int(raw_limit), EVENTS_API_MAX_LIMIT)
    published = Event.query.filter_by(status="published")
    total = cached_payload("count", ("events", ""), published.count)
    events = (
        published.options(
            joinedload(Event.source),
            joinedload(Event.before_snapshot),
            joinedload(Event.after_snapshot),
        )
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(limit)
        .offset((page - 1) * limit)
        .all()
    )
    if page > 1 and not events:
        abort(404)
    has_next = page * limit < total
    items = [
        {
            "slug": ev.slug,
            "title": ev.title,
            "summary": ev.summary,
            "significance": ev.significance,
            "signal_level": SIGNIFICANCE_TO_LEVEL.get(ev.significance),
            "confirmed_compromise": ev.significance == CONFIRMED_COMPROMISE,
            "feed": ev.feed,
            "source_slug": ev.source.slug if ev.source else None,
            "source_name": ev.source.name if ev.source else None,
            "observed_at": _iso_utc(ev.observed_at),
            "published_at": _iso_utc(ev.published_at),
            "canonical_url": canonical_url(f"/events/{ev.slug}"),
            "markdown_url": canonical_url(f"/events/{ev.slug}.md"),
            "json_url": canonical_url(f"/events/{ev.slug}.json"),
            "before_snapshot_sha256": (
                ev.before_snapshot.sha256 if ev.before_snapshot else None
            ),
            "after_snapshot_sha256": ev.after_snapshot.sha256 if ev.after_snapshot else None,
        }
        for ev in events
    ]
    return _json_response(
        {
            "schema_version": "impliednotice.events/1",
            "brand": current_app.config["BRAND_NAME"],
            "generated_at": _iso_utc(now),
            "canonical_url": canonical_url("/events"),
            "coverage_limits": COVERAGE_LIMITS,
            "count": len(items),
            "total": total,
            "page": page,
            "limit": limit,
            "next_url": (
                canonical_url("/api/events.json") + f"?page={page + 1}&limit={limit}"
                if has_next
                else None
            ),
            "events": items,
        },
        cache_control="public, max-age=60",
    )


# ---- GET /sources/<slug>.json & /sources/<slug>.md --------------------------


@blueprint.get("/sources/<slug>.json")
def source_json(slug: str):
    source = Source.query.filter_by(slug=slug).first()
    if source is None:
        abort(404)
    payload = _source_machine_payloads([source], utcnow())[0]
    return _json_response(
        payload,
        noindex=True,
        canonical_href=payload["canonical_url"],
    )


@blueprint.get("/sources/<slug>.md")
def source_markdown(slug: str):
    source = Source.query.filter_by(slug=slug).first()
    if source is None:
        abort(404)
    payload = _source_machine_payloads([source], utcnow())[0]
    body = render_template("machine/source.md", data=payload)
    return _text_response(
        body,
        "text/markdown; charset=utf-8",
        noindex=True,
        canonical_href=payload["canonical_url"],
    )


# ---- GET /events/<slug>.json & /events/<slug>.md ----------------------------


@blueprint.get("/events/<slug>.json")
def event_json(slug: str):
    # Strict editorial boundary: draft/archived events MUST 404.
    event = Event.query.filter_by(slug=slug, status="published").first()
    if event is None:
        abort(404)
    payload = _event_machine_payload(event, utcnow())
    return _json_response(
        payload,
        noindex=True,
        canonical_href=payload["canonical_url"],
    )


@blueprint.get("/events/<slug>.md")
def event_markdown(slug: str):
    # Strict editorial boundary: draft/archived events MUST 404.
    event = Event.query.filter_by(slug=slug, status="published").first()
    if event is None:
        abort(404)
    payload = _event_machine_payload(event, utcnow())
    body = render_template("machine/event.md", data=payload)
    return _text_response(
        body,
        "text/markdown; charset=utf-8",
        noindex=True,
        canonical_href=payload["canonical_url"],
    )
