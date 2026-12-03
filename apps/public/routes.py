"""Public page routes: home, sources, check log, events, methodology, glossary."""

from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from flask import Blueprint, abort, jsonify, make_response, render_template, request, session
from sqlalchemy.orm import joinedload

from apps import db
from apps.collector.thumbprint import format_key_label
from apps.models import (
    Event,
    EventRevision,
    EvidenceItem,
    FetchRun,
    ObservedKey,
    Snapshot,
    Source,
    utcnow,
)
from apps.public.glossary import GLOSSARY_CATEGORIES, GLOSSARY_TAGS, load_glossary_entries
from apps.public.helpers import (
    FEED_LABELS,
    archive_totals,
    cached_payload,
    paginate,
    requested_page,
)
from apps.public.replicate import _build_replicate_guide
from apps.public.signals import (
    CONFIRMED_COMPROMISE,
    SIGNAL_BY_CODE,
    SIGNAL_LEVELS,
    SIGNIFICANCE_TO_LEVEL,
    TAXONOMY_FILTERS,
    get_source_profile,
)
from apps.public.strength import measure_strength
from apps.public.summaries import (
    _compute_overall_posture,
    _describe_key_for_popover,
    _source_strength,
    _source_summaries,
    _source_summary,
)

blueprint = Blueprint("public", __name__)


# Check listings show the source name and snapshot address only.
_RUN_LIST_OPTIONS = (
    joinedload(FetchRun.source),
    joinedload(FetchRun.snapshot).load_only(Snapshot.sha256),
)


CHECK_OUTCOMES = ("ok_baseline", "ok_unchanged", "ok_not_modified", "ok_changed", "error")


EVENTS_PER_PAGE = 25


_PUBLIC_REVISION_LABELS = {
    "edit": "Edited",
    "publish": "Republished",
    "unpublish": "Withdrawn to draft",
    "archive": "Archived",
}


@blueprint.context_processor
def signal_badge_context():
    return {"signal_by_code": SIGNAL_BY_CODE, "significance_to_level": SIGNIFICANCE_TO_LEVEL}


def _build_key_timeline(keys: list[ObservedKey], now: datetime) -> dict:
    """Compute normalised horizontal bar positions (0..100%) for an inline SVG timeline."""
    if not keys:
        return {"bars": [], "window_start": now, "window_end": now}

    earliest = min(k.first_seen_at for k in keys)
    # Give at least a 1-hour span so day-1 observations still render readable bars.
    window_end = now
    span_seconds = max(3600.0, (window_end - earliest).total_seconds())
    window_start = window_end - timedelta(seconds=span_seconds)

    bars = []
    for k in keys:
        start_s = max(0.0, (k.first_seen_at - window_start).total_seconds())
        end_dt = k.retired_at if (k.status == "retired" and k.retired_at) else window_end
        raw_end_s = (end_dt - window_start).total_seconds()
        end_s = min(span_seconds, max(start_s + span_seconds * 0.015, raw_end_s))
        left_pct = (start_s / span_seconds) * 100.0
        width_pct = max(1.5, ((end_s - start_s) / span_seconds) * 100.0)
        bars.append(
            {
                "key": k,
                "label": format_key_label(
                    {"kty": k.kty, "key_size": k.key_size, "curve": k.curve, "alg": k.alg}
                ),
                "left_pct": round(left_pct, 2),
                "width_pct": round(min(100.0 - left_pct, width_pct), 2),
            }
        )

    return {"bars": bars, "window_start": window_start, "window_end": window_end}


def _taxonomy_filter(name: str) -> str:
    """A known taxonomy value, "" for no filter, or one shared marker for anything else."""
    value = request.args.get(name, "").strip().lower()
    if not value or value in {known for known, _label in TAXONOMY_FILTERS[name]}:
        return value
    return "unknown"


def _recent_checks(limit: int) -> list[FetchRun]:
    return (
        FetchRun.query.options(*_RUN_LIST_OPTIONS)
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
        .limit(limit)
        .all()
    )


@blueprint.get("/")
def index():
    filters = tuple(_taxonomy_filter(name) for name in ("sector", "region", "role"))
    if session.get("_flashes"):
        return _render_index(*filters)
    return cached_payload("index", filters, lambda: _render_index(*filters))


def _render_index(sector_filter: str, region_filter: str, role_filter: str) -> str:
    now = utcnow()
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    all_summaries = _source_summaries(
        sources, now, include_key_previews=True, include_recent_runs=True
    )

    posture_groups = {key: [] for key in FEED_LABELS}
    summaries = []
    for item in all_summaries:
        prof = item["profile"]
        if sector_filter and prof.get("sector") != sector_filter:
            continue
        if region_filter and prof.get("region") != region_filter:
            continue
        if role_filter and role_filter not in (prof.get("roles") or []):
            continue
        summaries.append(item)
        posture_groups.setdefault(item["source"].feed, []).append(item)

    published_events = (
        Event.query.filter_by(status="published")
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(12)
        .all()
    )
    recent_checks = _recent_checks(12)
    totals = archive_totals()

    feed_groups = [
        (
            "sign-ins",
            "Sign-Ins & Identity Providers (OIDC / JWKS)",
            "Global, sovereign, frontier AI, and scientific research IdPs tracked by RFC 7638 "
            "thumbprint.",
        ),
        (
            "certificates",
            "Certificates & WebPKI Governance",
            "Mozilla OneCRL revocations, Chrome & Apple CT logs, Let's Encrypt & GTS ACME "
            "directories, and CCADB root records.",
        ),
        (
            "secure-connections",
            "Secure Connections (TLS 1.3 & SSH KEX Post-Quantum Negotiation)",
            "Verified TLS 1.3 and unauthenticated SSH KEXINIT probes watching ML-KEM, "
            "NTRU-Prime, leaf keys, and ciphers.",
        ),
        (
            "dnssec",
            "Sovereign & Root DNSSEC",
            "DNSKEY, DS, and signed SOA records tracking key rollovers, "
            "algorithm changes, and keys observed signing zone records.",
        ),
    ]
    grouped_summaries = []
    seen_feeds = set()
    for feed_key, feed_title, feed_desc in feed_groups:
        seen_feeds.add(feed_key)
        items = [s for s in summaries if s["source"].feed == feed_key]
        if items:
            grouped_summaries.append(
                {"key": feed_key, "title": feed_title, "desc": feed_desc, "sources": items}
            )
    for item in summaries:
        fk = item["source"].feed
        if fk not in seen_feeds:
            seen_feeds.add(fk)
            extra_items = [s for s in summaries if s["source"].feed == fk]
            grouped_summaries.append(
                {
                    "key": fk,
                    "title": FEED_LABELS.get(fk, fk.replace("-", " ").title()),
                    "desc": "Monitored public cryptographic endpoints.",
                    "sources": extra_items,
                }
            )

    posture = _compute_overall_posture(all_summaries, now)
    overall_signal = posture["overall_signal"]
    collection_health = posture["collection_health"]
    active_alerts = posture["active_alerts"]

    active_feeds_count = len({item["source"].feed for item in all_summaries})
    cluster_keys = {
        item["profile"].get("operator_org") or item["source"].operator for item in all_summaries
    }
    escalated_cluster_keys = {
        item["profile"].get("operator_org") or item["source"].operator
        for item in all_summaries
        if item["signal"]["code"] in ("1", "2")
    }
    escalated_clusters = len(escalated_cluster_keys)
    for ev in active_alerts:
        if ev.source_id is None and isinstance(ev.diff_data, dict):
            cc = ev.diff_data.get("independent_cluster_count") or len(
                ev.diff_data.get("clusters") or []
            )
            if isinstance(cc, int) and cc > escalated_clusters:
                escalated_clusters = cc
    last_ping_at = recent_checks[0].checked_at if recent_checks else None
    dnssec_findings = []
    for item in all_summaries:
        if item["source"].kind != "dnssec_doh":
            continue
        strength = _source_strength(item)
        for metric in ("dnssec_signing", "dnssec_published"):
            score = strength.get(metric)
            if score and score["bits"] < score["benchmark_bits"]:
                dnssec_findings.append({
                    "source": item["source"],
                    "score": score,
                    "verified": metric == "dnssec_signing",
                    "collection_label": item["collection_label"],
                })
                break

    return render_template(
        "public/index.html",
        summaries=summaries,
        total_sources=len(all_summaries),
        grouped_summaries=grouped_summaries,
        posture_groups=posture_groups,
        dnssec_findings=dnssec_findings,
        feed_labels=FEED_LABELS,
        taxonomy_filters=TAXONOMY_FILTERS,
        active_filters={
            "sector": sector_filter,
            "region": region_filter,
            "role": role_filter,
        },
        overall_signal=overall_signal,
        collection_health=collection_health,
        baseline=posture["baseline"],
        review_backlog=posture["review_backlog"],
        active_alerts=active_alerts,
        confirmed_notices=posture["confirmed_notices"],
        signal_levels=SIGNAL_LEVELS,
        active_feeds_count=active_feeds_count,
        total_clusters=len(cluster_keys),
        escalated_clusters=escalated_clusters,
        last_ping_at=last_ping_at,
        published_events=published_events,
        recent_checks=recent_checks,
        total_checks=totals["checks"],
        total_snapshots=totals["snapshots"],
        now=now,
    )


@blueprint.get("/sources/<slug>")
def source_detail(slug: str):
    source = Source.query.filter_by(slug=slug).first()
    if source is None:
        abort(404)
    requested_page()

    now = utcnow()
    summary = _source_summary(source, now)
    all_keys = (
        # Pending and transient sightings are unconfirmed and stay off the public lists.
        ObservedKey.query.filter_by(source_id=source.id)
        .filter(ObservedKey.status.in_(("active", "retired")))
        .order_by(ObservedKey.status.asc(), ObservedKey.first_seen_at.desc())
        .all()
    )
    active_keys = [k for k in all_keys if k.status == "active"]
    retired_keys = [k for k in all_keys if k.status == "retired"]
    key_preview_map = {k.id: _describe_key_for_popover(k, now) for k in all_keys}
    timeline = _build_key_timeline(all_keys, now)

    checks_page = paginate(
        FetchRun.query.options(*_RUN_LIST_OPTIONS)
        .filter_by(source_id=source.id)
        .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc()),
        30,
        ("source-checks", source.id),
    )

    published_events = (
        Event.query.filter_by(source_id=source.id, status="published")
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .limit(20)
        .all()
    )
    confirmed_notices = [
        ev for ev in published_events if ev.significance == CONFIRMED_COMPROMISE
    ]
    replicate_guide = _build_replicate_guide(source)
    latest_run = summary["latest_ok"]
    snapshot = latest_run.snapshot if latest_run else None

    return render_template(
        "public/source_detail.html",
        source=source,
        summary=summary,
        signal_levels=SIGNAL_LEVELS,
        active_keys=active_keys,
        retired_keys=retired_keys,
        key_preview_map=key_preview_map,
        timeline=timeline,
        checks_page=checks_page,
        confirmed_notices=confirmed_notices,
        published_events=published_events,
        replicate_guide=replicate_guide,
        strength=measure_strength(source.kind, snapshot.parsed_json if snapshot else None),
        evidence_snapshot=snapshot,
        now=now,
    )


@blueprint.get("/checks")
def checks_log():
    source_slug = request.args.get("source", "").strip()
    outcome = request.args.get("outcome", "").strip()
    if outcome and outcome not in CHECK_OUTCOMES:
        abort(404)

    query = FetchRun.query.options(*_RUN_LIST_OPTIONS)
    selected_source = None
    if source_slug:
        selected_source = Source.query.filter_by(slug=source_slug).first()
        if selected_source is None:
            abort(404)
        query = query.filter_by(source_id=selected_source.id)
    if outcome:
        query = query.filter_by(outcome=outcome)

    checks_page = paginate(
        query.order_by(FetchRun.checked_at.desc(), FetchRun.id.desc()),
        40,
        ("checks", selected_source.id if selected_source else None, outcome),
    )
    sources = Source.query.order_by(Source.id.asc()).all()

    return render_template(
        "public/checks.html",
        checks_page=checks_page,
        sources=sources,
        selected_source=source_slug,
        selected_outcome=outcome,
    )


@blueprint.get("/checks/<int:run_id>")
def check_detail(run_id: int):
    run = db.get_or_404(FetchRun, run_id)
    evidence_items = (
        EvidenceItem.query.options(joinedload(EvidenceItem.blob))
        .filter_by(fetch_run_id=run.id)
        .order_by(EvidenceItem.id)
        .all()
    )
    return render_template("public/check_detail.html", run=run, evidence_items=evidence_items)


@blueprint.get("/events")
def events_list():
    feed = request.args.get("feed", "").strip()
    if feed and feed not in FEED_LABELS:
        abort(404)
    query = Event.query.options(joinedload(Event.source)).filter_by(status="published")
    if feed:
        query = query.filter_by(feed=feed)
    events_page = paginate(
        query.order_by(Event.observed_at.desc(), Event.id.desc()),
        EVENTS_PER_PAGE,
        ("events", feed),
    )
    response = make_response(
        render_template(
            "public/events.html",
            events=events_page.items,
            events_page=events_page,
            selected_feed=feed,
        )
    )
    response.headers["Cache-Control"] = "public, max-age=60"
    return response


def public_event_revisions(event: Event) -> list[dict[str, Any]]:
    """Dates and actions of changes made after first publication. Never reviewer names."""
    rows = (
        db.session.query(EventRevision.revised_at, EventRevision.action)
        .filter_by(event_id=event.id)
        .order_by(EventRevision.id)
        .all()
    )
    first_publish = next((i for i, row in enumerate(rows) if row.action == "publish"), None)
    if first_publish is None:
        return []
    return [
        {
            "revised_at": row.revised_at,
            "action": row.action,
            "label": _PUBLIC_REVISION_LABELS.get(row.action, "Revised"),
        }
        for row in rows[first_publish + 1 :]
    ]


@blueprint.get("/events/<slug>")
def event_detail(slug: str):
    event = Event.query.filter_by(slug=slug, status="published").first()
    if event is None:
        abort(404)
    return render_template(
        "public/event_detail.html", event=event, revisions=public_event_revisions(event)
    )


@blueprint.get("/methodology")
def methodology():
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    profiles = {s.slug: get_source_profile(s.slug) for s in sources}
    return render_template(
        "public/methodology.html",
        sources=sources,
        profiles=profiles,
        signal_levels=SIGNAL_LEVELS,
    )


@blueprint.get("/about")
def about():
    return render_template("public/about.html")


@blueprint.get("/glossary")
def glossary():
    entries = load_glossary_entries()
    counts = Counter(item["category"] for item in entries)
    categories = [
        {**cat, "count": counts.get(cat["key"], 0)}
        for cat in GLOSSARY_CATEGORIES
    ]
    tag_counts = Counter(t for item in entries for t in item["tags"])
    tags = [
        {**tag, "count": tag_counts.get(tag["key"], 0)}
        for tag in GLOSSARY_TAGS
    ]
    return render_template(
        "public/glossary.html",
        categories=categories,
        tags=tags,
        entries=entries,
    )


@blueprint.get("/api/glossary.json")
def api_glossary():
    entries = load_glossary_entries()
    resp = jsonify(
        schema_version="impliednotice.glossary/1",
        categories=[
            {
                "key": cat["key"],
                "label": cat["label"],
                "description": cat["description"],
            }
            for cat in GLOSSARY_CATEGORIES
        ],
        tags=[
            {
                "key": tag["key"],
                "label": tag["label"],
                "slug": tag["slug"],
                "description": tag["description"],
            }
            for tag in GLOSSARY_TAGS
        ],
        entries=[
            {
                "slug": item["slug"],
                "term": item["term"],
                "aliases": item["aliases"],
                "expansion": item["expansion"],
                "category": item["category"],
                "category_label": item["category_label"],
                "tags": item["tags"],
                "tag_labels": [t["label"] for t in item["tag_items"]],
                "short": item["short"],
                "url": f"/glossary#{item['slug']}",
            }
            for item in entries
        ],
    )
    resp.headers["Cache-Control"] = "public, max-age=3600"
    return resp
