"""Batched per-source summaries plus posture, baseline and review-backlog computation."""

import base64
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import aliased
from sqlalchemy.orm.attributes import set_committed_value

from apps import db
from apps.collector.thumbprint import PUBLIC_JWK_FIELDS, format_key_label
from apps.models import Event, FetchRun, ObservedKey, Snapshot, Source
from apps.public.helpers import _dt_to_iso, _format_duration_compact
from apps.public.signals import (
    BASELINE_MATURE_SHARE,
    CONFIRMED_COMPROMISE,
    SIGNAL_BY_CODE,
    SIGNIFICANCE_TO_LEVEL,
    baseline_signal,
    evaluate_signal_level,
    get_source_profile,
)
from apps.public.source_metrics import _format_source_metric
from apps.public.strength import measure_strength

# Draft significances a reviewer has to act on; routine drafts need no decision.
REVIEWABLE_SIGNIFICANCE = ("notable", "watch", "urgent")


SIGNAL_LEVEL_INDEX = {"0": 0, "1": 1, "2": 2}
COLLECTION_LABELS = {
    "current": "Current",
    "overdue": "Check overdue",
    "failing": "Check failed",
    "awaiting": "Awaiting initial checks",
}


RECENT_RUN_COUNT = 24


_EDGE_RUNS = ("latest_run", "first_ok", "latest_ok", "last_change_run")


def _collection_status(run: FetchRun | None, now: datetime) -> str:
    if run is None:
        return "awaiting"
    if run.outcome == "error":
        return "failing"
    if run.next_due_at is not None and run.next_due_at < now - timedelta(minutes=15):
        return "overdue"
    return "current"


def _event_signal_rank(event: Event) -> tuple[int, datetime, int]:
    code = SIGNIFICANCE_TO_LEVEL.get(event.significance)
    return (SIGNAL_LEVEL_INDEX.get(code, -1), event.observed_at, event.id)


@dataclass
class _SourceFacts:
    """Everything the batched queries learned about one source."""

    latest_run: FetchRun | None = None
    first_ok: FetchRun | None = None
    latest_ok: FetchRun | None = None
    last_change_run: FetchRun | None = None
    outcome_counts: dict[str, int] = field(default_factory=dict)
    active_keys: list[ObservedKey] = field(default_factory=list)
    signal_events: list[Event] = field(default_factory=list)
    recent_runs: list[Any] = field(default_factory=list)


def _run_pick(column: str, *, mode: str = "any", newest: bool = True, offset: int = 0):
    """Correlated per-source scalar subquery, answered from the fetch_runs composite indexes."""
    run = aliased(FetchRun)
    query = select(getattr(run, column)).where(run.source_id == Source.id)
    if mode == "ok":
        query = query.where(run.outcome != "error")
    elif mode == "changed":
        query = query.where(run.outcome == "ok_changed")
    order = (run.checked_at.desc(), run.id.desc()) if newest else (run.checked_at, run.id)
    return query.order_by(*order).offset(offset).limit(1).correlate(Source).scalar_subquery()


def _attach_snapshots(runs: list[FetchRun]) -> None:
    """Load the runs' snapshots in one query so nothing lazy-loads per source."""
    ids = {run.snapshot_id for run in runs if run.snapshot_id}
    found = Snapshot.query.filter(Snapshot.id.in_(ids)).all() if ids else []
    snapshots = {snap.id: snap for snap in found}
    for run in runs:
        set_committed_value(run, "snapshot", snapshots.get(run.snapshot_id))


def _load_edge_runs(facts: dict[int, _SourceFacts]) -> dict[int, datetime | None]:
    """Fill each source's newest, first-ok, latest-ok and last-change runs.

    Returns the ``checked_at`` of each source's 24th-newest run (None when it has fewer).
    """
    rows = db.session.execute(
        select(
            Source.id,
            _run_pick("id").label("latest_run"),
            _run_pick("id", mode="ok", newest=False).label("first_ok"),
            _run_pick("id", mode="ok").label("latest_ok"),
            _run_pick("id", mode="changed").label("last_change_run"),
            _run_pick("checked_at", offset=RECENT_RUN_COUNT - 1).label("recent_cutoff"),
        ).where(Source.id.in_(facts))
    ).all()
    run_ids = {getattr(row, name) for row in rows for name in _EDGE_RUNS} - {None}
    runs = (
        {run.id: run for run in FetchRun.query.filter(FetchRun.id.in_(run_ids))}
        if run_ids
        else {}
    )
    _attach_snapshots(list(runs.values()))
    for row in rows:
        for name in _EDGE_RUNS:
            setattr(facts[row.id], name, runs.get(getattr(row, name)))
    return {row.id: row.recent_cutoff for row in rows}


def _load_recent_runs(
    facts: dict[int, _SourceFacts], cutoffs: dict[int, datetime | None]
) -> None:
    """Latest runs per source in one query: one index range per source, OR-ed together."""
    ranges = [
        FetchRun.source_id == source_id
        if cutoff is None
        else and_(FetchRun.source_id == source_id, FetchRun.checked_at >= cutoff)
        for source_id, cutoff in cutoffs.items()
    ]
    rows = (
        db.session.query(
            FetchRun.id,
            FetchRun.source_id,
            FetchRun.checked_at,
            FetchRun.outcome,
            FetchRun.http_status,
        )
        .filter(or_(*ranges))
        .order_by(FetchRun.source_id, FetchRun.checked_at, FetchRun.id)
    )
    for row in rows:
        facts[row.source_id].recent_runs.append(row)
    for item in facts.values():
        # Runs sharing the cutoff timestamp can push a source past the limit.
        del item.recent_runs[:-RECENT_RUN_COUNT]


def _load_source_facts(
    sources: list[Source], now: datetime, *, include_recent_runs: bool
) -> dict[int, _SourceFacts]:
    """A fixed number of queries for any number of sources."""
    facts = {source.id: _SourceFacts() for source in sources}
    cutoffs = _load_edge_runs(facts)
    counts = (
        db.session.query(FetchRun.source_id, FetchRun.outcome, func.count(FetchRun.id))
        .filter(FetchRun.source_id.in_(facts))
        .group_by(FetchRun.source_id, FetchRun.outcome)
    )
    for source_id, outcome, count in counts:
        facts[source_id].outcome_counts[outcome] = count
    keys = ObservedKey.query.filter(
        ObservedKey.source_id.in_(facts), ObservedKey.status == "active"
    ).order_by(ObservedKey.first_seen_at.desc(), ObservedKey.id.desc())
    for key in keys:
        facts[key.source_id].active_keys.append(key)
    events = Event.query.filter(
        Event.source_id.in_(facts),
        Event.status == "published",
        Event.observed_at >= now - timedelta(days=14),
        Event.significance.in_(
            [tag for tag, code in SIGNIFICANCE_TO_LEVEL.items() if code != "0"]
        ),
    )
    for event in events:
        facts[event.source_id].signal_events.append(event)
    if include_recent_runs:
        _load_recent_runs(facts, cutoffs)
    return facts


def _source_summaries(
    sources: list[Source],
    now: datetime,
    *,
    include_key_previews: bool = False,
    include_recent_runs: bool = False,
) -> list[dict]:
    if not sources:
        return []
    facts = _load_source_facts(sources, now, include_recent_runs=include_recent_runs)
    return [
        _summarise_source(source, now, facts[source.id], include_key_previews)
        for source in sources
    ]


def _source_summary(source: Source, now: datetime, *, include_key_previews: bool = False) -> dict:
    return _source_summaries([source], now, include_key_previews=include_key_previews)[0]


def _summarise_source(
    source: Source, now: datetime, facts: _SourceFacts, include_key_previews: bool
) -> dict:
    latest_run, first_ok, latest_ok = facts.latest_run, facts.first_ok, facts.latest_ok
    active_keys = facts.active_keys
    outcome_counts = facts.outcome_counts
    total_checks = sum(outcome_counts.values())
    error_checks = outcome_counts.get("error", 0)
    change_count = outcome_counts.get("ok_changed", 0)
    last_change_run = facts.last_change_run if change_count else None

    if first_ok is None:
        stability_label = "Not yet observed"
    elif change_count == 0 or last_change_run is None:
        tracked_for = _format_duration_compact(latest_ok.checked_at - first_ok.checked_at)
        stability_label = f"No changes observed since tracking began ({tracked_for} of checks)"
    else:
        steady_for = _format_duration_compact(latest_ok.checked_at - last_change_run.checked_at)
        noun = "change" if change_count == 1 else "changes"
        since_date = first_ok.checked_at.strftime("%Y-%m-%d")
        stability_label = (
            f"No further change observed for {steady_for} "
            f"({change_count} {noun} since {since_date})"
        )

    history_days = (latest_ok.checked_at - first_ok.checked_at).days if first_ok else 0
    baseline_mature = bool(first_ok and history_days >= source.baseline_days_required)
    baseline_pct = min(
        100,
        int(round((history_days / max(1, source.baseline_days_required)) * 100)) if first_ok else 0,
    )

    recent_notable_event = max(facts.signal_events, key=_event_signal_rank, default=None)
    collection_status = _collection_status(latest_run, now)
    signal = evaluate_signal_level(
        latest_run, recent_notable_event, has_observations=bool(first_ok)
    )
    profile = get_source_profile(source.slug)

    key_shapes = sorted(
        {
            format_key_label(
                {
                    "kty": k.kty,
                    "key_size": k.key_size,
                    "curve": k.curve,
                    "alg": k.alg,
                }
            )
            for k in active_keys
        }
    )

    metric_label, metric_value, metric_detail = _format_source_metric(
        source, active_keys, key_shapes, latest_ok
    )
    return {
        "source": source,
        "profile": profile,
        "signal": signal,
        "collection_status": collection_status,
        "collection_label": COLLECTION_LABELS[collection_status],
        "latest_run": latest_run,
        "latest_ok": latest_ok,
        "first_ok": first_ok,
        "active_keys": active_keys,
        "key_previews": (
            [_describe_key_for_popover(key, now) for key in active_keys]
            if include_key_previews
            else []
        ),
        "key_shapes": key_shapes,
        "metric_label": metric_label,
        "metric_value": metric_value,
        "metric_detail": metric_detail,
        "total_checks": total_checks,
        "error_checks": error_checks,
        "change_count": change_count,
        "last_change_run": last_change_run,
        "stability_label": stability_label,
        "history_days": history_days,
        "baseline_mature": baseline_mature,
        "baseline_building": source.enabled and not baseline_mature,
        "baseline_pct": baseline_pct,
        "status_badge": signal["badge"],
        "status_label": (
            f"{signal['code']} · {signal['name']}" if signal["code"] is not None
            else COLLECTION_LABELS[collection_status]
        ),
        "recent_runs": facts.recent_runs,
    }


def _baseline_progress(all_summaries: list[dict[str, Any]]) -> dict[str, Any]:
    """How many monitored sources have enough history for cadence judgements."""
    watched = [s for s in all_summaries if not s["profile"].get("is_control")]
    mature = sum(1 for s in watched if s["baseline_mature"])
    return {
        "mature": mature,
        "total": len(watched),
        "established": bool(watched) and mature >= BASELINE_MATURE_SHARE * len(watched),
    }


def _review_backlog(now: datetime) -> dict[str, Any]:
    """Aggregate count of detector candidates awaiting human review.

    Deliberately public: without it a quiet headline cannot be told apart from an
    unreviewed queue. Only the count and age are exposed, never a draft's content.
    """
    pending, oldest = (
        db.session.query(func.count(Event.id), func.min(Event.created_at))
        .filter(Event.status == "draft", Event.significance.in_(REVIEWABLE_SIGNIFICANCE))
        .one()
    )
    return {
        "pending": pending,
        "oldest_pending_at": _dt_to_iso(oldest) if oldest else None,
        "oldest_pending_days": (now - oldest).days if oldest else None,
    }


def _compute_overall_posture(
    all_summaries: list[dict[str, Any]],
    now: datetime,
) -> dict[str, Any]:
    """Compute overall editorial signal (including cross-operator alerts) & collection health."""
    counts = Counter(item["collection_status"] for item in all_summaries)
    collection_health = {key: counts[key] for key in COLLECTION_LABELS}

    recent_alerts = (
        Event.query.filter(
            Event.status == "published",
            Event.observed_at >= now - timedelta(days=14),
        )
        .order_by(Event.observed_at.desc(), Event.id.desc())
        .all()
    )
    active_alerts = sorted(
        (ev for ev in recent_alerts if SIGNIFICANCE_TO_LEVEL.get(ev.significance) in ("1", "2")),
        key=_event_signal_rank,
        reverse=True,
    )
    confirmed_notices = [ev for ev in recent_alerts if ev.significance == CONFIRMED_COMPROMISE]

    baseline = _baseline_progress(all_summaries)
    if active_alerts:
        overall_signal = SIGNAL_BY_CODE[SIGNIFICANCE_TO_LEVEL[active_alerts[0].significance]]
    elif collection_health["current"] and not baseline["established"]:
        overall_signal = baseline_signal(baseline["mature"], baseline["total"])
    elif collection_health["current"]:
        overall_signal = SIGNAL_BY_CODE["0"]
    elif collection_health["awaiting"] == len(all_summaries):
        overall_signal = {
            "code": None,
            "name": "Awaiting Initial Checks",
            "badge": "awaiting",
            "summary": (
                "Monitoring is configured, but no scheduled checks have completed yet."
            ),
        }
    else:
        overall_signal = {
            "code": None,
            "name": "No current checks",
            "badge": "awaiting",
            "summary": "See Collection Health for delayed or failed checks.",
        }

    return {
        "overall_signal": overall_signal,
        "collection_health": collection_health,
        "baseline": baseline,
        "review_backlog": _review_backlog(now),
        "active_alerts": active_alerts,
        "confirmed_notices": confirmed_notices,
    }


def _describe_key_for_popover(k: ObservedKey, now: datetime) -> dict[str, Any]:
    """Build rich public-key metadata for hover/focus/click-pinned popovers."""
    stored = k.jwk_public_json
    jwk = {key: stored[key] for key in sorted(PUBLIC_JWK_FIELDS & stored.keys())} if (
        isinstance(stored, dict)
    ) else {}
    shape = format_key_label(
        {"kty": k.kty, "key_size": k.key_size, "curve": k.curve, "alg": k.alg}
    )
    observed_age = _format_duration_compact(now - k.first_seen_at)
    cert_not_before, cert_not_after = _parse_x5c_bounds(jwk)

    cert_age = None
    if cert_not_before is not None:
        cert_age = f"{_format_duration_compact(now - cert_not_before)} old"

    cert_expiry = None
    if cert_not_after is not None:
        if cert_not_after >= now:
            cert_expiry = f"expires in {_format_duration_compact(cert_not_after - now)}"
        else:
            cert_expiry = f"expired {_format_duration_compact(now - cert_not_after)} ago"

    material_label = "Public JWK"
    material_preview = ""
    if k.kty == "RSA" and jwk.get("n"):
        material_label = "RSA Modulus (n)"
        exp = jwk.get("e")
        material_preview = f"n={jwk['n']}" + (f"\ne={exp}" if exp else "")
    elif k.kty == "EC" and jwk.get("x") and jwk.get("y"):
        material_label = f"EC Coordinates ({k.curve or jwk.get('crv') or 'EC'})"
        material_preview = f"x={jwk['x']}\ny={jwk['y']}"
    elif jwk.get("x"):
        material_label = f"Public Key ({k.curve or jwk.get('crv') or k.kty})"
        material_preview = f"x={jwk['x']}"
    elif jwk:
        material_preview = json.dumps(jwk, separators=(",", ":"))[:420]

    return {
        "id": k.id,
        "thumbprint": k.thumbprint,
        "kid": k.kid or "—",
        "shape": shape,
        "kty": k.kty,
        "alg": k.alg or "—",
        "status": k.status,
        "first_seen_at": k.first_seen_at,
        "observed_age": observed_age,
        "cert_not_before": _dt_to_iso(cert_not_before),
        "cert_not_after": _dt_to_iso(cert_not_after),
        "cert_age": cert_age,
        "cert_expiry": cert_expiry,
        "material_label": material_label,
        "material_preview": material_preview,
    }


def _parse_x5c_bounds(jwk_public_json: Any) -> tuple[datetime | None, datetime | None]:
    """Extract (notBefore, notAfter) UTC datetimes from JWK x5c[0] DER cert if present."""
    if not isinstance(jwk_public_json, dict):
        return (None, None)
    x5c = jwk_public_json.get("x5c")
    if not isinstance(x5c, list) or not x5c or not isinstance(x5c[0], str):
        return (None, None)
    try:
        der = base64.b64decode(x5c[0])
        cert = x509.load_der_x509_certificate(der)
        not_before = cert.not_valid_before_utc.replace(tzinfo=None)
        not_after = cert.not_valid_after_utc.replace(tzinfo=None)
        return (not_before, not_after)
    except Exception:  # noqa: BLE001
        return (None, None)


def _source_strength(summary: dict) -> dict:
    run = summary["latest_ok"]
    snapshot = run.snapshot.parsed_json if run and run.snapshot else None
    return measure_strength(summary["source"].kind, snapshot)
