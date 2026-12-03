"""`/api/charts.json` and the builders for its figures."""

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from flask import abort, current_app, jsonify, request

from apps import db, expensive_limit
from apps.collector.thumbprint import format_key_label
from apps.models import FetchRun, ObservedKey, Snapshot, Source, utcnow
from apps.public.algorithm_charts import _build_algorithm_history, _build_algorithm_posture_payload
from apps.public.change_timeline import build_change_timeline
from apps.public.helpers import FEED_LABELS, _dt_to_iso, _dt_to_ms, cached_payload
from apps.public.rotation_cadence import build_rotation_cadence
from apps.public.routes import blueprint
from apps.public.strength import build_algorithm_mix
from apps.public.summaries import (
    SIGNAL_LEVEL_INDEX,
    _parse_x5c_bounds,
    _source_strength,
    _source_summaries,
)


def _parse_onecrl_created(value: Any) -> datetime | None:
    """Parse OneCRL record `created` timestamp (ISO-8601 or epoch) into naive UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        secs = value / 1000.0 if value > 1e11 else float(value)
        try:
            return datetime.fromtimestamp(secs, timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(raw[:10], fmt)
        except ValueError:
            continue
    return None


def _build_posture_matrix_payload(summaries: list[dict[str, Any]]) -> dict[str, Any]:
    """Group live sources by (feed, operator) for a clickable ECharts Posture Matrix."""
    preferred_feed_order = ["dnssec", "secure-connections", "certificates", "sign-ins"]
    present_feeds = {item["source"].feed for item in summaries}
    ordered_feeds = [f for f in preferred_feed_order if f in present_feeds]
    for item in summaries:
        fk = item["source"].feed
        if fk not in ordered_feeds:
            ordered_feeds.append(fk)

    operators: list[str] = []
    for item in summaries:
        op = item["source"].operator
        if op not in operators:
            operators.append(op)

    feed_idx = {fk: idx for idx, fk in enumerate(ordered_feeds)}
    op_idx = {op: idx for idx, op in enumerate(operators)}

    buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in summaries:
        key = (item["source"].feed, item["source"].operator)
        buckets.setdefault(key, []).append(item)

    cells: list[dict[str, Any]] = []
    for (fk, op), items in buckets.items():
        ranked = sorted(
            items,
            key=lambda it: (
                SIGNAL_LEVEL_INDEX.get(it["signal"]["code"], -1),
                it["collection_status"] == "current",
                it["source"].id,
            ),
            reverse=True,
        )
        primary = ranked[0]
        src = primary["source"]
        level_num = SIGNAL_LEVEL_INDEX.get(primary["signal"]["code"])
        metric_text = f"{primary['metric_label']}: {primary['metric_value']}"
        if primary["metric_detail"]:
            metric_text = f"{metric_text} ({primary['metric_detail']})"
        latest_run = primary["latest_run"]
        cells.append(
            {
                "x": op_idx[op],
                "y": feed_idx[fk],
                "feed": fk,
                "feed_label": FEED_LABELS.get(fk, fk.replace("-", " ").title()),
                "operator": op,
                "level": level_num,
                "signal_code": primary["signal"]["code"],
                "slug": src.slug,
                "name": src.name,
                "metric": metric_text,
                "metric_label": primary["metric_label"],
                "metric_value": primary["metric_value"],
                "metric_detail": primary["metric_detail"],
                "status_label": primary["status_label"],
                "status_badge": primary["status_badge"],
                "collection_status": primary["collection_status"],
                "baseline_building": primary["baseline_building"],
                "last_checked": _dt_to_iso(latest_run.checked_at) if latest_run else None,
                "sources": [
                    {
                        "slug": it["source"].slug,
                        "name": it["source"].name,
                        "level": SIGNAL_LEVEL_INDEX.get(it["signal"]["code"]),
                        "status_badge": it["status_badge"],
                        "status_label": it["status_label"],
                        "collection_status": it["collection_status"],
                        "baseline_building": it["baseline_building"],
                        "strength": (
                            _source_strength(it) if it["collection_status"] == "current" else {}
                        ),
                        "metric": (
                            f"{it['metric_label']}: {it['metric_value']}"
                            + (f" ({it['metric_detail']})" if it["metric_detail"] else "")
                        ),
                    }
                    for it in ranked
                ],
            }
        )

    return {
        "feeds": [
            {"key": fk, "label": FEED_LABELS.get(fk, fk.replace("-", " ").title())}
            for fk in ordered_feeds
        ],
        "operators": operators,
        "cells": cells,
    }


def _build_key_gantt_payload(now: datetime) -> dict[str, Any]:
    """Build observed key lifespans and earlier certificate validity dates where available."""
    rows = (
        db.session.query(ObservedKey, Source)
        .join(Source, ObservedKey.source_id == Source.id)
        .filter(Source.enabled.is_(True))
        .order_by(Source.id.asc(), ObservedKey.first_seen_at.asc(), ObservedKey.id.asc())
        .all()
    )

    sources_seen: list[dict[str, str]] = []
    source_slugs_seen: set[str] = set()
    bars: list[dict[str, Any]] = []
    x5c_count = 0

    for key, src in rows:
        if src.slug not in source_slugs_seen:
            source_slugs_seen.add(src.slug)
            sources_seen.append({"slug": src.slug, "name": src.name, "operator": src.operator})

        not_before, not_after = _parse_x5c_bounds(key.jwk_public_json)
        from_x5c = False
        start_dt = key.first_seen_at
        if not_before is not None and not_before < key.first_seen_at:
            start_dt = not_before
            from_x5c = True
            x5c_count += 1

        end_dt = key.retired_at or key.last_seen_at
        if end_dt < start_dt:
            end_dt = start_dt

        alg_label = format_key_label(
            {
                "kty": key.kty,
                "key_size": key.key_size,
                "curve": key.curve,
                "alg": key.alg,
            }
        )
        bars.append(
            {
                "slug": src.slug,
                "source_name": src.name,
                "operator": src.operator,
                "kid": key.kid or key.thumbprint[:12],
                "thumbprint": key.thumbprint,
                "alg": alg_label,
                "kty": key.kty,
                "key_size": key.key_size,
                "curve": key.curve,
                "status": key.status,
                "start": _dt_to_iso(start_dt),
                "end": _dt_to_iso(end_dt),
                "start_ms": _dt_to_ms(start_dt),
                "end_ms": _dt_to_ms(end_dt),
                "first_seen_at": _dt_to_iso(key.first_seen_at),
                "first_seen_ms": _dt_to_ms(key.first_seen_at),
                "last_seen_ms": _dt_to_ms(key.last_seen_at),
                "from_x5c": from_x5c,
                "cert_not_after": _dt_to_iso(not_after),
            }
        )

    if bars:
        min_start_ms = min(b["start_ms"] for b in bars)
        max_end_ms = max(max(b["end_ms"] for b in bars), _dt_to_ms(now))
        if max_end_ms - min_start_ms < 3600_000:
            min_start_ms = max_end_ms - 3600_000
    else:
        max_end_ms = _dt_to_ms(now)
        min_start_ms = max_end_ms - 86400_000

    return {
        "sources": sources_seen,
        "bars": bars,
        "window_start_ms": min_start_ms,
        "window_end_ms": max_end_ms,
        "x5c_count": x5c_count,
    }


def _build_onecrl_history_payload() -> dict[str, Any]:
    """Bucket historical revocations from the latest mozilla-onecrl snapshot's records."""
    empty = {
        "total_records": 0,
        "enabled_count": 0,
        "dated_records": 0,
        "granularity": "year",
        "buckets": [],
        "by_year": [],
        "by_month": [],
        "snapshot_sha256": None,
    }
    src = Source.query.filter_by(slug="mozilla-onecrl").first()
    if src is None:
        return empty
    snap = (
        Snapshot.query.filter_by(source_id=src.id)
        .order_by(Snapshot.last_seen_at.desc(), Snapshot.id.desc())
        .first()
    )
    if snap is None or not isinstance(snap.parsed_json, dict):
        return empty

    raw_records = snap.parsed_json.get("records")
    if isinstance(raw_records, dict):
        records_iter = list(raw_records.values())
    elif isinstance(raw_records, list):
        records_iter = raw_records
    else:
        records_iter = []

    year_counts: Counter[str] = Counter()
    month_counts: Counter[str] = Counter()
    dated = 0
    enabled = 0

    for rec in records_iter:
        if not isinstance(rec, dict):
            continue
        if rec.get("enabled", True):
            enabled += 1
        dt = _parse_onecrl_created(rec.get("created"))
        if dt is not None:
            dated += 1
            year_counts[dt.strftime("%Y")] += 1
            month_counts[dt.strftime("%Y-%m")] += 1

    by_year = [{"period": k, "count": year_counts[k]} for k in sorted(year_counts)]
    by_month = [{"period": k, "count": month_counts[k]} for k in sorted(month_counts)]
    granularity = "year" if len(by_month) > 18 or len(by_year) > 2 else "month"
    buckets = by_year if granularity == "year" else by_month

    return {
        "total_records": int(snap.parsed_json.get("record_count") or len(records_iter)),
        "enabled_count": int(snap.parsed_json.get("enabled_count") or enabled),
        "dated_records": dated,
        "granularity": granularity,
        "buckets": buckets,
        "by_year": by_year,
        "by_month": by_month,
        "snapshot_sha256": snap.sha256[:16],
    }


def _classify_run_bucket(run: FetchRun) -> str:
    if run.outcome == "error":
        return "error"
    if run.http_status == 200:
        return "http_200"
    if run.http_status == 304:
        return "http_304"
    if run.http_status is None:
        return "tcp_ok"
    return "other_ok"


def _build_ping_latency_payload(source_slug: str | None = None) -> dict[str, Any]:
    """Return per-source ping latency & outcome history when ``source_slug`` is requested."""
    result: dict[str, Any] = {
        "breakdown": {
            "http_200": 0,
            "http_304": 0,
            "tcp_ok": 0,
            "other_ok": 0,
            "error": 0,
        },
        "by_source": [],
        "recent_runs": [],
    }

    if source_slug:
        target = Source.query.filter_by(slug=source_slug).first()
        if target is not None:
            src_runs = (
                FetchRun.query.filter_by(source_id=target.id)
                .order_by(FetchRun.checked_at.desc(), FetchRun.id.desc())
                .limit(60)
                .all()
            )
            src_runs.reverse()
            src_latencies = [r.latency_ms for r in src_runs if r.latency_ms is not None]
            src_bd: Counter[str] = Counter(_classify_run_bucket(r) for r in src_runs)
            breakdown = {
                "http_200": src_bd["http_200"],
                "http_304": src_bd["http_304"],
                "tcp_ok": src_bd["tcp_ok"],
                "other_ok": src_bd["other_ok"],
                "error": src_bd["error"],
            }
            result["breakdown"] = breakdown
            result["source_history"] = {
                "slug": target.slug,
                "name": target.name,
                "avg_latency_ms": (
                    int(round(sum(src_latencies) / len(src_latencies))) if src_latencies else None
                ),
                "breakdown": breakdown,
                "runs": [
                    {
                        "id": r.id,
                        "checked_at": _dt_to_iso(r.checked_at),
                        "checked_at_ms": _dt_to_ms(r.checked_at),
                        "latency_ms": r.latency_ms,
                        "http_status": r.http_status,
                        "outcome": r.outcome,
                        "bucket": _classify_run_bucket(r),
                        "snapshot_sha256": r.snapshot.sha256[:12] if r.snapshot else None,
                    }
                    for r in src_runs
                ],
            }

    return result


@blueprint.get("/api/charts.json")
@expensive_limit
def api_charts():
    """Real Postgres telemetry backing the homepage and source-detail ECharts visualisations."""
    source_slug = request.args.get("source", "").strip() or None
    if source_slug and db.session.query(Source.id).filter_by(slug=source_slug).first() is None:
        abort(404)
    resp = jsonify(
        cached_payload("charts", (source_slug,), lambda: _build_charts_payload(source_slug))
    )
    resp.headers["Cache-Control"] = "public, max-age=30"
    return resp


def _build_charts_payload(source_slug: str | None) -> dict[str, Any]:
    now = utcnow()
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    summaries = _source_summaries(sources, now)
    home = source_slug is None
    return dict(
        brand=current_app.config["BRAND_NAME"],
        generated_at=_dt_to_iso(now),
        posture_matrix=_build_posture_matrix_payload(summaries),
        key_gantt=_build_key_gantt_payload(now),
        change_timeline=build_change_timeline(summaries, now, FEED_LABELS) if home else None,
        rotation_cadence=build_rotation_cadence(summaries, now) if home else None,
        algorithm_posture=_build_algorithm_posture_payload(summaries),
        algorithm_history=_build_algorithm_history(now, sources),
        algorithm_mix=build_algorithm_mix(now, sources) if home else None,
        onecrl_history=_build_onecrl_history_payload(),
        ping_latency=_build_ping_latency_payload(source_slug=source_slug),
    )
