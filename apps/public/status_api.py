"""`/api/status.json`: the machine-readable observatory status."""

from typing import Any

from flask import current_app, jsonify

from apps import expensive_limit
from apps.models import Source, utcnow
from apps.public.helpers import _dt_to_iso, cached_payload
from apps.public.routes import blueprint
from apps.public.summaries import _compute_overall_posture, _source_summaries


@blueprint.get("/api/status.json")
@expensive_limit
def api_status():
    resp = jsonify(cached_payload("status", (), _build_status_payload))
    resp.headers["Cache-Control"] = "public, max-age=30"
    return resp


def _build_status_payload() -> dict[str, Any]:
    now = utcnow()
    sources = Source.query.filter_by(enabled=True).order_by(Source.id.asc()).all()
    all_summaries = _source_summaries(sources, now)
    posture = _compute_overall_posture(all_summaries, now)
    overall = posture["overall_signal"]
    payload = []
    for summary in all_summaries:
        s = summary["source"]
        latest = summary["latest_run"]
        payload.append(
            {
                "slug": s.slug,
                "name": s.name,
                "operator": s.operator,
                "feed": s.feed,
                "status": summary["status_badge"],
                "signal_level": summary["signal"]["code"],
                "status_label": summary["status_label"],
                "is_control": bool(summary["profile"].get("is_control", False)),
                "collection_status": summary["collection_status"],
                "history_days": summary["history_days"],
                "baseline_mature": summary["baseline_mature"],
                "baseline_building": summary["baseline_building"],
                "baseline_days_required": s.baseline_days_required,
                "active_key_count": len(summary["active_keys"]),
                "key_shapes": summary["key_shapes"],
                "total_checks": summary["total_checks"],
                "change_count": summary["change_count"],
                "stability_label": summary["stability_label"],
                "tracking_since": (
                    _dt_to_iso(summary["first_ok"].checked_at) if summary["first_ok"] else None
                ),
                "last_changed_at": (
                    _dt_to_iso(summary["last_change_run"].checked_at)
                    if summary["last_change_run"]
                    else None
                ),
                "latest_check": (
                    {
                        "id": latest.id,
                        "checked_at": latest.checked_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "http_status": latest.http_status,
                        "outcome": latest.outcome,
                        "latency_ms": latest.latency_ms,
                        "snapshot_sha256": latest.snapshot.sha256 if latest.snapshot else None,
                    }
                    if latest
                    else None
                ),
            }
        )
    return dict(
        brand=current_app.config["BRAND_NAME"],
        generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        overall_signal={
            "code": overall["code"],
            "name": overall["name"],
            "badge": overall["badge"],
            "summary": overall["summary"],
        },
        collection_health=posture["collection_health"],
        baseline={k: posture["baseline"][k] for k in ("mature", "total", "established")},
        review_backlog=posture["review_backlog"],
        confirmed_notices=[
            {
                "slug": event.slug,
                "title": event.title,
                "published_at": _dt_to_iso(event.published_at),
            }
            for event in posture["confirmed_notices"]
        ],
        sources=payload,
    )
