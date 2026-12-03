"""Storage growth report for the evidence archive (editorial console and CLI only)."""

import os
from datetime import datetime, timedelta
from typing import Any

import click
from flask import Flask
from sqlalchemy import case, func, text

from apps import db
from apps.models import EvidenceBlob, EvidenceItem, utcnow

DEFAULT_BUDGET_GB = 20.0
BYTES_PER_GB = 1024**3
PROJECTION_WINDOW_DAYS = 7
# One statement for every table: live-row estimates and on-disk size including indexes
# and TOAST. The row figures come from the statistics collector, so they are approximate.
_POSTGRES_TABLES_SQL = text(
    "SELECT relname, n_live_tup, pg_total_relation_size(relid) "
    "FROM pg_stat_user_tables WHERE schemaname = current_schema() ORDER BY relname"
)


def _budget_bytes(budget_gb: float | None) -> int:
    if budget_gb is None:
        budget_gb = float(os.getenv("EVIDENCE_STORAGE_BUDGET_GB", "") or DEFAULT_BUDGET_GB)
    return int(budget_gb * BYTES_PER_GB)


def _table_stats() -> list[dict[str, Any]]:
    if db.engine.dialect.name == "postgresql":
        return [
            {"table": name, "rows": int(rows), "rows_exact": False, "bytes": int(size)}
            for name, rows, size in db.session.execute(_POSTGRES_TABLES_SQL)
        ]
    stats = []
    for table in db.metadata.sorted_tables:
        rows = db.session.execute(db.select(func.count()).select_from(table)).scalar_one()
        stats.append({"table": table.name, "rows": rows, "rows_exact": True, "bytes": None})
    return sorted(stats, key=lambda row: row["table"])


def _evidence_totals(now: datetime) -> dict[str, Any]:
    """Totals and recent growth of stored evidence bytes in a single aggregate pass."""
    stored = func.length(EvidenceBlob.data_zlib)

    def since(days: int, column):
        cutoff = now - timedelta(days=days)
        return func.coalesce(func.sum(case((EvidenceBlob.created_at >= cutoff, column))), 0)

    row = db.session.execute(
        db.select(
            func.count(EvidenceBlob.id),
            func.coalesce(func.sum(EvidenceBlob.size_bytes), 0),
            func.coalesce(func.sum(stored), 0),
            since(1, EvidenceBlob.size_bytes),
            since(1, stored),
            since(PROJECTION_WINDOW_DAYS, EvidenceBlob.size_bytes),
            since(PROJECTION_WINDOW_DAYS, stored),
            func.min(EvidenceBlob.created_at),
        )
    ).one()
    return {
        "blobs": int(row[0]),
        "raw_bytes": int(row[1]),
        "stored_bytes": int(row[2]),
        "growth_24h": {"raw_bytes": int(row[3]), "stored_bytes": int(row[4])},
        "growth_7d": {"raw_bytes": int(row[5]), "stored_bytes": int(row[6])},
        "oldest_blob_at": row[7],
    }


def _projection(evidence: dict[str, Any], used_bytes: int, budget: int, now: datetime) -> dict:
    """Naive straight line: the last week's stored growth continues unchanged."""
    oldest = evidence["oldest_blob_at"]
    observed_days = (now - oldest).total_seconds() / 86400 if oldest else 0.0
    window_days = min(float(PROJECTION_WINDOW_DAYS), max(observed_days, 1.0))
    per_day = evidence["growth_7d"]["stored_bytes"] / window_days
    remaining = budget - used_bytes
    if remaining <= 0:
        days_left = 0.0
    else:
        days_left = remaining / per_day if per_day > 0 else None
    return {
        "budget_bytes": budget,
        "used_bytes": used_bytes,
        "used_fraction": used_bytes / budget if budget else None,
        "stored_bytes_per_day": per_day,
        "days_until_budget": days_left,
    }


def storage_stats(now: datetime | None = None, budget_gb: float | None = None) -> dict[str, Any]:
    """Row counts, on-disk sizes, evidence growth and a days-until-budget projection.

    Runs a fixed number of aggregate statements and never loads evidence bytes.
    """
    now = now or utcnow()
    tables = _table_stats()
    evidence = _evidence_totals(now)
    evidence["items"] = db.session.execute(
        db.select(func.count(EvidenceItem.id))
    ).scalar_one()
    sizes = {row["table"]: row["bytes"] for row in tables}
    known = [size for size in sizes.values() if size is not None]
    # On disk the evidence is the two evidence tables; without sizes (SQLite) fall back
    # to the compressed payload length.
    evidence_disk = [sizes.get("evidence_blobs"), sizes.get("evidence_items")]
    used = (
        sum(evidence_disk) if None not in evidence_disk else evidence["stored_bytes"]
    )
    return {
        "generated_at": now,
        "tables": tables,
        "database_bytes": sum(known) if known else None,
        "evidence": evidence,
        "projection": _projection(evidence, used, _budget_bytes(budget_gb), now),
    }


def format_bytes(value: int | float | None) -> str:
    if value is None:
        return "—"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if abs(size) < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"


def summary_line(stats: dict[str, Any]) -> str:
    """One log line: totals, growth and the projection."""
    evidence, projection = stats["evidence"], stats["projection"]
    days = projection["days_until_budget"]
    return (
        f"storage: evidence_blobs={evidence['blobs']} evidence_items={evidence['items']} "
        f"raw={format_bytes(evidence['raw_bytes'])} "
        f"stored={format_bytes(evidence['stored_bytes'])} "
        f"used={format_bytes(projection['used_bytes'])} "
        f"budget={format_bytes(projection['budget_bytes'])} "
        f"database={format_bytes(stats['database_bytes'])} "
        f"growth_24h={format_bytes(evidence['growth_24h']['stored_bytes'])} "
        f"growth_7d={format_bytes(evidence['growth_7d']['stored_bytes'])} "
        f"days_until_budget={'n/a' if days is None else f'{days:.0f}'}"
    )


def register_cli(app: Flask) -> None:
    @app.cli.command("storage-stats")
    @click.option("--tables", is_flag=True, help="Also print one line per table.")
    def storage_stats_command(tables: bool):
        """Print one summary line of evidence storage use, growth and projected headroom."""
        stats = storage_stats()
        click.echo(summary_line(stats))
        if tables:
            for row in stats["tables"]:
                rows = row["rows"] if row["rows_exact"] else f"~{row['rows']}"
                click.echo(f"{row['table']}: rows={rows} size={format_bytes(row['bytes'])}")
