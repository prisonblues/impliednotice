"""Idempotent seed reading monitored authorities from content/sources.yaml."""

import click

from apps import db
from apps.models import Source
from apps.models.registry import load_source_definitions, to_db_row_dict

INITIAL_SOURCES = [to_db_row_dict(e) for e in load_source_definitions()]


SYNC_FIELDS = (
    "name",
    "operator",
    "feed",
    "kind",
    "discovery_url",
    "jwks_url",
    "reference_url",
    "min_interval_seconds",
    "baseline_days_required",
    "enabled",
    "coverage_note",
)


def seed_sources() -> int:
    """Insert missing authorities and sync registry fields from content/sources.yaml."""
    changed = 0
    yaml_slugs: set[str] = set()
    for entry in load_source_definitions():
        row_data = to_db_row_dict(entry)
        yaml_slugs.add(row_data["slug"])
        existing = Source.query.filter_by(slug=row_data["slug"]).first()
        if existing is None:
            db.session.add(Source(**row_data))
            changed += 1
        else:
            row_changed = False
            for field in SYNC_FIELDS:
                new_val = row_data.get(field)
                if field == "jwks_url" and new_val is None and existing.jwks_url:
                    continue  # preserve discovered JWKS URL when YAML leaves it blank
                if getattr(existing, field) != new_val:
                    setattr(existing, field, new_val)
                    row_changed = True
            if row_changed:
                changed += 1

    # Preserve historical rows for removed authorities, but mark them disabled.
    for orphan in Source.query.filter(Source.enabled.is_(True)).all():
        if orphan.slug not in yaml_slugs:
            orphan.enabled = False
            changed += 1

    if changed:
        db.session.commit()
    return changed


def register_cli(app):
    @app.cli.command("seed")
    def seed_command():
        """Seed monitored authorities from content/sources.yaml (idempotent)."""
        added = seed_sources()
        click.echo(f"Seeded {added} new source(s) ({Source.query.count()} total).")
