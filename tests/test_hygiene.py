"""Repository hygiene and engineering-invariant checks.

Runs both locally and in CI to guard non-negotiable security, schema, and
public-boundary invariants without requiring network access.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import yaml

from apps.collector.detectors import load_announced_migrations
from apps.models.registry import load_source_definitions
from apps.public.glossary import CATEGORY_BY_KEY, load_glossary_entries
from apps.public.routes import FEED_LABELS
from apps.public.signals import TAXONOMY_FILTERS

REPO_ROOT = Path(__file__).resolve().parents[1]
APPS_DIR = REPO_ROOT / "apps"
VALID_KINDS = {"oidc_jwks", "tls_probe", "ssh_kex", "webpki_json", "webpki_csv", "dnssec_doh"}


def _iter_py_trees(root: Path):
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        yield path, tree


def test_no_disabled_tls_verification_in_apps():
    """All collectors and app code must keep TLS certificate and hostname verification enabled."""
    violations: list[str] = []

    for path, tree in _iter_py_trees(APPS_DIR):
        rel = path.relative_to(REPO_ROOT).as_posix()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (
                        kw.arg == "verify"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is False
                    ):
                        violations.append(f"{rel}:{node.lineno}: verify=False")
            elif isinstance(node, ast.Attribute):
                if node.attr in {"CERT_NONE", "_create_unverified_context"}:
                    violations.append(f"{rel}:{node.lineno}: {node.attr}")
            elif isinstance(node, ast.Name):
                if node.id in {"CERT_NONE", "_create_unverified_context"}:
                    violations.append(f"{rel}:{node.lineno}: {node.id}")
            elif isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Constant) and node.value.value is False:
                    for target in node.targets:
                        if isinstance(target, ast.Attribute) and target.attr == "check_hostname":
                            violations.append(f"{rel}:{node.lineno}: check_hostname = False")

    assert not violations, "TLS verification disabled in apps/:\n" + "\n".join(violations)


def test_no_to_dict_in_public_endpoints():
    """Public routes and machine mirrors must construct explicit allow-list payloads."""
    violations: list[str] = []

    for path, tree in _iter_py_trees(APPS_DIR / "public"):
        rel = path.relative_to(REPO_ROOT).as_posix()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "to_dict"
            ):
                violations.append(f"{rel}:{node.lineno}: .to_dict()")

    assert not violations, "Generic .to_dict() call in apps/public/:\n" + "\n".join(violations)


def test_collectors_never_auto_publish_events():
    """Collectors may only create draft events; editorial review controls publication."""
    violations: list[str] = []

    for path, tree in _iter_py_trees(APPS_DIR / "collector"):
        rel = path.relative_to(REPO_ROOT).as_posix()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "Event"
            ):
                for kw in node.keywords:
                    if (
                        kw.arg == "status"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value == "published"
                    ):
                        violations.append(f"{rel}:{node.lineno}: Event(status='published')")

    assert not violations, "Auto-published Event in apps/collector/:\n" + "\n".join(violations)


def test_sources_yaml_schema_and_taxonomy():
    """Every entry in content/sources.yaml must carry valid taxonomy and attribution metadata."""
    entries = load_source_definitions()
    assert entries, "content/sources.yaml must define at least one source"

    valid_sectors = {code for code, _ in TAXONOMY_FILTERS["sector"]}
    valid_regions = {code for code, _ in TAXONOMY_FILTERS["region"]}
    valid_roles = {code for code, _ in TAXONOMY_FILTERS["role"]}
    valid_feeds = set(FEED_LABELS.keys())

    seen_slugs: set[str] = set()
    for entry in entries:
        slug = entry.get("slug")
        assert isinstance(slug, str) and slug.strip(), f"Missing/invalid slug: {entry!r}"
        assert slug not in seen_slugs, f"Duplicate source slug: {slug}"
        seen_slugs.add(slug)

        assert entry.get("sector") in valid_sectors, f"{slug}: invalid sector {entry.get('sector')}"
        assert entry.get("region") in valid_regions, f"{slug}: invalid region {entry.get('region')}"
        roles = entry.get("roles") or []
        assert roles and set(roles) <= valid_roles, f"{slug}: invalid roles {roles!r}"
        assert entry.get("feed") in valid_feeds, f"{slug}: invalid feed {entry.get('feed')}"
        assert entry.get("kind") in VALID_KINDS, f"{slug}: invalid kind {entry.get('kind')}"
        assert entry.get("operator_org"), f"{slug}: missing operator_org"
        assert entry.get("infra_cluster"), f"{slug}: missing infra_cluster"
        assert entry.get("min_interval_seconds", 0) > 0, f"{slug}: non-positive interval"
        ceiling = entry.get("max_interval_seconds")
        assert ceiling is None or ceiling >= entry["min_interval_seconds"], (
            f"{slug}: max_interval_seconds below min_interval_seconds"
        )

        for text_field in ("coverage_note", "what_it_means", "what_we_watch"):
            assert str(entry.get(text_field) or "").strip(), f"{slug}: missing {text_field}"

        triggers = entry.get("triggers") or {}
        for level in ("L1", "L2", "L3"):
            assert str(triggers.get(level) or "").strip(), f"{slug}: missing triggers.{level}"


@pytest.mark.parametrize("value", [0, -5, 600, "3600", True, 1.5])
def test_registry_rejects_an_invalid_max_interval(tmp_path, value):
    """An optional polling ceiling must be a positive integer no lower than the minimum."""
    entry = {"slug": "example", "min_interval_seconds": 900, "max_interval_seconds": value}
    path = tmp_path / "sources.yaml"
    path.write_text(yaml.safe_dump({"sources": [entry]}), encoding="utf-8")
    with pytest.raises(ValueError, match="max_interval_seconds"):
        load_source_definitions(path)


def test_sources_sharing_an_operator_or_network_share_their_tags():
    """Dependency tags that keep related sources from counting as independent."""
    tags = {e["slug"]: (e["operator_org"], e["infra_cluster"]) for e in load_source_definitions()}
    assert tags["dnssec-uk"][1] == tags["dnssec-gov-uk"][1] == "nominet-nic-uk"
    assert tags["azure-devops-ssh"][0] == tags["github-ssh"][0] == "microsoft"
    assert tags["line-oidc"][0] == tags["yahoo-japan-oidc"][0] == "ly-corporation"
    assert tags["line-oidc"][1] == tags["akamai-tls"][1] == "akamai-edge"


def test_announced_migrations_yaml_schema():
    """Announced migration windows must reference real slugs, HTTPS citations, and valid bounds."""
    known_slugs = {entry["slug"] for entry in load_source_definitions()}
    migrations = load_announced_migrations()
    seen_ids: set[str] = set()

    for entry in migrations:
        mid = entry["id"]
        assert mid not in seen_ids, f"Duplicate migration id: {mid}"
        seen_ids.add(mid)

        slugs = entry.get("source_slugs") or []
        assert slugs, f"{mid}: source_slugs cannot be empty"
        for slug in slugs:
            assert slug == "*" or slug in known_slugs, f"{mid}: unknown source slug {slug!r}"

        start = entry.get("window_start")
        end = entry.get("window_end")
        if start is not None and end is not None:
            assert start < end, f"{mid}: window_start must precede window_end"

        ref = entry.get("reference_url") or ""
        assert ref.startswith("https://"), f"{mid}: reference_url must be HTTPS ({ref!r})"


def test_gitignore_protects_private_files():
    """Private runtime files and local stack definitions must remain gitignored."""
    lines = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (".env", "docker-compose.override.yml", "/stacks/"):
        assert required in lines, f"{required!r} missing from .gitignore"


def test_glossary_yaml_schema_and_categories():
    """Every glossary entry must have a unique slug, valid category, and plain-English text."""
    entries = load_glossary_entries()
    assert len(entries) >= 30

    seen_slugs: set[str] = set()
    for item in entries:
        slug = item["slug"]
        assert slug and slug not in seen_slugs, f"Missing or duplicate glossary slug: {slug!r}"
        seen_slugs.add(slug)
        assert item["term"], f"{slug}: missing term"
        assert item["expansion"], f"{slug}: missing expansion"
        assert item["category"] in CATEGORY_BY_KEY, f"{slug}: invalid category {item['category']!r}"
        assert item["short"], f"{slug}: missing short summary"
        assert item["detail"], f"{slug}: missing detail"
        if item["spec_url"]:
            assert item["spec_url"].startswith("https://"), f"{slug}: spec_url must be HTTPS"
