from datetime import datetime, timedelta

from apps import db
from apps.collector.detectors import (
    assess_oidc_change,
    detect_cross_operator_corroboration,
    load_announced_migrations,
    match_announced_migration,
)
from apps.models import Event, FetchRun, ObservedKey, Source


def _make_key(
    source_id: int,
    tp: str,
    *,
    kty: str = "RSA",
    alg: str = "RS256",
    key_size: int | None = 2048,
    curve: str | None = None,
    first_seen_at: datetime,
    status: str = "active",
) -> ObservedKey:
    return ObservedKey(
        source_id=source_id,
        thumbprint=tp,
        kid=tp,
        kty=kty,
        alg=alg,
        use="sig",
        key_size=key_size,
        curve=curve,
        status=status,
        first_seen_at=first_seen_at,
        last_seen_at=first_seen_at,
        jwk_public_json={"kty": kty},
    )


def test_announced_migrations_yaml_loads_and_matches():
    migrations = load_announced_migrations()
    assert len(migrations) >= 2

    now = datetime(2026, 6, 1, 12, 0, 0)
    matched = match_announced_migration(
        "github-ssh",
        now,
        change_types=["ssh_pq_added"],
        algorithms=["mlkem768x25519-sha256"],
        migrations=migrations,
    )
    assert matched is not None
    assert matched["id"] == "openssh-mlkem-hybrid-rollout-2025-2026"

    # Rollback must NOT match the rollout entry
    not_matched = match_announced_migration(
        "github-ssh",
        now,
        change_types=["ssh_pq_rollback"],
        algorithms=["mlkem768x25519-sha256"],
        migrations=migrations,
    )
    assert not_matched is None

    # Outside window must NOT match
    expired = match_announced_migration(
        "github-ssh",
        datetime(2028, 1, 1, 0, 0, 0),
        change_types=["ssh_pq_added"],
        algorithms=["mlkem768x25519-sha256"],
        migrations=migrations,
    )
    assert expired is None


def test_assess_oidc_change_structural_signals_and_announced_override(app):
    source = Source.query.filter_by(slug="google-oidc").first()
    now = datetime(2026, 6, 10, 12, 0, 0)
    t_old = now - timedelta(days=10)

    k_retained = _make_key(source.id, "tp-ret", first_seen_at=t_old)
    prev_run = FetchRun(
        source_id=source.id,
        checked_at=now - timedelta(hours=1),
        target_url="https://example.test/jwks",
        outcome="ok_unchanged",
        cache_max_age=3600,
    )

    # 1. Routine RSA-2048 rotation with healthy overlap -> routine
    routine_diff = {
        "added": [{"thumbprint": "tp-new", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "removed": [{"thumbprint": "tp-old", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ret"],
        "co_publication_seconds": 86400.0,
    }
    sig, reasons, ref = assess_oidc_change(
        source, routine_diff, prev_run, [k_retained], [], now, migrations=[]
    )
    assert sig == "routine"
    assert reasons == []
    assert ref is None

    # 2. Zero-overlap withdrawal -> watch
    zero_diff = {
        "added": [{"thumbprint": "tp-new", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "removed": [{"thumbprint": "tp-old", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 0,
        "retained_thumbprints": [],
    }
    sig, reasons, _ = assess_oidc_change(
        source, zero_diff, prev_run, [], [], now, migrations=[]
    )
    assert sig == "watch"
    assert any("zero-overlap" in r.lower() for r in reasons)

    # 3. Short co-publication overlap (< cache_max_age 3600s) -> watch
    short_diff = {
        "added": [],
        "removed": [{"thumbprint": "tp-old", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ret"],
        "co_publication_seconds": 300.0,
        "cache_max_age": 3600,
    }
    sig, reasons, _ = assess_oidc_change(
        source, short_diff, prev_run, [k_retained], [], now, migrations=[]
    )
    assert sig == "watch"
    assert any("short co-publication overlap" in r.lower() for r in reasons)

    # 4. RSA 2048 -> 3072 jump -> notable (and downgraded to routine if announced)
    jump_diff = {
        "added": [{"thumbprint": "tp-3072", "kty": "RSA", "key_size": 3072, "alg": "RS384"}],
        "removed": [{"thumbprint": "tp-old", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ret"],
        "co_publication_seconds": 86400.0,
    }
    sig, reasons, _ = assess_oidc_change(
        source, jump_diff, prev_run, [k_retained], [], now, migrations=[]
    )
    assert sig == "notable"
    assert any("2048-bit -> 3072-bit" in r for r in reasons)

    announced_ledger = [
        {
            "id": "google-rsa-3072-planned",
            "source_slugs": ["google-oidc"],
            "change_types": ["rsa_key_size_jump"],
            "algorithms": ["rsa-3072"],
            "window_start": now - timedelta(days=1),
            "window_end": now + timedelta(days=1),
            "title": "Google planned RSA-3072 transition",
            "reference_url": "https://developers.google.com/identity/rsa3072",
            "notes": "",
        }
    ]
    sig_ann, reasons_ann, ref_ann = assess_oidc_change(
        source, jump_diff, prev_run, [k_retained], [], now, migrations=announced_ledger
    )
    assert sig_ann == "routine"
    assert ref_ann is not None
    assert ref_ann["id"] == "google-rsa-3072-planned"
    assert any("announced migration" in r.lower() for r in reasons_ann)

    # 5. ECC curve jump (P-256 -> P-384) -> notable
    k_p256 = _make_key(
        source.id, "tp-ec1", kty="EC", alg="ES256", key_size=256, curve="P-256", first_seen_at=t_old
    )
    ecc_diff = {
        "added": [
            {"thumbprint": "tp-ec2", "kty": "EC", "key_size": 384, "curve": "P-384", "alg": "ES384"}
        ],
        "removed": [],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ec1"],
    }
    sig, reasons, _ = assess_oidc_change(
        source, ecc_diff, prev_run, [k_p256], [], now, migrations=[]
    )
    assert sig == "notable"
    assert any("ecc curve margin jump" in r.lower() for r in reasons)

    # 6. Key family exit (all RSA removed, only EC remains) -> watch
    exit_diff = {
        "added": [],
        "removed": [{"thumbprint": "tp-rsa", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ec1"],
        "co_publication_seconds": 86400.0,
    }
    sig, reasons, _ = assess_oidc_change(
        source, exit_diff, prev_run, [k_p256], [], now, migrations=[]
    )
    assert sig == "watch"
    assert any("family exit" in r.lower() for r in reasons)


def test_cadence_acceleration_is_baseline_gated(app, lift_append_only_guards):
    source = Source.query.filter_by(slug="apple-oidc").first()
    base = datetime(2026, 1, 1, 0, 0, 0)

    k_ret = _make_key(source.id, "tp-ret", first_seen_at=base)
    routine_diff = {
        "added": [{"thumbprint": "tp-new", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "removed": [{"thumbprint": "tp-old", "kty": "RSA", "key_size": 2048, "alg": "RS256"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-ret"],
        "co_publication_seconds": 86400.0,
    }

    # Only 2 prior rotations in 20 days -> baseline gate keeps cadence detector quiet
    for day in (0, 10):
        db.session.add(
            FetchRun(
                source_id=source.id,
                checked_at=base + timedelta(days=day),
                target_url="https://appleid.apple.com/auth/keys",
                outcome="ok_changed",
                diff_summary={"added": [{"kid": f"k{day}"}], "removed": []},
            )
        )
    db.session.commit()

    sig_early, reasons_early, _ = assess_oidc_change(
        source,
        routine_diff,
        None,
        [k_ret],
        [],
        base + timedelta(days=10, hours=6),
        migrations=[],
    )
    assert sig_early == "routine"
    assert not any("cadence" in r.lower() for r in reasons_early)

    # Establish 4 rotations on a steady 30-day cadence (days 0, 30, 60, 90)
    lift_append_only_guards("fetch_runs")
    FetchRun.query.filter_by(source_id=source.id).delete()
    for day in (0, 30, 60, 90):
        db.session.add(
            FetchRun(
                source_id=source.id,
                checked_at=base + timedelta(days=day),
                target_url="https://appleid.apple.com/auth/keys",
                outcome="ok_changed",
                diff_summary={"added": [{"kid": f"k{day}"}], "removed": []},
            )
        )
    db.session.commit()

    # Now a rotation arrives only 12 hours after day 90 -> fires cadence acceleration!
    sig_fast, reasons_fast, _ = assess_oidc_change(
        source,
        routine_diff,
        None,
        [k_ret],
        [],
        base + timedelta(days=90, hours=12),
        migrations=[],
    )
    assert sig_fast == "notable"
    assert any("cadence acceleration" in r.lower() for r in reasons_fast)


def test_cross_operator_corroboration_deduplicates_shared_org_and_escalates_independent(app):
    now = datetime(2026, 6, 15, 12, 0, 0)

    ms_entra = Source.query.filter_by(slug="microsoft-entra-oidc").first()
    gh_oidc = Source.query.filter_by(slug="github-actions-oidc").first()
    google = Source.query.filter_by(slug="google-oidc").first()
    apple = Source.query.filter_by(slug="apple-oidc").first()

    # 1. Microsoft Entra + GitHub Actions share operator_org='microsoft' -> MUST NOT escalate to L3
    ev_ms = Event(
        slug="2026-06-15-ms-l2",
        source_id=ms_entra.id,
        feed="sign-ins",
        status="draft",
        significance="watch",
        title="Microsoft Entra abrupt key withdrawal",
        summary="Abrupt key withdrawal",
        diff_data={"announced": False, "detector_codes": ["zero_overlap_withdrawal"]},
        observed_at=now - timedelta(hours=4),
    )
    ev_gh = Event(
        slug="2026-06-15-gh-l2",
        source_id=gh_oidc.id,
        feed="sign-ins",
        status="draft",
        significance="notable",
        title="GitHub Actions abrupt key withdrawal",
        summary="Abrupt key withdrawal",
        diff_data={"announced": False, "detector_codes": ["zero_overlap_withdrawal"]},
        observed_at=now - timedelta(hours=2),
    )
    db.session.add_all([ev_ms, ev_gh])
    db.session.commit()

    l3_list = detect_cross_operator_corroboration(now=now, window_hours=72)
    assert l3_list == []
    assert Event.query.filter_by(significance="urgent").count() == 0

    # 2. Announced L2 at Google does NOT trigger L3 either
    ev_google_ann = Event(
        slug="2026-06-15-google-ann",
        source_id=google.id,
        feed="sign-ins",
        status="draft",
        significance="notable",
        title="Google planned migration",
        summary="Planned migration",
        diff_data={"announced": True, "detector_codes": ["zero_overlap_withdrawal"]},
        observed_at=now - timedelta(hours=1),
    )
    db.session.add(ev_google_ann)
    db.session.commit()
    assert detect_cross_operator_corroboration(now=now, window_hours=72) == []

    # 3. Unannounced L2 at Apple (independent org='apple', cluster='apple-edge') -> ESCALATES to L3!
    ev_apple = Event(
        slug="2026-06-15-apple-l2",
        source_id=apple.id,
        feed="sign-ins",
        status="draft",
        significance="watch",
        title="Apple zero-overlap withdrawal",
        summary="Zero-overlap withdrawal",
        diff_data={"announced": False, "detector_codes": ["zero_overlap_withdrawal"]},
        observed_at=now - timedelta(minutes=30),
    )
    db.session.add(ev_apple)
    db.session.commit()

    l3_list = detect_cross_operator_corroboration(now=now, window_hours=72)
    assert len(l3_list) == 1
    l3_ev = l3_list[0]
    assert l3_ev.source_id is None
    assert l3_ev.feed == "sign-ins"
    assert l3_ev.status == "draft"
    assert l3_ev.significance == "urgent"
    assert l3_ev.diff_data["corroboration"] is True
    assert l3_ev.diff_data["independent_cluster_count"] == 2

    # Contributing L2 events are annotated with the L3 slug
    db.session.refresh(ev_apple)
    assert ev_apple.diff_data["corroboration_candidate_slug"] == l3_ev.slug

    # 4. A 3rd independent operator (unannounced Google L2) updates the SAME draft L3 event
    ev_google_unann = Event(
        slug="2026-06-15-google-l2",
        source_id=google.id,
        feed="sign-ins",
        status="draft",
        significance="watch",
        title="Google unannounced signing-key withdrawal",
        summary="Abrupt key withdrawal",
        diff_data={"announced": False, "detector_codes": ["zero_overlap_withdrawal"]},
        observed_at=now - timedelta(minutes=10),
    )
    db.session.add(ev_google_unann)
    db.session.commit()

    l3_list_2 = detect_cross_operator_corroboration(now=now, window_hours=72)
    assert len(l3_list_2) == 1
    assert l3_list_2[0].id == l3_ev.id
    assert l3_list_2[0].diff_data["independent_cluster_count"] == 3
    assert Event.query.filter_by(significance="urgent", feed="sign-ins").count() == 1


def test_cross_operator_corroboration_requires_matching_shifts_in_a_feed(app):
    now = datetime(2026, 6, 20, 12, 0, 0)
    gh_ssh = Source.query.filter_by(slug="github-ssh").first()
    self_ctrl = Source.query.filter_by(slug="impliednotice-tls").first()
    fastly_tls = Source.query.filter_by(slug="fastly-tls").first()
    onecrl = Source.query.filter_by(slug="mozilla-onecrl").first()
    ct_logs = Source.query.filter_by(slug="chrome-ct-logs").first()

    # Self-check control (impliednotice-tls) must NEVER corroborate GitHub SSH into L3
    db.session.add_all(
        [
            Event(
                slug="2026-06-20-gh-ssh",
                source_id=gh_ssh.id,
                feed="secure-connections",
                status="draft",
                significance="watch",
                title="GitHub SSH ML-KEM rollback",
                summary="ML-KEM rollback",
                diff_data={"announced": False, "detector_codes": ["ssh_pq_rollback"]},
                observed_at=now - timedelta(hours=3),
            ),
            Event(
                slug="2026-06-20-self-ctrl",
                source_id=self_ctrl.id,
                feed="secure-connections",
                status="draft",
                significance="watch",
                title="Self-check local ML-KEM rollback",
                summary="ML-KEM rollback",
                diff_data={"announced": False, "detector_codes": ["tls_pq_rollback"]},
                observed_at=now - timedelta(hours=2),
            ),
        ]
    )
    db.session.commit()
    assert detect_cross_operator_corroboration(now=now, window_hours=72) == []

    # Adding an independent non-control operator (Fastly) DOES corroborate into L3
    db.session.add_all(
        [
            Event(
                slug="2026-06-20-fastly-tls",
                source_id=fastly_tls.id,
                feed="secure-connections",
                status="draft",
                significance="watch",
                title="Fastly TLS ML-KEM rollback",
                summary="ML-KEM rollback",
                diff_data={"announced": False, "detector_codes": ["tls_pq_rollback"]},
                observed_at=now - timedelta(hours=1),
            ),
            Event(
                slug="2026-06-20-onecrl",
                source_id=onecrl.id,
                feed="certificates",
                status="draft",
                significance="watch",
                title="Mozilla OneCRL emergency revocation",
                summary="Emergency revocation",
                diff_data={"announced": False, "detector_codes": ["onecrl_revocation_added"]},
                observed_at=now - timedelta(hours=2),
            ),
            Event(
                slug="2026-06-20-ct",
                source_id=ct_logs.id,
                feed="certificates",
                status="draft",
                significance="watch",
                title="Chrome CT log rejected",
                summary="CT log rejected",
                diff_data={"announced": False, "detector_codes": ["ct_log_rejected"]},
                observed_at=now - timedelta(hours=1),
            ),
        ]
    )
    db.session.commit()

    l3_events = detect_cross_operator_corroboration(now=now, window_hours=72)
    feeds = {ev.feed for ev in l3_events}
    assert feeds == {"secure-connections"}
    for ev in l3_events:
        assert ev.significance == "urgent"
        assert ev.diff_data["independent_cluster_count"] == 2


def test_oidc_encryption_key_rotation_does_not_fire_signing_withdrawal(app):
    now = datetime(2026, 6, 25, 12, 0, 0)
    google = Source.query.filter_by(slug="google-oidc").first()
    sig_key = ObservedKey(
        source_id=google.id,
        thumbprint="tp-sig-1",
        kid="sig-1",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=2048,
        status="active",
        first_seen_at=now - timedelta(days=30),
        last_seen_at=now,
        jwk_public_json={"kty": "RSA", "use": "sig"},
    )
    diff = {
        "added": [{"thumbprint": "tp-enc-2", "kty": "EC", "curve": "P-256", "use": "enc"}],
        "removed": [{"thumbprint": "tp-enc-1", "kty": "EC", "curve": "P-256", "use": "enc"}],
        "retained_count": 1,
        "retained_thumbprints": ["tp-sig-1"],
    }
    codes: set[str] = set()
    sig, reasons, _ = assess_oidc_change(
        google, diff, None, [sig_key], [], now, migrations=[], detector_codes=codes
    )
    assert sig == "routine"
    assert "jwks_encryption_key_change" in codes
    assert "zero_overlap_withdrawal" not in codes
    assert "key_family_exit" not in codes
    assert any("encryption key" in r.lower() for r in reasons)


def test_day_one_baseline_key_does_not_trigger_false_short_overlap(app):
    t0 = datetime(2026, 12, 1, 10, 0, 0)
    t1 = t0 + timedelta(hours=13)  # < 24h (86400s) cache max-age
    entra = Source.query.filter_by(slug="microsoft-entra-oidc").first()

    baseline_run = FetchRun(
        source_id=entra.id,
        checked_at=t0,
        target_url=entra.discovery_url or "https://login.microsoftonline.com/common/v2.0",
        http_status=200,
        outcome="ok_baseline",
        cache_max_age=86400,
    )
    db.session.add(baseline_run)
    db.session.commit()

    # Retained key was already present at baseline -> true age is left-censored -> routine!
    baseline_retained = ObservedKey(
        source_id=entra.id,
        thumbprint="tp-baseline-retained",
        kid="k-base",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=2048,
        status="active",
        first_seen_at=t0,
        last_seen_at=t1,
        jwk_public_json={"kty": "RSA", "use": "sig"},
    )
    diff = {
        "added": [
            {
                "thumbprint": "tp-new",
                "kty": "RSA",
                "key_size": 2048,
                "alg": "RS256",
                "use": "sig",
            }
        ],
        "removed": [
            {
                "thumbprint": "tp-old",
                "kty": "RSA",
                "key_size": 2048,
                "alg": "RS256",
                "use": "sig",
            }
        ],
        "retained_count": 1,
        "retained_thumbprints": ["tp-baseline-retained"],
        "co_publication_seconds": 13 * 3600.0,
        "cache_max_age": 86400,
    }
    codes_base: set[str] = set()
    sig_base, _, _ = assess_oidc_change(
        entra,
        diff,
        baseline_run,
        [baseline_retained],
        [],
        t1,
        migrations=[],
        detector_codes=codes_base,
    )
    assert sig_base == "routine"
    assert "short_co_publication_overlap" not in codes_base

    # Retained key published AFTER baseline (2h ago) -> genuine short overlap -> watch!
    post_baseline_retained = ObservedKey(
        source_id=entra.id,
        thumbprint="tp-post-baseline",
        kid="k-post",
        kty="RSA",
        alg="RS256",
        use="sig",
        key_size=2048,
        status="active",
        first_seen_at=t1 - timedelta(hours=2),
        last_seen_at=t1,
        jwk_public_json={"kty": "RSA", "use": "sig"},
    )
    diff_short = {
        **diff,
        "retained_thumbprints": ["tp-post-baseline"],
        "co_publication_seconds": 2 * 3600.0,
    }
    codes_short: set[str] = set()
    sig_short, _, _ = assess_oidc_change(
        entra,
        diff_short,
        baseline_run,
        [post_baseline_retained],
        [],
        t1,
        migrations=[],
        detector_codes=codes_short,
    )
    assert sig_short == "watch"
    assert "short_co_publication_overlap" in codes_short
