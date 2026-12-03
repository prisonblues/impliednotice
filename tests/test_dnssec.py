import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from apps import db
from apps.collector import dnssec_signing
from apps.collector.detectors import assess_dnssec_change, detect_cross_operator_corroboration
from apps.collector.dnssec import (
    _wire_endpoint,
    collect_dnssec_source,
    compute_dnssec_diff,
    parse_dnssec_target,
)
from apps.collector.dnssec_signing import (
    ds_absence_proven,
    ds_optout_proven,
    root_anchor_rrset,
    validate_chain,
)
from apps.models import Event, EvidenceItem, FetchRun, Snapshot, Source

T0 = datetime(2026, 6, 1, 10, 0)
PRIMARY = "cloudflare-dns.com"
SECONDARY = "dns.google"
WIRE = "application/dns-message"
# Published by IANA in root-anchors.xml alongside the pinned KSK-2017 digest.
KSK_2017 = (
    "257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLA"
    "Jr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF"
    "0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTId"
    "sIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV7"
    "4bU="
)


class Key:
    def __init__(self, flags: int, rsa_bits: int | None = None):
        if rsa_bits:
            self.private = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        else:
            self.private = ec.generate_private_key(ec.SECP256R1())
        algorithm = 8 if rsa_bits else 13
        self.dnskey = dns.dnssec.make_dnskey(self.private.public_key(), algorithm, flags=flags)
        self.tag = dns.dnssec.key_id(self.dnskey)


class Zone:
    """A locally signed zone whose published state tests can change between checks."""

    def __init__(self, name: str, parent: "Zone | None" = None, rsa_bits: int | None = None):
        self.name = dns.name.from_text(name)
        self.parent = parent
        self.ksk = Key(257, rsa_bits)
        self.zsk = Key(256, rsa_bits)
        self.published = [self.ksk, self.zsk]
        self.delegated = [self.ksk]
        self.ttl = 86400
        self.serial = 1
        self.inception = T0.replace(tzinfo=timezone.utc) - timedelta(hours=1)
        self.rogue_key = False
        self.rogue = Key(257)
        self.sign_soa = True

    def sign(self, rrset: dns.rrset.RRset, key: Key) -> dns.rrset.RRset:
        rrsig = dns.dnssec.sign(
            rrset, key.private, self.name, key.dnskey, inception=self.inception, lifetime=2592000
        )
        return dns.rrset.from_rdata(rrset.name, rrset.ttl, rrsig)

    def dnskey_answer(self) -> list[dns.rrset.RRset]:
        if not self.published:
            return []
        rrset = dns.rrset.from_rdata_list(self.name, self.ttl, [k.dnskey for k in self.published])
        signature = self.sign(rrset, self.ksk)
        if self.rogue_key:
            rrset.add(self.rogue.dnskey)  # added after signing: the RRSIG no longer covers it
        return [rrset, signature]

    def ds_answer(self) -> list[dns.rrset.RRset]:
        if self.parent is None or not self.delegated:
            return []
        records = [dns.dnssec.make_ds(self.name, k.dnskey, "SHA256") for k in self.delegated]
        rrset = dns.rrset.from_rdata_list(self.name, self.ttl, records)
        return [rrset, self.parent.sign(rrset, self.parent.zsk)]

    def soa_answer(self) -> list[dns.rrset.RRset]:
        text = f"ns.example. host.example. {self.serial} 3600 900 86400 600"
        soa = dns.rrset.from_text(self.name, 3600, "IN", "SOA", text)
        return [soa, self.sign(soa, self.zsk)] if self.sign_soa else [soa]

    def anchor(self) -> str:
        return dns.dnssec.make_ds(self.name, self.ksk.dnskey, "SHA256").to_text()


class World:
    """What the DNS says right now; ``frozen()`` keeps a resolver on an older view."""

    def __init__(self, *zones: Zone):
        self.zones = {zone.name: zone for zone in zones}

    def answer(self, name: dns.name.Name, qtype: str) -> list[dns.rrset.RRset]:
        zone = self.zones.get(name)
        if zone is None:
            return []
        return getattr(zone, f"{qtype.lower()}_answer")()

    def frozen(self) -> "Frozen":
        return Frozen({
            (name, qtype): self.answer(name, qtype)
            for name in self.zones
            for qtype in ("DNSKEY", "DS", "SOA")
        })

    def fetch(self, name: dns.name.Name, rdtype: int) -> dns.message.Message:
        response = dns.message.make_response(dns.message.make_query(name, rdtype))
        response.answer = self.answer(name, dns.rdatatype.to_text(rdtype))
        return response


class Frozen:
    def __init__(self, answers: dict):
        self.answers = answers

    def answer(self, name: dns.name.Name, qtype: str) -> list[dns.rrset.RRset]:
        return self.answers.get((name, qtype), [])


def reply(view, wire: bytes) -> bytes:
    query = dns.message.from_wire(wire)
    question = query.question[0]
    response = dns.message.make_response(query)
    response.answer = view.answer(question.name, dns.rdatatype.to_text(question.rdtype))
    return response.to_wire(max_size=65535)


class Network:
    """Routes DoH requests by resolver host to that resolver's view of the DNS."""

    def __init__(self, world: World):
        self.views = {PRIMARY: world, SECONDARY: world}
        self.failures: dict[tuple[str, str, str], httpx.Response | Exception] = {}
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host = request.url.host
        question = dns.message.from_wire(request.content).question[0]
        key = (host, question.name.to_text(), dns.rdatatype.to_text(question.rdtype))
        failure = self.failures.get(key) or self.failures.get((host, "*", "*"))
        if isinstance(failure, Exception):
            raise failure
        if failure is not None:
            return failure
        body = reply(self.views[host], request.content)
        return httpx.Response(200, content=body, headers={"Content-Type": WIRE})

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


@pytest.fixture
def hierarchy(monkeypatch):
    root = Zone(".")
    mil = Zone("mil.", root)
    il = Zone("il.", root)
    uk = Zone("uk.", root)
    ncsc = Zone("ncsc.gov.uk.", uk)  # gov.uk is deliberately not a zone cut here
    monkeypatch.setattr(dnssec_signing, "ROOT_TRUST_ANCHORS", (root.anchor(),))
    world = World(root, mil, il, uk, ncsc)
    world.root, world.mil, world.il, world.uk, world.ncsc = root, mil, il, uk, ncsc
    return world


def collect(source, client, hours=0, **kwargs):
    now = T0 + timedelta(hours=hours)
    return collect_dnssec_source(source, client=client, force=True, now=now, **kwargs)


def source_for(slug: str) -> Source:
    return Source.query.filter_by(slug=slug).one()


def labels(run: FetchRun) -> set[str]:
    return {item.label for item in EvidenceItem.query.filter_by(fetch_run_id=run.id)}


def test_parse_dnssec_target():
    assert parse_dnssec_target("dnssec://.") == "."
    assert parse_dnssec_target("dnssec://il") == "il"
    assert parse_dnssec_target("dnssec://NCSC.GOV.UK.") == "ncsc.gov.uk"
    with pytest.raises(ValueError):
        parse_dnssec_target("https://cloudflare-dns.com")
    with pytest.raises(ValueError):
        parse_dnssec_target("dnssec://")


def test_pinned_root_anchor_matches_the_published_iana_key():
    anchors = root_anchor_rrset()
    assert {ds.key_tag for ds in anchors} == {20326, 38696}
    ksk_2017 = dns.rdata.from_text("IN", "DNSKEY", KSK_2017)
    assert dns.dnssec.make_ds(dns.name.root, ksk_2017, "SHA256") in anchors
    assert _wire_endpoint("https://dns.google/resolve") == "https://dns.google/dns-query"


def test_full_chain_validates_to_the_injected_anchor(hierarchy):
    links = validate_chain("ncsc.gov.uk", hierarchy.fetch, T0)
    assert [link.name.to_text() for link in links] == [".", "uk.", "ncsc.gov.uk."]
    assert {link.status for link in links} == {"validated"}
    assert links[-1].matched_ds_tags == [hierarchy.ncsc.ksk.tag]
    assert links[-1].signer_tags == [hierarchy.ncsc.ksk.tag]


def test_chain_is_never_validated_without_a_matching_trust_anchor(hierarchy):
    missing = validate_chain("mil", hierarchy.fetch, T0, anchors=())
    assert [(link.status, link.reason) for link in missing] == [
        ("self_consistent", "trust_anchor_unavailable"),
        ("self_consistent", "parent_not_validated"),
    ]
    # The real IANA anchors do not vouch for a locally generated root key.
    foreign = validate_chain("mil", hierarchy.fetch, T0, anchors=dnssec_signing.ROOT_TRUST_ANCHORS)
    assert [link.status for link in foreign] == ["validated", "validated"]
    wrong = validate_chain("mil", hierarchy.fetch, T0, anchors=(Zone(".").anchor(),))
    assert [(link.status, link.reason) for link in wrong] == [
        ("bogus", "ds_mismatch"),
        ("bogus", "parent_bogus"),
    ]


def test_chain_reports_bogus_unsigned_and_indeterminate(hierarchy):
    mil = hierarchy.mil

    def status():
        leaf = validate_chain("mil", hierarchy.fetch, T0)[-1]
        return leaf.status, leaf.reason

    mil.rogue_key = True
    assert status() == ("bogus", "dnskey_rrsig_invalid")
    mil.rogue_key = False

    mil.delegated = [Key(257)]
    assert status() == ("bogus", "ds_mismatch")
    mil.delegated = [mil.zsk]  # DS names a real key that did not sign the DNSKEY RRset
    assert status() == ("bogus", "dnskey_not_signed_by_ds_key")
    mil.delegated = []
    assert status() == ("self_consistent", "no_ds")
    mil.published = []
    assert status() == ("unsigned", "no_dnskey")
    mil.published, mil.delegated = [mil.ksk, mil.zsk], [mil.ksk]

    expired = validate_chain("mil", hierarchy.fetch, T0 + timedelta(days=60))[-1]
    assert expired.status == "bogus"

    def flaky(name, rdtype):
        return None if name == dns.name.root else hierarchy.fetch(name, rdtype)

    assert validate_chain("mil", flaky, T0)[-1].status == "indeterminate"
    assert status() == ("validated", None)


def test_signed_denial_of_ds_is_recognised(hierarchy):
    root, mil = hierarchy.root, hierarchy.mil
    links = validate_chain(".", hierarchy.fetch, T0)
    response = dns.message.make_response(dns.message.make_query(mil.name, "DS"))
    nsec = dns.rrset.from_text(mil.name, 86400, "IN", "NSEC", "mill. NS RRSIG NSEC")
    response.authority = [nsec, root.sign(nsec, root.zsk)]
    ts = T0.replace(tzinfo=timezone.utc).timestamp()
    assert ds_absence_proven(mil.name, response, links[0], ts) is True

    with_ds = dns.rrset.from_text(mil.name, 86400, "IN", "NSEC", "mill. NS DS RRSIG NSEC")
    response.authority = [with_ds, root.sign(with_ds, root.zsk)]
    assert ds_absence_proven(mil.name, response, links[0], ts) is False
    response.authority = [nsec, mil.sign(nsec, mil.zsk)]  # not signed by the parent
    assert ds_absence_proven(mil.name, response, links[0], ts) is False


def nsec3_hash(name: dns.name.Name, iterations: int = 0) -> bytes:
    return base64.b32hexdecode(dns.dnssec.nsec3_hash(name, None, iterations, "SHA1"))


def shifted(digest: bytes, delta: int) -> bytes:
    return (int.from_bytes(digest, "big") + delta).to_bytes(len(digest), "big")


def nsec3_record(zone: Zone, span: tuple[bytes, bytes], types: str, **options) -> list:
    """A signed NSEC3 record of ``zone`` running from one hash to the next."""
    owner, following = (base64.b32hexencode(digest).decode() for digest in span)
    flags = 1 if options.get("opt_out", True) else 0
    text = f"1 {flags} {options.get('iterations', 0)} - {following} {types}"
    rrset = dns.rrset.from_text(dns.name.from_text(owner, zone.name), 3600, "IN", "NSEC3", text)
    return [rrset, (options.get("signer") or zone).sign(rrset, zone.zsk)]


class OptOutParent:
    """A validated ``uk.`` zone answering a DS query with NSEC3 records from its chain."""

    def __init__(self, hierarchy: World, name: str = "unsigned.uk."):
        self.uk = hierarchy.uk
        self.name = dns.name.from_text(name)
        self.parent = validate_chain("uk", hierarchy.fetch, T0)[-1]
        self.ts = T0.replace(tzinfo=timezone.utc).timestamp()
        apex = nsec3_hash(self.uk.name)
        self.apex = nsec3_record(
            self.uk, (apex, shifted(apex, 1)), "NS SOA RRSIG DNSKEY NSEC3PARAM"
        )

    def covering(self, name: dns.name.Name | None = None, **options) -> list:
        digest = nsec3_hash(name or self.name, options.get("iterations", 0))
        return nsec3_record(
            self.uk, (shifted(digest, -5), shifted(digest, 5)), "NS DS RRSIG", **options
        )

    def response(self, *records: list) -> dns.message.Message:
        message = dns.message.make_response(dns.message.make_query(self.name, "DS"))
        message.authority = [rrset for record in records for rrset in record]
        return message

    def proven(self, *records: list) -> bool:
        return ds_optout_proven(self.name, self.response(*records), self.parent, self.ts)


def test_nsec3_opt_out_span_is_a_distinct_weaker_ds_absence_state(hierarchy):
    zone = OptOutParent(hierarchy)
    response = zone.response(zone.apex, zone.covering())
    assert zone.proven(zone.apex, zone.covering()) is True
    # Opt-out is not an authenticated denial of the DS record.
    assert ds_absence_proven(zone.name, response, zone.parent, zone.ts) is False

    def fetch(name, rdtype):
        if (name, rdtype) == (zone.name, dns.rdatatype.DS):
            return response
        return hierarchy.fetch(name, rdtype)

    leaf = validate_chain("unsigned.uk", fetch, T0)[-1]
    assert (leaf.ds_state, leaf.status, leaf.reason) == ("absent_optout", "unsigned", "no_dnskey")
    hierarchy.uk.delegated = []  # the parent itself is no longer validated
    assert validate_chain("unsigned.uk", fetch, T0)[-1].ds_state == "absent"


def test_nsec3_opt_out_proof_needs_every_part(hierarchy):
    zone = OptOutParent(hierarchy)
    assert zone.proven(zone.covering()) is False  # no closest encloser
    assert zone.proven(zone.apex) is False  # next closer name not covered
    assert zone.proven(zone.apex, zone.covering(opt_out=False)) is False
    assert zone.proven(zone.apex, zone.covering(signer=hierarchy.mil)) is False
    other = zone.covering(dns.name.from_text("elsewhere.uk."))
    assert zone.proven(zone.apex, other) is False
    assert zone.proven(zone.apex, zone.covering(iterations=151)) is False
    # A record owned by a delegation point cannot serve as the closest encloser.
    apex = nsec3_hash(zone.uk.name)
    delegation = nsec3_record(zone.uk, (apex, shifted(apex, 1)), "NS RRSIG")
    assert zone.proven(delegation, zone.covering()) is False


def test_nsec3_opt_out_covers_deeper_names_and_the_wrapping_span(hierarchy):
    deep = OptOutParent(hierarchy, "www.unsigned.uk.")
    next_closer = dns.name.from_text("unsigned.uk.")
    assert deep.proven(deep.apex, deep.covering(next_closer)) is True
    assert deep.proven(deep.apex, deep.covering()) is False  # covers the wrong name

    zone = OptOutParent(hierarchy)
    digest = nsec3_hash(zone.name)
    wrapping = nsec3_record(zone.uk, (shifted(digest, 9), shifted(digest, 5)), "NS DS RRSIG")
    assert zone.proven(zone.apex, wrapping) is True
    outside = nsec3_record(zone.uk, (shifted(digest, 9), shifted(digest, -5)), "NS DS RRSIG")
    assert zone.proven(zone.apex, outside) is False


def test_baseline_records_validated_chain_resolver_and_wire_evidence(app, hierarchy):
    network = Network(hierarchy)
    with network.client() as client:
        source = source_for("dnssec-gov-uk")
        source.discovery_url = "dnssec://ncsc.gov.uk"  # exercise a zone below a non-cut
        run = collect(source, client)

    assert run.outcome == "ok_baseline"
    assert run.vantage == "primary"
    request = network.requests[0]
    assert request.method == "POST" and request.headers["Content-Type"] == WIRE
    assert dns.message.from_wire(request.content).ednsflags & dns.flags.DO

    doc = run.snapshot.parsed_json
    assert doc["chain"]["status"] == "validated"
    assert doc["chain"]["trust_anchor_tags"] == [hierarchy.root.ksk.tag]
    assert [z["zone"] for z in doc["chain"]["zones"]] == [".", "uk.", "ncsc.gov.uk."]
    assert doc["soa_signing"]["status"] == "validated"
    assert doc["original_min_ttl"] == doc["min_ttl"] == 86400
    assert "verified" not in json.dumps(doc)
    assert hashlib.sha256(run.snapshot.raw_body.encode()).hexdigest() == run.snapshot.sha256

    assert run.diff_summary["resolvers"] == [f"{PRIMARY} (DoH)"]
    assert labels(run) == {
        "dns.dnskey.wire",
        "dns.ds.wire",
        "dns.soa.wire",
        "dns.chain.root.dnskey.wire",
        "dns.chain.uk.ds.wire",
        "dns.chain.uk.dnskey.wire",
        "dns.chain.gov.uk.ds.wire",
        "dns.chain.gov.uk.dnskey.wire",
    }
    item = EvidenceItem.query.filter_by(fetch_run_id=run.id, label="dns.ds.wire").one()
    assert item.meta["resolver"] == "https://cloudflare-dns.com/dns-query"
    assert (item.meta["qname"], item.meta["qtype"]) == ("ncsc.gov.uk.", "DS")
    assert item.meta["transport"] == "DoH"
    assert item.content_type == WIRE


def test_missing_trust_anchor_is_recorded_as_self_consistent(app, hierarchy, monkeypatch):
    monkeypatch.setattr(dnssec_signing, "ROOT_TRUST_ANCHORS", ())
    with Network(hierarchy).client() as client:
        run = collect(source_for("dnssec-root"), client)
    chain = run.snapshot.parsed_json["chain"]
    assert (chain["status"], chain["reason"]) == ("self_consistent", "trust_anchor_unavailable")
    assert run.snapshot.parsed_json["soa_signing"]["status"] == "self_consistent"


def test_rsa_key_sizes_are_read_from_the_wire_keys(app, monkeypatch):
    root = Zone(".", rsa_bits=2048)
    monkeypatch.setattr(dnssec_signing, "ROOT_TRUST_ANCHORS", (root.anchor(),))
    with Network(World(root)).client() as client:
        run = collect(source_for("dnssec-root"), client)
    doc = run.snapshot.parsed_json
    assert doc["algorithms"] == ["RSASHA256"]
    assert doc["rsa_key_sizes"] == [2048]
    assert (doc["ksk_count"], doc["zsk_count"], doc["ds_count"]) == (1, 1, 0)
    assert doc["ksks"][0]["key_tag"] == root.ksk.tag
    assert doc["soa_signing"]["signers"][0]["rsa_size"] == 2048
    assert labels(run) == {"dns.dnskey.wire", "dns.soa.wire"}


def test_busy_zone_with_changing_soa_serial_reuses_the_snapshot(app, hierarchy):
    source = source_for("dnssec-mil")
    with Network(hierarchy).client() as client:
        first = collect(source, client)
        hierarchy.mil.serial = 2026060199
        hierarchy.mil.inception += timedelta(minutes=30)
        second = collect(source, client, hours=1)

    assert second.outcome == "ok_unchanged"
    assert second.snapshot_id == first.snapshot_id
    assert Snapshot.query.filter_by(source_id=source.id).count() == 1
    assert first.diff_summary["observations"][0]["soa"]["serial"] == 1
    assert second.diff_summary["observations"][0]["soa"]["serial"] == 2026060199
    assert "serial" not in json.dumps(second.snapshot.parsed_json)
    soa = [
        EvidenceItem.query.filter_by(fetch_run_id=run.id, label="dns.soa.wire").one()
        for run in (first, second)
    ]
    assert soa[0].blob_id != soa[1].blob_id
    assert Event.query.count() == 0


def test_zsk_rollover_is_not_an_event_and_emergency_ttl_drop_is(app, hierarchy):
    source = source_for("dnssec-mil")
    mil = hierarchy.mil
    with Network(hierarchy).client() as client:
        collect(source, client)
        mil.published.append(Key(256))
        prepublish = collect(source, client, hours=1)
        assert prepublish.outcome == "ok_unchanged"
        assert Event.query.count() == 0

        mil.ttl = 60
        dropped = collect(source, client, hours=2)

    assert dropped.outcome == "ok_changed"
    assert dropped.diff_summary["authenticated"] is True
    assert dropped.diff_summary["dual_doh_confirmed"] is False
    event = Event.query.one()
    assert event.status == "draft" and event.significance == "watch"
    assert "dnssec_emergency_ttl_drop" in event.diff_data["detector_codes"]
    assert "Only one resolver was consulted" in event.uncertainty_note


def test_agreeing_resolvers_confirm_a_ksk_change_and_are_named(app, hierarchy):
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    source = source_for("dnssec-mil")
    mil = hierarchy.mil
    with Network(hierarchy).client() as client:
        collect(source, client)
        old_tag = mil.ksk.tag
        mil.ksk = Key(257)
        mil.published, mil.delegated = [mil.ksk, mil.zsk], [mil.ksk]
        run = collect(source, client, hours=1)

    assert run.outcome == "ok_changed"
    assert run.diff_summary["dual_doh_confirmed"] is True
    assert run.diff_summary["authenticated"] is True
    assert run.diff_summary["resolvers"] == [f"{PRIMARY} (DoH)", f"{SECONDARY} (DoH)"]
    assert [obs["role"] for obs in run.diff_summary["observations"]] == ["primary", "secondary"]
    assert {"dns.dnskey.wire", "dns.secondary.dnskey.wire"} <= labels(run)

    event = Event.query.one()
    assert event.significance == "watch"
    assert "dnssec_ksk_zero_overlap" in event.diff_data["detector_codes"]
    assert event.diff_data["ksks_removed"][0]["key_tag"] == old_tag
    assert "observations" not in event.diff_data
    assert f"{PRIMARY} (DoH) and {SECONDARY} (DoH)" in event.uncertainty_note
    assert "Both resolvers returned the same new state" in event.uncertainty_note
    assert "Cloudflare" not in event.uncertainty_note
    assert f"{SECONDARY} (DoH)" in event.body


def test_disagreeing_resolvers_suppress_the_event_and_keep_both_observations(app, hierarchy):
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    source = source_for("dnssec-mil")
    mil = hierarchy.mil
    network = Network(hierarchy)
    with network.client() as client:
        baseline = collect(source, client)
        network.views[SECONDARY] = hierarchy.frozen()
        mil.ksk = Key(257)
        mil.published, mil.delegated = [mil.ksk, mil.zsk], [mil.ksk]
        flap = collect(source, client, hours=1)

        assert flap.outcome == "ok_unchanged"
        assert flap.snapshot_id == baseline.snapshot_id
        assert flap.diff_summary["flap_suppressed"] is True
        assert flap.diff_summary["suppressed"] == "flap_suppressed"
        assert flap.diff_summary["has_changes"] is False
        assert flap.diff_summary["ksks_added"][0]["key_tag"] == mil.ksk.tag
        primary, secondary = flap.diff_summary["observations"]
        assert primary["state"]["ksks"][0]["key_tag"] == mil.ksk.tag
        assert secondary["state"]["ksks"][0]["key_tag"] != mil.ksk.tag
        assert {"dns.dnskey.wire", "dns.secondary.dnskey.wire"} <= labels(flap)
        assert Event.query.count() == 0

        network.views[SECONDARY] = hierarchy
        confirmed = collect(source, client, hours=2)

    assert confirmed.outcome == "ok_changed"
    assert confirmed.diff_summary["dual_doh_confirmed"] is True
    assert Event.query.count() == 1


def test_stripped_answer_needs_both_doh_resolvers(app, hierarchy):
    source = source_for("dnssec-mil")
    mil = hierarchy.mil
    network = Network(hierarchy)
    with network.client() as client:
        baseline = collect(source, client)
        network.views[SECONDARY] = hierarchy.frozen()
        mil.published, mil.delegated = [], []

        alone = collect(source, client, hours=1)
        assert alone.outcome == "ok_unchanged"
        assert alone.diff_summary["secondary_unconfirmed"] is True
        assert alone.diff_summary["dnssec_stripped"] is True

        app.config["COLLECT_CONFIRM_CHANGES"] = True
        disputed = collect(source, client, hours=2)
        assert disputed.diff_summary["flap_suppressed"] is True
        assert disputed.snapshot_id == baseline.snapshot_id
        assert Event.query.count() == 0

        network.views[SECONDARY] = hierarchy
        agreed = collect(source, client, hours=3)

    assert agreed.outcome == "ok_changed"
    assert agreed.diff_summary["dual_doh_confirmed"] is True
    assert agreed.diff_summary["authenticated"] is False
    assert agreed.diff_summary["parent_chain_status"] == "validated"
    assert agreed.diff_summary["ds_absence_proven"] is False
    event = Event.query.one()
    assert event.significance == "watch"
    assert "dnssec_stripped" in event.diff_data["detector_codes"]
    assert "not authenticated" in event.uncertainty_note


def test_system_resolver_fallback_cannot_draft_a_strip_event(app, hierarchy, monkeypatch):
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    monkeypatch.setattr("apps.collector.dnssec._read_system_nameservers", lambda: ["192.0.2.53"])
    source = source_for("dnssec-mil")
    mil = hierarchy.mil
    network = Network(hierarchy)

    def system_send(nameserver, wire, timeout):
        return reply(hierarchy, wire)

    with network.client() as client:
        baseline = collect(source, client)
        network.failures[(PRIMARY, "*", "*")] = httpx.ConnectError("DoH blocked")
        mil.published, mil.delegated = [], []
        stripped = collect(source, client, hours=1, system_send=system_send)

        assert stripped.outcome == "ok_unchanged"
        assert stripped.http_status is None
        assert stripped.diff_summary["fallback_unconfirmed"] is True
        assert stripped.diff_summary["dnssec_stripped"] is True
        assert stripped.diff_summary["resolvers"] == ["192.0.2.53 (system resolver)"]
        assert stripped.snapshot_id == baseline.snapshot_id
        item = EvidenceItem.query.filter_by(fetch_run_id=stripped.id, label="dns.ds.wire").one()
        assert item.meta["transport"] == "system resolver"
        assert item.meta["resolver"] == "dns://192.0.2.53:53"
        assert Event.query.count() == 0

        # Without an injected or collector-owned system resolver the failure is an error run.
        assert collect(source, client, hours=2).outcome == "error"

        # A validated addition is authentic whichever resolver relayed it.
        mil.published, mil.delegated = [mil.ksk, mil.zsk, Key(257)], [mil.ksk]
        added = collect(source, client, hours=3, system_send=system_send)

    assert added.outcome == "ok_changed"
    assert added.diff_summary["authenticated"] is True
    assert "192.0.2.53 (system resolver)" in Event.query.one().uncertainty_note


def test_validated_chain_turning_bogus_drafts_a_watch_event(app, hierarchy):
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    source = source_for("dnssec-mil")
    network = Network(hierarchy)
    with network.client() as client:
        baseline = collect(source, client)

        # Losing an ancestor response is a collection gap, not a finding.
        network.failures[(PRIMARY, ".", "DNSKEY")] = httpx.Response(502)
        gap = collect(source, client, hours=1)
        assert gap.outcome == "ok_unchanged"
        assert gap.snapshot.parsed_json["chain"]["status"] == "indeterminate"
        assert gap.diff_summary["observations"][0]["failed_queries"]
        assert "suppressed" not in gap.diff_summary
        network.failures.clear()
        assert collect(source, client, hours=2).snapshot_id == baseline.snapshot_id

        network.views[SECONDARY] = hierarchy.frozen()
        hierarchy.mil.rogue_key = True
        assert collect(source, client, hours=3).diff_summary["flap_suppressed"] is True
        assert Event.query.count() == 0

        network.views[SECONDARY] = hierarchy
        bogus = collect(source, client, hours=4)

    assert bogus.outcome == "ok_changed"
    assert bogus.snapshot.parsed_json["chain"]["status"] == "bogus"
    assert bogus.diff_summary["chain_status_before"] == "validated"
    events = Event.query.all()
    assert len(events) == 1
    assert events[0].significance == "watch"
    assert "dnssec_chain_bogus" in events[0].diff_data["detector_codes"]
    assert "bogus" in events[0].title


def test_soa_signature_disappearing_is_a_material_change(app, hierarchy):
    app.config["COLLECT_CONFIRM_CHANGES"] = True
    source = source_for("dnssec-il")
    with Network(hierarchy).client() as client:
        collect(source, client)
        hierarchy.il.sign_soa = False
        run = collect(source, client, hours=1)

    assert run.outcome == "ok_changed"
    assert run.diff_summary["soa_status_after"] == "unsigned"
    event = Event.query.one()
    assert event.significance == "watch"
    assert "dnssec_soa_unsigned" in event.diff_data["detector_codes"]


def test_snapshots_written_before_chain_validation_still_diff(app):
    signer = {"dnskey_sha256": "aa", "key_tag": 1, "algorithm": 8, "flags": 256, "rsa_size": 2048}
    ksk = {"key_sha256": "bb", "key_tag": 2, "algorithm": 8, "flags": 257, "role": "KSK"}
    legacy = {
        "zone": "mil",
        "algorithms": ["RSASHA256"],
        "ksks": [ksk],
        "ds_records": [],
        "original_min_ttl": 86400,
        "soa_signing": {"status": "verified", "signers": [signer], "records": []},
        "delegation": {"status": "verified", "ad_flag": True},
    }
    current = {
        **legacy,
        "soa_signing": {"status": "validated", "signers": [signer]},
        "chain": {"status": "validated"},
    }
    del current["delegation"]
    same = compute_dnssec_diff(legacy, current)
    assert same["has_changes"] is False
    assert same["chain_status_before"] == same["soa_status_before"] == "self_consistent"

    gap = {**current, "chain": {"status": "indeterminate"}}
    assert compute_dnssec_diff(current, gap)["has_changes"] is False

    broken = {**current, "soa_signing": {"status": "unsigned", "signers": []}}
    diff = compute_dnssec_diff(legacy, broken)
    assert diff["soa_signing_degraded"] is True and diff["has_changes"] is True
    codes: set[str] = set()
    significance, _, _ = assess_dnssec_change(
        source_for("dnssec-mil"), diff, T0, migrations=[], detector_codes=codes
    )
    assert significance == "watch" and codes == {"dnssec_soa_unsigned"}


def test_errors_are_recorded_with_backoff_and_unapproved_redirects_refused(app, hierarchy):
    source = source_for("dnssec-mil")
    network = Network(hierarchy)
    with network.client() as client:
        network.failures[(PRIMARY, "*", "*")] = httpx.Response(502)
        first = collect(source, client)
        assert first.outcome == "error" and first.http_status == 502
        assert first.next_due_at == T0 + timedelta(seconds=300)
        assert first.vantage == "primary"

        later = T0 + timedelta(seconds=200)
        assert collect_dnssec_source(source, client=client, now=later) is None
        second = collect(source, client, hours=1)
        assert second.next_due_at - second.checked_at == timedelta(seconds=600)

        redirect = httpx.Response(302, headers={"Location": "https://resolver.invalid/dns-query"})
        network.failures[(PRIMARY, "*", "*")] = redirect
        refused = collect(source, client, hours=2)
        assert refused.outcome == "error"
        assert "approved HTTPS endpoints" in refused.error_message

        servfail = dns.message.make_response(dns.message.make_query("mil.", "DNSKEY", id=0))
        servfail.set_rcode(dns.rcode.SERVFAIL)
        network.failures[(PRIMARY, "*", "*")] = httpx.Response(
            200, content=servfail.to_wire(), headers={"Content-Type": WIRE}
        )
        failed = collect(source, client, hours=3)
        assert failed.outcome == "error"
        assert "DNS status SERVFAIL" in failed.error_message

    assert Event.query.count() == 0
    assert Snapshot.query.filter_by(source_id=source.id).count() == 0


def test_sovereign_dnssec_cross_operator_l3_corroboration(app):
    now = datetime(2026, 6, 30, 12, 0, 0)
    mil = Source.query.filter_by(slug="dnssec-mil").first()
    il = Source.query.filter_by(slug="dnssec-il").first()

    db.session.add_all(
        [
            Event(
                slug="2026-06-30-mil-alg",
                source_id=mil.id,
                feed="dnssec",
                status="draft",
                significance="watch",
                title="US Military .mil DNSSEC algorithm jump",
                summary="Algorithm jump",
                diff_data={"announced": False, "detector_codes": ["dnssec_algorithm_jump"]},
                observed_at=now - timedelta(hours=2),
            ),
            Event(
                slug="2026-06-30-il-alg",
                source_id=il.id,
                feed="dnssec",
                status="draft",
                significance="watch",
                title="Israel .il DNSSEC algorithm jump",
                summary="Algorithm jump",
                diff_data={"announced": False, "detector_codes": ["dnssec_algorithm_jump"]},
                observed_at=now - timedelta(hours=1),
            ),
        ]
    )
    db.session.commit()

    l3 = detect_cross_operator_corroboration(now=now, window_hours=72)
    assert len(l3) == 1
    assert l3[0].feed == "dnssec"
    assert l3[0].significance == "urgent"
    assert l3[0].diff_data["independent_cluster_count"] == 2


def test_expanded_sources_yaml_registry_integrity_and_runner_dispatch(
    app, hierarchy, lift_append_only_guards
):
    from apps.collector.runner import collect_sources
    from apps.models.registry import load_source_definitions

    entries = load_source_definitions()
    slugs = [e["slug"] for e in entries]
    assert len(slugs) == len(set(slugs))
    assert {"impliednotice-tls", "xai-oidc", "fastly-tls", "aws-tls"}.issubset(slugs)
    assert "zerossl-acme" not in slugs

    allowed_sectors = {"private", "state", "nonprofit"}
    allowed_regions = {"western", "non-western"}
    allowed_roles = {"ai-lab", "identity", "infrastructure", "webpki", "research", "finance"}
    allowed_kinds = {"oidc_jwks", "ssh_kex", "tls_probe", "dnssec_doh", "webpki_json", "webpki_csv"}

    for e in entries:
        assert e["sector"] in allowed_sectors, e["slug"]
        assert e["region"] in allowed_regions, e["slug"]
        assert set(e["roles"]).issubset(allowed_roles) and e["roles"], e["slug"]
        assert e["kind"] in allowed_kinds, e["slug"]
        assert e["operator_org"] and e["infra_cluster"], e["slug"]
        triggers = e.get("triggers") or {}
        assert triggers.get("L1") and triggers.get("L2") and triggers.get("L3"), e["slug"]
        assert Source.query.filter_by(slug=e["slug"]).first() is not None, e["slug"]

    ukob = Source.query.filter_by(slug="uk-open-banking").first()
    assert ukob is not None and ukob.enabled is False

    with Network(hierarchy).client() as mock_client:
        runs = collect_sources(
            source_slug="dnssec-il",
            force=True,
            client=mock_client,
            now=datetime(2026, 7, 1, 12, 0, 0),
        )
        assert len(runs) == 1
        assert runs[0].outcome == "ok_baseline"
        snap = db.session.get(Snapshot, runs[0].snapshot_id)
        assert hashlib.sha256(snap.raw_body.encode("utf-8")).hexdigest() == snap.sha256
        assert snap.parsed_json.get("posture_fingerprint")

        # A legacy address named the stable posture, rather than the stored bytes.
        lift_append_only_guards("snapshots")
        snap.sha256 =snap.parsed_json["posture_fingerprint"]
        legacy_address = snap.sha256
        legacy_body = snap.raw_body
        db.session.commit()
        recheck = collect_dnssec_source(
            snap.source,
            client=mock_client,
            force=True,
            now=runs[0].checked_at + timedelta(hours=12),
        )
        assert recheck.outcome == "ok_unchanged"
        assert recheck.snapshot_id != snap.id
        assert recheck.snapshot.sha256 == hashlib.sha256(legacy_body.encode("utf-8")).hexdigest()
        assert snap.sha256 == legacy_address
        assert snap.raw_body == legacy_body
        assert Event.query.count() == 0
