# Contributing to Implied Notice

Thank you for helping strengthen **Implied Notice** (`impliednotice.com`). Because the observatory is an evidence archive, every addition should prioritise verifiable public telemetry, honest coverage boundaries, and low false-positive noise.

---

## 1. Proposing a new monitored authority (`content/sources.yaml`)

Every authority monitored by Implied Notice is defined declaratively in [`content/sources.yaml`](content/sources.yaml). Open a pull request adding a new entry if it meets all of the following criteria:

### Inclusion criteria

- **Public and unauthenticated:** Reachable without API keys, login sessions, private credentials, or scraping workarounds.
- **Widely relied upon:** A major identity provider, WebPKI governance feed, sovereign or root DNSSEC zone, frontier AI lab, critical financial/research federation, or widely relied-upon TLS/SSH edge stack.
- **Honest infrastructure attribution:** Verify where the endpoint terminates. Tag a shared CDN or identity platform with its true `infra_cluster` and `operator_org` so a single upstream change contributes one independent cluster to Major shift corroboration.
- **Standard public TLS chain:** HTTPS/TLS endpoints must validate cleanly against public WebPKI roots (we never disable certificate verification).

### Allowed field values

- `sector`: `private` | `state` | `nonprofit`
- `region`: `western` | `non-western`
- `roles`: list from `ai-lab`, `identity`, `infrastructure`, `webpki`, `research`, `finance`
- `feed`: `sign-ins` | `certificates` | `secure-connections` | `dnssec`
- `kind`: `oidc_jwks` | `tls_probe` | `ssh_kex` | `webpki_json` | `webpki_csv` | `dnssec_doh`
- `min_interval_seconds`: the shortest time between two checks of the source. Required.
- `max_interval_seconds`: optional. The longest time the collector waits when the endpoint sends a long `Cache-Control: max-age`. It must be a positive integer no lower than `min_interval_seconds`. Without it the ceiling is 6 hours. Set it (for example to `3600`) only where a 6-hour gap is too coarse to judge key overlap, as for the large identity providers. Checks still send conditional GET headers.
- `jwks_hosts`: optional list of extra hostnames an OIDC source may fetch its JWKS from when the discovery document points to a different host.

### Example entry

```yaml
  - slug: example-authority-oidc
    name: Example Authority (OIDC)
    operator: Example Authority
    sector: state
    region: western
    roles: [identity]
    feed: sign-ins
    kind: oidc_jwks
    operator_org: example-authority
    infra_cluster: example-dedicated-edge
    discovery_url: https://auth.example.org/.well-known/openid-configuration
    reference_url: https://docs.example.org/oidc
    min_interval_seconds: 1800
    baseline_days_required: 30
    enabled: true
    coverage_note: >-
      State clearly what is observed and what remains outside public view
      (e.g. verifier key publication vs active signing, shared CDN edge, or
      filtered routine churn).
    what_it_means: >-
      Plain-English explanation of why this authority matters cryptographically.
    what_we_watch: >-
      Specific primitives watched (e.g. RFC 7638 JWKS thumbprints, RSA bit
      lengths, ECDSA curves, discovery signing algorithms, overlap windows).
    triggers:
      L1: >-
        Routine rollover with healthy overlap or an announced migration step.
      L2: >-
        Primitive-specific unexplained shift (e.g. RSA-2048 -> 3072/4096,
        ECDSA curve jump, ML-KEM rollback, or zero-overlap eviction).
      L3: >-
        Unannounced emergency shift corroborated by an independent operator
        cluster in the same feed within 72 hours.
```

---

## 2. Logging an announced migration (`content/announced_migrations.yaml`)

When a monitored operator publishes a schedule for a cryptographic migration, add it to [`content/announced_migrations.yaml`](content/announced_migrations.yaml). A matching change is recorded as routine and stays at 0 · Normal with an official citation.

Each entry requires:

- `id`: unique kebab-case identifier
- `source_slugs`: list of matching slugs from `content/sources.yaml` (or `["*"]` for every source)
- `change_types`: detector reason codes that must intersect (for example, `ssh_pq_added`, `acme_profile_added`)
- `algorithms`: optional algorithm/curve/profile names that must intersect
- `window_start` and `window_end`: ISO-8601 UTC timestamps
- `title`: concise plain-English migration title
- `reference_url`: authoritative operator announcement, RFC, or release notes URL
- `notes`: brief context, including what the entry deliberately does *not* cover (e.g., rollbacks or zero-overlap withdrawals)
- `expected_jwks_retirement`: set to `true` only for a source-specific, publicly scheduled JWKS key retirement. Use one source, `jwks_key_retirement` as the sole change type, an HTTPS source citation, and concrete window bounds.

---

## 3. Collector, detector, and web app contributions

- **Keep polling polite:** Use conditional GET headers (`If-None-Match` / `If-Modified-Since`), respect `Cache-Control: max-age` within sensible bounds, set explicit timeouts, and stream large payloads into compact deterministic summaries (as in CCADB CSV handling).
- **Never disable TLS verification:** Always verify certificates and hostnames. OIDC discovery and redirects may use the configured hostname and any additional verified provider hostnames listed in `jwks_hosts`.
- **Keep automated observations in draft:** Collectors open `Event(status="draft")` only; human editorial review governs publication.
- **Write offline unit tests:** Inject mock HTTP clients or socket/TLS connectors (`client`, `connect_fn`, `tls_connect_fn`, `openssl_fn`) so `pytest` never makes live network requests.
- **Preserve explicit allow-lists:** Do not introduce generic ORM `to_dict()` calls on public endpoints, and never expose `draft` or `archived` events on public routes or feeds.

---

## 4. Local setup & pull request checklist

```bash
uv sync
uv run ruff check .
uv run pytest -q
```

If you added a new source in `content/sources.yaml`, you can also verify it against a local database:

```bash
uv run flask --app run seed
uv run flask --app run collect --source <your-slug> --force
```

Before opening a PR, please confirm:

- [ ] `uv run ruff check .` passes with zero warnings or errors.
- [ ] `uv run pytest -q` passes completely offline.
- [ ] Any new `content/sources.yaml` entry includes accurate `operator_org` / `infra_cluster` tags, an honest `coverage_note`, and primitive-specific `L1`/`L2`/`L3` triggers.
- [ ] Any new `content/announced_migrations.yaml` entry cites an authoritative operator announcement URL and tightly scopes `change_types` and time windows.
- [ ] Public routes and API payloads remain explicitly allow-listed and never expose draft/archived events.
