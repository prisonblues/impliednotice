# Implied Notice

**A public crypto canary and SHA-256 evidence archive.**

Website **[impliednotice.com](https://impliednotice.com)**

When an organisation loses confidence in a cryptographic system, it may change its public infrastructure before explaining why. Observable changes include unexpected signing-key replacements, larger RSA moduli, post-quantum hybrid rollbacks, intermediate CA revocations, and DNSSEC record changes.

Implied Notice polls public cryptographic endpoints, records every check outcome, and archives evidence by SHA-256. Each successful check stores the bytes received (HTTP bodies, the TLS certificate chain and handshake transcript, the SSH banner and `KEXINIT` packet, DNS wire responses) alongside a structured summary that is compared between checks. Automated detectors produce drafts for human review.

---

## What Implied Notice watches

All monitored authorities are declared openly in [`content/sources.yaml`](content/sources.yaml) across four cryptographic layers, spanning private, state, and nonprofit operators across Western and non-Western stacks (frontier AI labs, major identity providers, WebPKI governance, critical infrastructure, finance, and scientific research):

| Feed | Collector kind | What is observed | Examples |
|---|---|---|---|
| **Sign-Ins** (`sign-ins`) | `oidc_jwks` | OIDC discovery metadata (`/.well-known/openid-configuration`) and JWKS verification keys tracked by canonical **RFC 7638** SHA-256 thumbprint, RSA bit length, ECDSA/Edwards curve, `x5c` certificate bounds, co-publication overlap, and discovery algorithm lists | Google, Microsoft Entra ID, Apple, GOV.UK One Login, NHS Login, US Login.gov, Singpass, OpenAI, xAI, Alibaba Cloud / Qwen, GitHub Actions, CERN, US DOE NERSC, CILogon |
| **Secure Connections** (`secure-connections`) | `tls_probe`, `ssh_kex` | Verified **TLS 1.3** handshakes observing post-quantum hybrid key exchange (`X25519MLKEM768`), negotiated cipher suites, and leaf X.509 SPKI parameters; unauthenticated RFC 4253 **`SSH_MSG_KEXINIT`** probes observing `mlkem768x25519-sha256`, `sntrup761`, host-key families, and symmetric ciphers | Cloudflare Edge, Fastly Edge, AWS, Google Front End, Meta Fizz, Anthropic API, OpenAI API, Alibaba DashScope / Qwen, GitHub SSH, Implied Notice TLS control |
| **Certificates & WebPKI** (`certificates`) | `webpki_json`, `webpki_csv` | OneCRL revocations, CT log lifecycle transitions, ACME issuance profiles and CAA identities, and streamed CCADB summaries of included roots | Mozilla OneCRL, Chrome CT Log List, Apple CT Log List, Let's Encrypt ACME, Google Trust Services ACME, CCADB Included Root Certificates |
| **Sovereign & Root DNSSEC** (`dnssec`) | `dnssec_doh` | Published `DNSKEY` and parent `DS` records, validated from the pinned IANA root trust anchors down to the monitored zone. Two DNS-over-HTTPS resolvers are queried and must agree before a withdrawal is flagged; the system resolver is a lower-grade fallback that cannot flag one | IANA Root Zone (`.`), US `.gov`, US `.mil`, UK NCSC (`ncsc.gov.uk`), Israel `.il`, China `.cn` |

### Observed signals, coverage, and confirmation

The numbered signals summarise observations with human-reviewed event evidence.

| Level | Meaning |
|---|---|
| **0 · Normal** | The observed state is within expectations. Routine rotations and migrations that match the public ledger stay at 0. |
| **1 · Notable shift** | An unexpected structural or accelerated change merits review, or an expected rotation is materially overdue despite continuing successful checks. |
| **2 · Major shift** | A like-for-like shift is corroborated across independent operators within the configured window, or a major withdrawal of trust is observed at one operator. |

- **Building baseline** marks sources with insufficient observation history to judge cadence. Structural changes can earn a signal from the first comparable observations.
- **Collection health** separately reports current, overdue, failing, or awaiting checks. Dates and durations describe the archive's observation window. A source without successful observations can have no numbered signal.
- **Confirmed compromise** is an editorial notice backed by an official public disclosure, independent of whether a numbered signal appeared earlier.
- Shared `operator_org` or `infra_cluster` tags in [`content/sources.yaml`](content/sources.yaml) prevent a shared operator or CDN rollout from counting as independent corroboration. [`content/announced_migrations.yaml`](content/announced_migrations.yaml) records known migrations with official references.
- Collectors create draft Event Cards. A human reviewer publishes them to the event stream and Atom feed. The headline signal reflects published events only, so the homepage and `/api/status.json` also show how many candidates await review.
- **Establishing baseline** is the headline until at least half of the monitored sources have enough history to judge what is usual.
- A sign-in key change is reported once consecutive checks agree. TLS and SSH changes are re-probed and count as confirmed only when both probes show the same change. A measurement that could not be taken is recorded as a gap.

---

## Coverage and disclaimer

Observations cover public endpoints from the collector's vantage point. Outcomes depend on whether and when checks succeed.

- Numbered signals describe observed changes. Operational incidents, maintenance, library updates, and configuration errors can all produce similar changes. Private mitigations and systems outside the watch may be invisible.
- A key appearing in a JWKS document is available to verifiers. Confirming active signing requires separate signed-token evidence.
- **Provided "as is" and "as available".** Automated polling can fail, lag, or misclassify an external change, and observations reflect only what is externally visible from the collector's vantage point.
- Site content is provided for information only. Verify the underlying records independently and seek qualified professional advice before acting.

---

## Architecture

- **Web application:** Python 3.13, Flask 3.1, SQLAlchemy 2, Flask-Migrate (Alembic), Flask-WTF (CSRF), Flask-Limiter, Gunicorn.
- **Database:** PostgreSQL 15 (SQLite in-memory supported for fast unit tests).
- **Collector:** Separate worker loop (`flask --app run collector-loop`) running polite, conditional-GET HTTP (`If-None-Match` / `If-Modified-Since` + bounded `Cache-Control: max-age`), verified TLS 1.3 probes, pure-Python SSH `KEXINIT` probes, streaming CCADB CSV parsing, and DoH DNSSEC queries.
- **Visualisations:** Apache ECharts charts use archived checks from `GET /api/charts.json`. The homepage leads with a change timeline (one row per source, grouped by independent operator, with gaps in coverage and 72-hour corroboration windows marked), then current posture, signing-key rotation cadence, post-quantum key exchange per endpoint, and algorithm mix. Source pages show key lifetimes, check latency, and OneCRL history where applicable.
- **Classical security strength:** Source pages score measured components against NIST references and link to the archived snapshots. DNSSEC published keys and validated SOA signers are scored separately. The homepage does not average strength across sources.
- **Single-file registry:** `content/sources.yaml` defines every authority's endpoint, polling interval, taxonomy (`sector`, `region`, `roles`), dependency tags (`operator_org`, `infra_cluster`), coverage notes, and primitive-specific triggers (`L1`/`L2`/`L3` keys mapping to public levels `0`/`1`/`2`).
- **Two-layer data model (`apps/models/core.py`):**
  1. Automated append-only evidence: `Source`, `Snapshot` (immutable SHA-256 summaries), `EvidenceItem` / `EvidenceBlob` (bytes as received), `FetchRun` (public ping log), `ObservedKey` (RFC 7638 key lifetimes).
  2. Editorial layer: `Event` (`draft` → `published` / `archived`) linking before/after snapshots, detector notes, uncertainty statements, and official links.

---

## Quickstart

### Option 1: Docker Compose (recommended)

Starts PostgreSQL 15 (`db`), the Flask web app (`app` on port `5006`), and the scheduled collector (`collector`):

```bash
docker compose up -d --build
```

Open [http://localhost:5006/](http://localhost:5006/). On first boot, the app applies the Alembic migration, seeds the source registry, and the collector begins capturing baseline snapshots.

To trigger an immediate collection pass across all enabled sources:

```bash
docker compose exec app /opt/venv/bin/flask --app run collect --force
```

### Option 2: Local Python development with `uv`

Requires Python 3.13+, [`uv`](https://docs.astral.sh/uv/), and PostgreSQL (you can reuse just the Compose `db` service):

```bash
cp sample.env .env
docker compose up -d db
uv sync
uv run flask --app run seed
uv run flask --app run collect --force
uv run flask --app run run --debug
```

### Tests and linting

Unit tests run offline against an in-memory SQLite database with mocked HTTP/TCP/TLS transports (no live network calls):

```bash
uv run ruff check .
uv run pytest -q
```

---

## Configuration

Runtime settings are loaded from environment variables (and `.env` in local development, with `override=False`) in [`apps/config.py`](apps/config.py). See [`sample.env`](sample.env) for a full template.

| Variable | Purpose | Default / Notes |
|---|---|---|
| `DEBUG` | Enables Flask debug mode and local dev defaults | `False` (`ProductionConfig` refuses to boot with the placeholder `SECRET_KEY`) |
| `SECRET_KEY` | Flask session and CSRF signing secret | **Required** in production |
| `DATABASE_URL` | PostgreSQL connection URI | `postgresql://impliednotice:secret@localhost:5438/impliednotice` |
| `AUTO_MIGRATE` | Apply Alembic migrations on app boot; a failed migration aborts the boot | `true` (uses a PostgreSQL advisory lock) |
| `SEED_ON_BOOT` | Idempotently sync `content/sources.yaml` on boot | `true` |
| `EDGE_AUTH_SECRET` | Shared secret for reverse-proxy `X-Edge-Auth` header on `/review/*` | Required in production (the app refuses to boot without it); `/review/*` returns `403` without valid `Remote-User` + `X-Edge-Auth` |
| `REVIEW_ALLOWED_USERS` | Comma-separated `Remote-User` values allowed into `/review/*` | Empty accepts any authenticated user |
| `COLLECT_DOH_ENDPOINT` · `COLLECT_SECONDARY_DOH_ENDPOINT` | RFC 8484 resolvers used as transport for DNSSEC queries | Cloudflare and Google |
| `COLLECT_OIDC_CONFIRM_POLLS` | Consecutive checks that must agree before a JWKS key change is reported | `2` |
| `COLLECT_VANTAGE` | Label for this collector's network vantage point, recorded on every check | `primary` |
| `COLLECT_USER_AGENT` | User-Agent sent by HTTP and DoH collectors | Includes site methodology URL |
| `COLLECT_TIMEOUT_SECONDS` | Per-request timeout for HTTP/SSH/DoH checks | `15` |
| `COLLECT_LOOP_SLEEP_SECONDS` | Wake interval for `collector-loop` | `60` |
| `RATELIMIT_STORAGE_URI` | Flask-Limiter backend URI | `memory://` |
| `REPO_URL` | URL for the public source repository in navigation and structured metadata | `https://github.com/prisonblues/impliednotice` (set empty to hide) |

Site identity and canonical URLs use `https://impliednotice.com`. The local development stack uses the same canonical URLs. Keep debug mode and the database on a private development interface. For a public deployment, use a TLS-terminating proxy that strips incoming forwarded and editorial identity headers before adding its own. Keep the app port private and block `/review/*` at the public proxy.

---

## Public HTTP, JSON & Atom endpoints

| Endpoint | Format | Description |
|---|---|---|
| `GET /` | HTML | Live posture hero, interactive ECharts visualisations, taxonomy filters (`?sector=&region=&role=`), authority cards, published Event Cards, and recent ping log |
| `GET /sources/<slug>` | HTML | Per-authority timeline, active & retired keys, paginated check log, and published events |
| `GET /checks` · `/checks/<id>` | HTML | Filterable transparent ping log (`?source=&outcome=&page=`) and individual check detail |
| `GET /snapshots/<sha256_prefix>` | HTML | Human-readable view of an immutable archived snapshot (minimum 8-character SHA-256 prefix) |
| `GET /snapshots/<sha256_prefix>.json` | `application/json` | Exact archived summary bytes, with a SHA-256 `Content-Digest` header |
| `GET /authenticity` · `/api/anchors.json` | HTML / JSON | Point-in-time Merkle & external witness verification (`drand`, RFC 3161 `.tsr`, OpenTimestamps `.ots`) |
| `GET /glossary` · `/api/glossary.json` | HTML / JSON | Plain-English cryptographic glossary backing site-wide term popovers |
| `GET /events` · `/events/<slug>` | HTML | Published plain-English Event Cards (`?feed=` optional) |
| `GET /methodology` | HTML | Signal scale, cryptographic-family matrix, collection methodology, and coverage limits |
| `GET /about` | HTML | Project transparency and full disclaimer |
| `GET /api/status.json` | `application/json` | Machine-readable live posture, signal level, key shapes, and latest check metadata for all enabled authorities |
| `GET /api/charts.json` | `application/json` | Real PostgreSQL telemetry backing the ECharts visualisations (`?source=<slug>` adds per-source history) |
| `GET /api/events.json` | `application/json` | Published event index with evidence and alternate links |
| `GET /sources/<slug>.md` · `/sources/<slug>.json` | Markdown / JSON | Source metadata, observed posture, collection health, key history, and recent published events |
| `GET /events/<slug>.md` · `/events/<slug>.json` | Markdown / JSON | Published Event Card with evidence citations |
| `GET /llms.txt` · `/llms-full.txt` | `text/plain` | Agent guide and single-fetch public observation and published event summary |
| `GET /robots.txt` · `/sitemap.xml` | Text / XML | Crawler policy and canonical public URLs |
| `GET /feed.xml` | `application/atom+xml` | Atom feed of published Event Cards |
| `GET /health` | `application/json` | Database liveness and collector freshness (`status`, `collector_stale`, `last_check_utc`; `?strict=1` returns `503` when the collector is stale) |
| `GET /evidence/<sha256>` | `application/octet-stream` | Bytes exactly as received during a check, with a SHA-256 `Content-Digest` header |

Public HTML advertises machine alternates in both `<head>` and HTTP `Link` headers. The footer links to the agent guide. Canonical tags, structured data, and social previews share a URL for each page. Static social cards describe the site or authority, while published event cards use the event's own title and evidence.

---

## Proposing a monitored authority & contributing

Want to add a public identity provider, sovereign DNSSEC zone, WebPKI feed, or TLS/SSH endpoint, or log an upcoming announced migration?

- Add a declarative entry to [`content/sources.yaml`](content/sources.yaml) or [`content/announced_migrations.yaml`](content/announced_migrations.yaml).
- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for inclusion criteria, schema rules, and the PR checklist.
- Read [`SECURITY.md`](SECURITY.md) for responsible disclosure policy and scope.

---

## License

Licensed under the [MIT License](LICENSE).
