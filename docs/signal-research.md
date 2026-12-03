# Public Surfaces & Signal Architecture for Implied Notice (`impliednotice.com`)

> Historical design notes for the crypto canary. The candidate signals below are hypotheses with multiple possible explanations. Protocol coverage, thresholds and `L1`–`L3` labels reflect the original design. See the [current methodology](https://impliednotice.com/methodology) and [registry](../content/sources.yaml) for the deployed public scale and sources.

## 1. Cryptographic Families & Distinguishing Signatures (Not Just RSA)

Different threat classes (AI-assisted classical cryptanalysis, algebraic/lattice breaks, quantum/CRQC acceleration, implementation bugs) leave distinct signatures across families:

| Family / Algorithm | Threat / Failure Mode | Distinguishing Public Signal | Primary Public Surfaces |
|---|---|---|---|
| **RSA (2048 / 3072 / 4096)** | GNFS/factoring advances, padding/impl bugs, CRQC (Shor) | `2048 → 3072/4096` = cost-scaling classical margin increase; abrupt RSA exit → ECDSA/Ed25519 = structural RSA break; exit from RSA + ECC together = CRQC concern | OIDC JWKS (`RS256`/`PS256`), WebPKI, DNSSEC (`alg 8`), SSH host keys, RPKI TALs, EU eIDAS QTSPs, Linux apt/rpm GPG |
| **ECDSA (P-256 / P-384 / P-521) & EdDSA (Ed25519 / Ed448)** | ECDLP advances, CRQC (fewer logical qubits than RSA-2048), NIST-curve distrust, nonce bugs | `P-256 → P-384` = classical/CNSA 2.0 margin jump; `P-256 → Ed25519` = NIST-curve or nonce retreat; abrupt revocation = severe ECDLP/HSM flaw | WebPKI (GTS/LE), CT logs (`log_list.json`), Sigstore Fulcio/Rekor, npm signing keys, DNSSEC (`alg 13`/`14`/`15`), SSH, FIDO MDS3, OIDC JWKS |
| **DH / ECDHE / X25519** | Harvest-Now-Decrypt-Later (HNDL) | Moves years ahead of signatures because confidentiality is retroactively breakable | Active TLS 1.3 probes, SSH `KEXINIT`, Cloudflare Radar / PQprobe |
| **ML-KEM (FIPS 203)** (`X25519MLKEM768`, `mlkem768x25519-sha256`, non-lattice `sntrup761`) | Lattice cryptanalysis breakthrough (Module-LWE) or impl bugs | **Abrupt rollback** of ML-KEM (or promotion of non-lattice `sntrup761`) = lattice concern; **sudden unannounced activation** in slow sectors = CRQC shock | Active TLS 1.3 probes, SSH `KEXINIT` (`github.com:22`, `gitlab.com:22`), Cloudflare Radar PQ, Chromium feature flags |
| **ML-DSA (FIPS 204) & SLH-DSA (FIPS 205)** | Lattice signature break vs hash-based fallback | **Pivot from ML-DSA → SLH-DSA** = loudest possible "lattice math weakened" signal | OIDC discovery `*_alg_values_supported`, Sigstore TUF, browser root stores |
| **Symmetric (AES-128 vs AES-256 vs ChaCha20-Poly1305)** | Grover/CNSA 2.0 margin hardening, AES side-channels | Fleet-wide server-preference flip from `AES-128-GCM` → `AES-256-GCM` or `ChaCha20-Poly1305` | Active TLS 1.3 cipher-preference probe, SSH `KEXINIT` |
| **Hashes (SHA-256 vs SHA-384 / SHA-512)** | Collision/preimage advances, CNSA 2.0 | Coordinated jump `RS256→RS384`, `ES256→ES384`, TLS `_SHA256→_SHA384`, DNSSEC DS Type 2→4 | OIDC JWKS/discovery, WebPKI chains, TLS suites, DNSSEC `DS` |

## 2. Prioritised Public Surfaces to Add

### Phase 1.5 — High-Leverage MVP Expansion (pure Python / HTTP / TCP)
1. **Expanded OIDC + Full Discovery Diffing:**
   - Add **GOV.UK One Login** (`https://oidc.account.gov.uk/.well-known/openid-configuration`), **UK Open Banking Directory** (`https://keystore.openbanking.org.uk/keystore/openbanking.jwks`), and **GitHub Actions OIDC** (`https://token.actions.githubusercontent.com/.well-known/openid-configuration`).
   - Diff full discovery metadata (`id_token_signing_alg_values_supported`, `dpop_signing_alg_values_supported`, etc.) alongside JWKS thumbprints.
2. **Machine-Readable WebPKI Feed:**
   - **Mozilla OneCRL JSON:** `https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records`
   - **Chrome & Apple CT Log Lists:** `https://www.gstatic.com/ct/log_list/v3/log_list.json`, `https://valid.apple.com/ct/log_list/current_log_list.json`
   - **CCADB unified CSV (daily):** `https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv2` (filtering unexpired intermediate revocations by reason so compliance-linting noise is separated from compromise/crypto revocations)
   - **Let's Encrypt ACME directory (`meta.profiles`)** + **Google Trust Services (`pki.goog/roots.pem`)**
3. **SSH `SSH_MSG_KEXINIT` + GitHub `/meta` Collector:**
   - Unauthenticated TCP banner + `KEXINIT` packet capture on `github.com:22`, `gitlab.com:22`, `bitbucket.org:22`, `ssh.dev.azure.com:22`, `git-codecommit.eu-west-2.amazonaws.com:22` + `https://api.github.com/meta`.
   - Exposes ML-KEM (`mlkem768x25519-sha256`), NTRU-Prime (`sntrup761x25519-sha512@openssh.com`), Ed25519, RSA, AES-128/256, and ChaCha20 in one lightweight probe.

### Phase 2 — Controlled TLS, Supply-Chain Roots & UK/EU Legal Moat
1. **CDN-Tagged Active TLS Handshake Panel (20–30 endpoints):** Two ClientHello profiles (PQ KEX + cipher preference) tagged with `(operator_org, cdn_edge_provider, ca_issuer)` so one Cloudflare/Akamai toggle never masquerades as 6 independent events.
2. **Software Supply-Chain Roots:** Sigstore TUF `trusted_root.json`, npm `/-/npm/v1/keys`, Debian/Ubuntu `InRelease` PGP signatures.
3. **DNSSEC:** IANA `root-anchors.xml` + dual-DoH (`cloudflare-dns.com` & `dns.google`) `DNSKEY`/`DS`/`RRSIG` on Root (`.`), `.uk`, `.gov.uk`, `.com`, `.eu`, and key domains.
4. **Browser Root Stores & EU eIDAS LOTL:** Chrome `root_store.textproto`, Mozilla `certdata.txt`, and `https://ec.europa.eu/tools/lotl/eu-lotl.xml` (connects directly to EU QES / EUDI Wallet trust anchors).

### Phase 3 — Corroboration, Active Signing & Context Lane
1. **FIDO Alliance MDS3** (`https://mds3.fidoalliance.org/`) — hardware-token/TPM compromise canary (ROCA-class events).
2. **Sanctioned Test-Account JWT Sampling** — records only header `alg`, `kid`, `exp - iat` lifetime, and signature byte length (closes the "published key vs active signing" gap and spots emergency TTL cuts or PQ/RSA-4096 signature length jumps).
3. **5-RIR RPKI TAL Watcher** — daily HTTP check of RIPE/ARIN/APNIC/LACNIC/AFRINIC TALs (all currently RSA-2048; ultra-quiet canary).
4. **Context Lane (strictly separated from live telemetry):** OpenSSL / BoringSSL / Go / rustls / OpenSSH security advisories + NCSC / NIST / CNSA 2.0 / Mozilla CA Incident Dashboard diffs.

## 3. Six Automated Detectors to Wire into the Collector
1. **Key-Overlap & Abrupt-Withdrawal Detector:** Flags zero-overlap key eviction (`co_publication_hours <= 0` or `< cache_ttl`) and premature X.509 revocations (`>30d` remaining validity).
2. **Cadence Acceleration Detector (Baseline-Gated):** Stays quiet until ≥4 full rotations (or ≥90d), then flags intervals `< 0.25 × rolling_median` and `< 72h`, or `≥2` rotations in 72h.
3. **Algorithm, Key-Size & PQ-State Drift Detector:** Flags margin jumps (RSA 2048→3072/4096, P-256→P-384, AES 128→256, SHA 256→384), family exits, sustained (>6h / ≥3 polls) ML-KEM rollbacks, and lattice-to-hash (`ML-DSA → SLH-DSA` / `sntrup761`) pivots.
4. **Cross-Operator Corroboration & Shared-Dependency De-duplication (L2 → L3):** Groups open L2 signals by `(operator_org, cdn_edge_provider, ca_issuer, dns_provider)` and escalates to L3 candidate only when `≥2` truly independent clusters move within 72h–7d.
5. **Announced-Migration Ledger (`announced_migrations.yaml`):** Tags scheduled rollouts as `announced: true` (stays L1 with citation link instead of false L2/L3 alarm).
6. **Flap-Resistance Quorum:** Requires ≥2 consecutive polls (or 2 resolvers) before emitting removals/rollbacks so CDN rolling deploys never trigger false alarms.
