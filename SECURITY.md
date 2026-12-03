# Security Policy

## Reporting a vulnerability in Implied Notice

If you discover a security vulnerability in the **Implied Notice** codebase or web service (`impliednotice.com`), please report it privately rather than opening a public GitHub issue.

**Preferred reporting channels:**

1. **GitHub Security Advisories:** [https://github.com/prisonblues/impliednotice/security/advisories/new](https://github.com/prisonblues/impliednotice/security/advisories/new)
2. **Email:** `hello@impliednotice.com` (please include `[SECURITY]` in the subject line)

Please include:

- The affected component, route, or collector module
- Clear reproduction steps or a minimal proof of concept
- Your assessment of potential impact
- Any suggested remediation, if known

We aim to acknowledge reports promptly, investigate in good faith, and coordinate disclosure once a fix is ready.

---

## Scope

The following areas are **in scope** for security reports against Implied Notice:

- **Web application security:** XSS, CSRF, injection, header/caching bugs, rate-limit bypasses, or unintended exposure of `draft`/`archived` events via HTML, JSON, or Atom routes.
- **Editorial `/review/*` authentication boundary:** Bypasses of the reverse-proxy `Remote-User` + `X-Edge-Auth` (`EDGE_AUTH_SECRET`) verification logic or misconfigurations that could permit unauthenticated access to `/review/*`.
- **Collector network and parser safety:** SSRF risks, unsafe redirect handling, TLS certificate or hostname verification gaps, memory/CPU exhaustion on untrusted remote responses (e.g., oversized SSH packets, malformed JWKS/JSON/DNSSEC payloads, or unbounded CSV downloads), and command-execution safety in external probes (such as `openssl s_client` argument handling).
- **Secret and session handling:** Production boot checks (such as refusing placeholder `SECRET_KEY` values) and cookie security attributes.

---

## Out of scope: third-party monitored authorities

**Implied Notice does not operate, represent, or handle security incidents for any third-party organisation listed in `content/sources.yaml`.**

- Implied Notice only queries public, unauthenticated cryptographic endpoints (OIDC discovery/JWKS, TLS handshakes, SSH `KEXINIT`, WebPKI feeds, and DNSSEC records) and archives public responses. It holds no private keys or administrative access for any monitored operator.
- If you discover a key compromise, cryptographic flaw, or misconfiguration affecting a monitored authority (such as Google, Microsoft, Apple, Cloudflare, Mozilla, Let's Encrypt, OpenAI, Anthropic, GitHub, GitLab, IANA, or a government identity or DNSSEC operator), **report it directly to that organisation's own security team or PSIRT**.

---

## Disclaimer

Implied Notice is an independent public observation project provided strictly **"as is" and "as available"**. Its automated checks and published Event Cards are not a substitute for an organisation's own security monitoring, incident response, or professional technical and legal advice.
