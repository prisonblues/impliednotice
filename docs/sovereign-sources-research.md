# Candidate Sovereign and Research Sources

> Historical research notes. The [source registry](../content/sources.yaml) lists monitored endpoints and their current status.

> Strictly passive, documented, public operational endpoints (OIDC discovery/JWKS, public PKI `.p7c`/`.cer`/`.crl`, CCADB, XMLDSig LOTL, DNSSEC, RPKI RRDP, SSH `KEXINIT`). Marketing websites behind commercial CDNs (e.g. `cia.gov`, `nsa.gov`, `mod.uk`, `api.deepseek.com` on Cloudflare) are explicitly excluded from TLS probing because they reflect CDN rollouts rather than origin cryptographic posture.

## 1. UK Sovereign, Defence, CNI & Telecoms
- **GOV.UK One Login (Live):** `https://oidc.account.gov.uk/.well-known/openid-configuration` + staging canary `https://oidc.integration.account.gov.uk/.well-known/openid-configuration` (already live: EC P-256 + RSA-4096 under NCSC guidance).
- **NHS Care Identity Service 2 (CIS2) & NHS Login (UK Healthcare CNI):**
  - CIS2: `https://am.nhsidentity.spineservices.nhs.uk/openam/oauth2/realms/root/realms/NHSIdentity/realms/Healthcare/.well-known/openid-configuration`
  - NHS Login: `https://auth.login.nhs.uk/.well-known/openid-configuration`
- **UK Open Banking Directory (UK Financial CNI Proxy):** `https://keystore.openbanking.org.uk/keystore/openbanking.jwks` (requires bundling the official Open Banking Root CA).
- **NCSC / MOD / BT Reality Check:** NCSC Mail Check was retired on 31 March 2026; `my.ncsc.gov.uk`, `defencegateway.mod.uk`, and BT partner portals have no public unauthenticated OIDC discovery. Clean passive proxies: **DNSSEC** on `gov.uk`, `ncsc.gov.uk`, `mod.uk`, and **RIPE RPKI ROAs** for BT (`AS2856`, `AS5400`).

## 2. US Defence, Federal PKI & Department of Energy / National Labs
- **CIA / NSA / IC Reality Check:** No public operational OIDC/PKI; `cia.gov`/`nsa.gov` sit behind commercial CDNs. Real observable proxies for NSA **CNSA 2.0** posture are **DoD PKI**, **Federal PKI**, and **`.mil`/`.gov` DNSSEC**.
- **US Federal PKI (`repo.fpki.gov` — zero CDN noise, plain HTTP per RFC 5280):**
  - FCPCA G2 root & cross-cert bundles: `http://repo.fpki.gov/fcpca/fcpcag2.crt`, `http://repo.fpki.gov/fcpca/caCertsIssuedByfcpcag2.p7c`, `http://repo.fpki.gov/fcpca/fcpcag2.crl`, `http://repo.fpki.gov/bridge/fbcag5.crl`.
- **US DoD PKI (DISA):** `https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-certificates_pkcs7_DoD.zip` + `https://crl.gds.disa.mil/` (DoD Root CA 6 RSA-4096/SHA-384; catches DoD Root CA 7 / ECDSA P-384 / ML-DSA immediately; poll daily with `If-Modified-Since`).
- **US Department of Energy (DOE) & National Labs (Quantum & Exascale Research):**
  - **NERSC (LBNL / Perlmutter Supercomputer):** `https://oidc.nersc.gov/c2id/.well-known/openid-configuration` + `https://oidc.nersc.gov/c2id/jwks.json` + public SSH KEX `ssh://perlmutter-p1.nersc.gov:22`.
  - **CILogon (DOE/NSF Science Identity — ORNL, Fermilab, ESnet, LIGO):** `https://cilogon.org/.well-known/openid-configuration` + `https://cilogon.org/oauth2/certs`.
- **US `Login.gov`:** `https://secure.login.gov/.well-known/openid-configuration` + `.gov`/`.mil` DNSSEC.

## 3. Chinese Frontier AI Labs, Big Tech & Sovereign PKI/DNS
- **DeepSeek Warning:** `api.deepseek.com` uses Bearer API keys and sits behind **Cloudflare** — TLS probing measures Cloudflare, not DeepSeek.
- **Alibaba Cloud / Qwen (Native Chinese Stack — OIDC + Origin TLS):**
  - OIDC Discovery: `https://oauth.aliyun.com/.well-known/openid-configuration`
  - Origin Gateway (AS37963/AS45102, no Cloudflare): `https://dashscope.aliyuncs.com`
- **Chinese Sovereign PKI (WebTrust RSA/ECC + Domestic ShangMi SM2/SM3/SM4):**
  - **CCADB unified feed:** `https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv2`
  - **CFCA (China Financial Certification Authority — banking rails):** `http://crl.cfca.com.cn/evoca/RSA/crl1.crl`, `http://crl.cfca.com.cn/eccroot/ECC/crl1.crl` (separates `RSA` vs `SM2`).
  - **vTrus (iTrusChina):** `http://wtca-cafiles.itrus.com.cn/ca/vTrusRootCA.cer`, `http://wtca-cafiles.itrus.com.cn/ca/vTrusECCRootCA.cer`.
  - **GDCA:** `http://www.gdca.com.cn/crl/GDCA_TrustAUTH_R5_ROOT.crl`.
- **CNNIC RPKI & `.cn` TLD DNSSEC:** `https://rpki.cnnic.cn/rrdp/notify.xml` + `.cn` `DNSKEY`/`DS`.
- **ByteDance Volcengine & Zhipu (Native TLS only):** `https://ark.cn-beijing.volces.com`, `https://open.bigmodel.cn`.

## 4. European Sovereign & Scientific SOTA Anchors
- **CERN (`auth.cern.ch`):** `https://auth.cern.ch/auth/realms/cern/.well-known/openid-configuration` (SOTA Keycloak physics federation).
- **EU eIDAS List of Trusted Lists (LOTL):** `https://ec.europa.eu/tools/lotl/eu-lotl.xml` (XMLDSig root over all 27 Member State QTSP lists).
- **FranceConnect / FranceConnect+ (ANSSI-aligned eIDAS High):** `https://oidc.franceconnect.gouv.fr/api/v2/.well-known/openid-configuration`, `https://auth.franceconnect.gouv.fr/api/v2/.well-known/openid-configuration`.
- **EU Login (ECAS) & Germany BSI CSCA Master List:** `https://ecas.ec.europa.eu/cas/oauth2/.well-known/openid-configuration` + BSI ePassport/eID Master List.
