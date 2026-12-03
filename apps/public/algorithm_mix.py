"""Classify the algorithm families visible in archived public observations."""

import re

from apps.collector.thumbprint import extract_key_size

SIGNING_SIZE_VIEW = "signing_key_sizes"
SIGNING_KEY_KINDS = ("dnssec_doh", "oidc_jwks", "tls_probe")
RSA_SIZE_UNKNOWN = "RSA · size unknown"
# SOA signatures count once validated to the root anchor ("verified" on older snapshots).
VERIFIED_SOA_STATUSES = ("validated", "verified")

ALGORITHM_VIEWS = {
    "dnssec_published": ("DNSSEC · published keys", "dnssec_doh"),
    "dnssec_signing": ("DNSSEC · verified SOA signing", "dnssec_doh"),
    "oidc_keys": ("Sign-ins · published verification keys", "oidc_jwks"),
    "tls_kex": ("TLS · negotiated key exchange", "tls_probe"),
    "tls_leaf": ("TLS · leaf certificate keys", "tls_probe"),
    "tls_encryption": ("TLS · negotiated ciphers", "tls_probe"),
    "ssh_kex": ("SSH · advertised key exchange", "ssh_kex"),
    "ssh_encryption": ("SSH · advertised ciphers", "ssh_kex"),
}

_DNSSEC_FAMILIES = {
    1: "RSA",
    3: "DSA",
    5: "RSA",
    6: "DSA",
    7: "RSA",
    8: "RSA",
    10: "RSA",
    13: "ECDSA",
    14: "ECDSA",
    15: "EdDSA",
    16: "EdDSA",
}
_DNSSEC_ALGORITHM = re.compile(r"ALG-(\d+)")


def signing_jwks(snapshot):
    return [
        key
        for key in snapshot.get("keys") or []
        if isinstance(key, dict)
        and key.get("use") in (None, "sig")
        and (
            not key.get("key_ops")
            or (isinstance(key["key_ops"], list) and "verify" in key["key_ops"])
        )
    ]


def ssh_ciphers(snapshot):
    return [
        cipher
        for direction in ("client_to_server", "server_to_client")
        for cipher in snapshot.get(f"encryption_algorithms_{direction}") or []
    ]


def negotiated_tls_group(snapshot):
    return (
        snapshot.get("kex_group")
        or snapshot.get("key_exchange_group")
        or snapshot.get("named_group")
        or snapshot.get("group")
    )


def tls_leaf_key(snapshot):
    leaf = snapshot.get("leaf_cert") or snapshot.get("leaf") or {}
    if not isinstance(leaf, dict):
        leaf = {}
    return (
        snapshot.get("leaf_key_type")
        or leaf.get("public_key_type")
        or leaf.get("key_type")
        or leaf.get("kty"),
        snapshot.get("leaf_key_size")
        or leaf.get("public_key_bits")
        or leaf.get("key_size")
        or leaf.get("bits"),
        snapshot.get("leaf_curve") or leaf.get("public_key_curve") or leaf.get("curve"),
    )


def _key_family(kind, algorithm=None, curve=None):
    if isinstance(algorithm, str) and algorithm.upper().startswith("ML-DSA"):
        return "ML-DSA"
    if isinstance(algorithm, str) and algorithm.upper().startswith("SLH-DSA"):
        return "SLH-DSA"
    if kind in ("RSA", "RSA-PSS"):
        return "RSA"
    if kind == "EC":
        return "ECDSA"
    if kind in ("Ed25519", "Ed448") or (kind == "OKP" and curve in ("Ed25519", "Ed448")):
        return "EdDSA"
    return "Other" if kind else None


def _dnssec_family(code):
    return _DNSSEC_FAMILIES.get(code, "Other") if isinstance(code, int) else None


def _dnssec_name_family(name):
    if not isinstance(name, str):
        return None
    match = _DNSSEC_ALGORITHM.fullmatch(name)
    if match:
        return _dnssec_family(int(match[1]))
    return next(
        (
            family
            for prefix, family in (
                ("RSASHA", "RSA"),
                ("ECDSA", "ECDSA"),
                ("ED25519", "EdDSA"),
                ("ED448", "EdDSA"),
                ("ML-DSA", "ML-DSA"),
                ("DSA", "DSA"),
            )
            if name.upper().startswith(prefix)
        ),
        "Other",
    )


def _exchange_family(group):
    if not isinstance(group, str) or not group:
        return None
    name = group.lower()
    if name.startswith(("ext-info-", "kex-strict-")):
        return None
    if "mlkem" in name or "ml-kem" in name:
        return (
            "ML-KEM hybrid"
            if any(c in name for c in ("x25519", "secp", "p256", "p384"))
            else "ML-KEM"
        )
    if "kyber" in name:
        return "Kyber hybrid"
    if "sntrup" in name:
        return "NTRU Prime hybrid"
    if any(c in name for c in ("curve25519", "x25519")):
        return "X25519"
    if any(c in name for c in ("secp", "nistp")):
        return "NIST curve ECDH"
    if name.startswith(("diffie-hellman", "ffdhe")):
        return "Finite-field DH"
    return "Other"


def _cipher_family(cipher):
    if not isinstance(cipher, str) or not cipher:
        return None
    name = cipher.lower()
    if "chacha20" in name:
        return "ChaCha20-Poly1305"
    if "aes" in name:
        return next(
            (f"AES-{mode.upper()}" for mode in ("gcm", "ccm", "ctr", "cbc") if mode in name), "AES"
        )
    return "Other"


def _signing_size_bucket(family, size=None, curve=None):
    if family == "RSA":
        if not isinstance(size, int) or size <= 0:
            return RSA_SIZE_UNKNOWN
        if size in (1024, 2048):
            return f"RSA-{size}"
        if size >= 3072:
            return "RSA-3072+"
        return "RSA · other sizes"
    if family == "EdDSA" and curve in ("Ed25519", "Ed448"):
        return curve
    return "Post-quantum signatures" if family in ("ML-DSA", "SLH-DSA") else family


def _dnssec_size_buckets(snapshot, published):
    curves = {15: "Ed25519", 16: "Ed448"}
    size_buckets = []
    for family in set(published) - {None}:
        if family == "RSA":
            sizes = snapshot.get("rsa_key_sizes") or [
                key["rsa_size"]
                for key in snapshot.get("ksks") or []
                if _dnssec_family(key.get("algorithm")) == "RSA" and key.get("rsa_size")
            ]
            size_buckets.extend(_signing_size_bucket(family, size) for size in (sizes or [None]))
        elif family == "EdDSA":
            seen = {name for name in snapshot.get("zsk_algorithms") or [] if isinstance(name, str)}
            seen = {name.upper() for name in seen}
            seen.update(
                curves[key["algorithm"]].upper()
                for key in snapshot.get("ksks") or []
                if key.get("algorithm") in curves
            )
            size_buckets.extend(
                [name for name in curves.values() if name.upper() in seen] or [family]
            )
        else:
            size_buckets.append(_signing_size_bucket(family))
    return size_buckets


def measure_algorithm_families(kind, snapshot):
    if not isinstance(snapshot, dict):
        return {}
    if kind == "dnssec_doh":
        signing = snapshot.get("soa_signing") or {}
        published = [_dnssec_family(key.get("algorithm")) for key in snapshot.get("ksks") or []]
        published.extend(_dnssec_name_family(name) for name in snapshot.get("zsk_algorithms") or [])
        # Older snapshots with key counts may only carry zone-level algorithm IDs.
        if not published and (snapshot.get("ksk_count") or snapshot.get("zsk_count")):
            published = [_dnssec_family(code) for code in snapshot.get("algorithm_ids") or []]
        groups = {
            SIGNING_SIZE_VIEW: _dnssec_size_buckets(snapshot, published),
            "dnssec_published": published,
            "dnssec_signing": [
                _dnssec_family(key.get("algorithm"))
                for key in signing.get("signers") or []
                if signing.get("status") in VERIFIED_SOA_STATUSES
            ],
        }
    elif kind == "oidc_jwks":
        keys = signing_jwks(snapshot)
        families = [_key_family(key.get("kty"), key.get("alg"), key.get("crv")) for key in keys]
        groups = {
            "oidc_keys": families,
            SIGNING_SIZE_VIEW: [
                _signing_size_bucket(family, extract_key_size(key), key.get("crv"))
                for family, key in zip(families, keys, strict=True)
            ],
        }
    elif kind == "tls_probe":
        key_type, key_size, curve = tls_leaf_key(snapshot)
        family = _key_family(key_type, curve=curve)
        groups = {
            "tls_leaf": [family],
            SIGNING_SIZE_VIEW: [_signing_size_bucket(family, key_size, curve or key_type)],
            "tls_kex": [_exchange_family(negotiated_tls_group(snapshot))],
            "tls_encryption": [_cipher_family(snapshot.get("cipher_suite"))],
        }
    elif kind == "ssh_kex":
        groups = {
            "ssh_kex": [_exchange_family(group) for group in snapshot.get("kex_algorithms") or []],
            "ssh_encryption": [_cipher_family(cipher) for cipher in ssh_ciphers(snapshot)],
        }
    else:
        return {}
    return {key: sorted(set(families) - {None}) for key, families in groups.items()}
