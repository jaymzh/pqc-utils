"""
pqc-scan: check post-quantum readiness of servers, local clients and DNSSEC zones.

Each result gets a verdict:
  PQ-hardened   PQ only, no classical fallbacks
  PQ-ready      PQ supported, but classical fallbacks accepted
  NOT PQ-ready  no PQ, or none that would be used in practice

"weak crypto allowed!" is added when something weak is accepted, offered or
published: legacy crypto (CBC, static RSA, SHA-1, ...), 256-bit elliptic curves
(P-256, X25519, Ed25519; see https://words.filippo.io/nsa-advisory/), or keys
and versions below the configured thresholds. `pqc-scan rules` lists them.

Settings can also go in a config file; see --config in each mode's --help.
"""

import argparse
import base64
import concurrent.futures as cf
import datetime
import fnmatch
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tomllib
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field

try:
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAVE_RICH = True
except ImportError:  # fall back to plain text output
    HAVE_RICH = False

from pqc_utils import __version__

OPENSSL = "openssl"

# --------------------------------------------------------------------------
# Service map: port -> (label, kind, starttls-proto)
#   kind: "tls" (TLS from the first byte), "starttls", "ssh", "sniff"
# --------------------------------------------------------------------------
SERVICES = {
    21: ("ftp", "starttls", "ftp"),
    22: ("ssh", "ssh", None),
    25: ("smtp", "starttls", "smtp"),
    80: ("http", "plaintext", None),
    110: ("pop3", "starttls", "pop3"),
    143: ("imap", "starttls", "imap"),
    389: ("ldap", "starttls", "ldap"),
    443: ("https", "tls", None),
    465: ("smtps", "tls", None),
    587: ("submission", "starttls", "smtp"),
    636: ("ldaps", "tls", None),
    853: ("dns-over-tls", "tls", None),
    990: ("ftps", "tls", None),
    993: ("imaps", "tls", None),
    995: ("pop3s", "tls", None),
    2222: ("ssh-alt", "ssh", None),
    3306: ("mysql", "starttls", "mysql"),
    4190: ("sieve", "starttls", "sieve"),
    5222: ("xmpp-client", "starttls", "xmpp"),
    5269: ("xmpp-server", "starttls", "xmpp-server"),
    5432: ("postgres", "starttls", "postgres"),
    5986: ("winrm-https", "tls", None),
    6443: ("k8s-api", "tls", None),
    6697: ("ircs", "tls", None),
    8000: ("http-alt", "sniff", None),
    8080: ("http-alt", "sniff", None),
    8443: ("https-alt", "tls", None),
    8883: ("mqtts", "tls", None),
    9443: ("https-alt", "tls", None),
}

# --------------------------------------------------------------------------
# TLS tables
# --------------------------------------------------------------------------
PQ_TLS_GROUPS = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
]
CLASSICAL_TLS_GROUPS = [
    "x25519",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "x448",
    "brainpoolP256r1tls13",
    "brainpoolP384r1tls13",
    "brainpoolP512r1tls13",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
    "ffdhe6144",
    "ffdhe8192",
]
TLS13_SUITES = [
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
]
LEGACY_CIPHERS = "ALL:COMPLEMENTOFALL:@SECLEVEL=0"


PQ_SIGALGS = ["mldsa44", "mldsa65", "mldsa87"]
CLASSICAL_SIGALGS = [
    "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
    "ed25519", "ed448",
    "ecdsa_brainpoolP256r1tls13_sha256", "ecdsa_brainpoolP384r1tls13_sha384",
    "ecdsa_brainpoolP512r1tls13_sha512",
    "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
    "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
    "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512",
    "rsa_pkcs1_sha224", "ecdsa_sha224", "rsa_pkcs1_sha1", "ecdsa_sha1",
]  # fmt: skip
CURVES = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
CHAIN_RE = re.compile(
    r"^\s*(\d+) s:(.*)\n\s+i:(.*)\n\s+a:PKEY: ([^;]*); sigalg: (.*)\n"
    r"\s+v:NotBefore: (.*); NotAfter: (.*)$",
    re.M,
)


# Filippo Valsorda's reading of the Dec 2026 NSA advisory
# (https://words.filippo.io/nsa-advisory/): 256-bit elliptic curves (P-256,
# X25519, Ed25519) are likely broken or much weaker than thought. RSA isn't
# implicated, but RSA-3072 / P-384 are the floor, with RSA-2048 for legacy only.
# ML-KEM hybrids that include X25519 or P-256 are fine: ML-KEM carries them.
ECC256_WHY = "256-bit ECC, likely broken (NSA advisory, Dec 2026)"

# --------------------------------------------------------------------------
# Weak-crypto policy
#
# Categories have rule IDs that can be allowed wholesale. Ordered things (TLS
# version, RSA and DH sizes) are thresholds instead. Exact algorithm names can
# also be allowed one at a time.
# --------------------------------------------------------------------------
RULES = {
    "ecc-256": "256-bit elliptic curves (P-256, X25519, Ed25519) outside a PQ hybrid",
    "cbc": "CBC-mode ciphers, in TLS suites and SSH, whatever the MAC",
    "tls12-dhe-kex": "finite-field DHE key exchange in TLS 1.2 (server-chosen params, Raccoon)",
    "static-rsa-kex": "static RSA key exchange (no forward secrecy)",
    "anon-kex": "anonymous (unauthenticated) key exchange",
    "broken-cipher": "RC4, DES, 3DES, export-grade, NULL, Blowfish, CAST, and no cipher/MAC",
    "uncommon-cipher": "Camellia, ARIA, SEED, IDEA, GOST and SM2/SM3 (little scrutiny)",
    "short-tag": "authentication tags of 64 bits or less (CCM_8, umac-64, -96 MACs)",
    "sha1-signatures": "SHA-1 signatures (certificates, TLS sigalgs, ssh-rsa, DNSSEC 5/7)",
    "sha1-ds": "SHA-1 DNSSEC DS digests",
    "sha1-kex": "SHA-1 based SSH key exchange",
    "hmac-sha1": "HMAC-SHA1 MACs in SSH",
    "md5": "MD5 (HMAC-MD5, MD5 signatures)",
    "dsa": "DSA keys and signatures",
    "terrapin": "SSH ChaCha20/EtM offered without strict kex (CVE-2023-48795)",
    "ssh-v1": "SSH protocol 1",
    "kyber-draft": "pre-standard Kyber draft groups",
}
TLS_VERSION_ORDER = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
TLS_MIN_VERSIONS = {"1.0": "TLSv1.0", "1.1": "TLSv1.1", "1.2": "TLSv1.2", "1.3": "TLSv1.3"}
THRESHOLDS = {
    "tls_min_version": ("1.2", "lowest TLS version not flagged (1.0, 1.1, 1.2 or 1.3)"),
    "rsa_min_bits": (3072, "smallest RSA key not flagged (certificates, SSH, DNSSEC)"),
    "dh_min_bits": (3072, "smallest finite-field DH group not flagged (ffdhe*, SSH DH groups)"),
}


@dataclass
class WeakPolicy:
    # name -> reason (or None); a set or list of names is accepted too
    allow_rules: dict = field(default_factory=dict)
    allow_algorithms: dict = field(default_factory=dict)
    tls_min_version: str = THRESHOLDS["tls_min_version"][0]
    rsa_min_bits: int = THRESHOLDS["rsa_min_bits"][0]
    dh_min_bits: int = THRESHOLDS["dh_min_bits"][0]

    def __post_init__(self):
        for name in ("allow_rules", "allow_algorithms"):
            v = getattr(self, name)
            if not isinstance(v, dict):
                setattr(self, name, dict.fromkeys(v))

    def allowed_by(self, rule, alg):
        """(what allowed a weak item, the reason given or None), or None."""
        if rule and rule in self.allow_rules:
            return f"rule {rule}", self.allow_rules[rule]
        if alg and alg in self.allow_algorithms:
            return f"algorithm {alg}", self.allow_algorithms[alg]
        return None


POLICY = WeakPolicy()  # replaced from config/flags in main()


def tls_version_weakness(version):
    floor = TLS_MIN_VERSIONS[POLICY.tls_min_version]
    order = TLS_VERSION_ORDER
    if version not in order or order.index(version) >= order.index(floor):
        return None
    if order.index(version) < order.index("TLSv1.2"):
        return "deprecated protocol version (RFC 8996)"
    return f"below tls_min_version ({POLICY.tls_min_version})"


def rsa_size_weakness(bits):
    if bits >= POLICY.rsa_min_bits:
        return None
    if bits < 2048:
        return f"RSA-{bits}: far too small"
    return f"RSA-{bits}: below rsa_min_bits ({POLICY.rsa_min_bits})"


def dh_size_weakness(bits):
    if bits >= POLICY.dh_min_bits:
        return None
    return f"{bits}-bit finite-field DH: below dh_min_bits ({POLICY.dh_min_bits})"


ECC256_TLS_GROUPS = {"x25519", "secp256r1", "brainpoolP256r1tls13"}


def tls_group_weakness(group):
    """(why, rule) for a standalone TLS group, or None."""
    if group in ECC256_TLS_GROUPS:
        return ECC256_WHY, "ecc-256"
    m = re.fullmatch(r"ffdhe(\d+)", group)
    if m and dh_size_weakness(int(m.group(1))):
        return dh_size_weakness(int(m.group(1))), None
    if "Kyber" in group:
        return "pre-standard Kyber draft (obsolete)", "kyber-draft"
    return None


def is_pq_sig(name):
    n = name.upper().replace("-", "").replace("_", "")
    return any(x in n for x in ("MLDSA", "SLHDSA", "FNDSA", "FALCON", "SPHINCS"))


def short_key(desc):
    """'EC, (prime256v1)' -> 'EC P-256', 'RSA, 2048 (bit)' -> 'RSA-2048'."""
    parts = [p.strip() for p in desc.split(",")]
    alg = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    if alg == "EC":
        curve = rest.strip("()")
        return f"EC {CURVES.get(curve, curve)}"
    m = re.match(r"(\d+) \(bit\)", rest)
    if alg in ("RSA", "RSA-PSS", "DSA") and m:
        return f"{alg}-{m.group(1)}"
    return alg


def cn(dn):
    m = re.search(r"CN\s*=\s*([^,/]+)", dn)
    return m.group(1).strip() if m else dn.strip()


def short_date(s):
    try:
        d = datetime.datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z")
        return d.strftime("%Y-%m-%d")
    except ValueError:
        return s.strip()


def parse_chain(output):
    chain = []
    for m in CHAIN_RE.finditer(output):
        chain.append(
            {
                "subject": m.group(2).strip(),
                "issuer": m.group(3).strip(),
                "key": short_key(m.group(4)),
                "sigalg": m.group(5).strip(),
                "not_after": short_date(m.group(7)),
            }
        )
    return chain


def cert_weakness(c):
    """[(why, rule, algorithm)] for one certificate in a chain."""
    out = []
    m = re.match(r"(?:RSA|RSA-PSS)-(\d+)$", c["key"])
    if m and rsa_size_weakness(int(m.group(1))):
        out.append((rsa_size_weakness(int(m.group(1))), None, c["key"]))
    if c["key"] in ("EC P-256", "ED25519", "EC brainpoolP256r1"):
        out.append((f"{c['key']} key: {ECC256_WHY}", "ecc-256", c["key"]))
    if c["key"].startswith("DSA"):
        out.append(("DSA key", "dsa", c["key"]))
    sig = c["sigalg"].lower()
    if c["subject"] != c["issuer"]:
        if "sha1" in sig:
            out.append((f"signed with {c['sigalg']}", "sha1-signatures", c["sigalg"]))
        if "md5" in sig:
            out.append((f"signed with {c['sigalg']}", "md5", c["sigalg"]))
    return out


def tls13_weakness(suite):
    """(why, rule) or None."""
    if "CCM_8" in suite:
        return "CCM_8 has a 64-bit auth tag", "short-tag"
    return None


def tls12_weakness(name):
    """[(why, rule)] for an OpenSSL-named TLS <= 1.2 cipher suite.

    Acceptable: ECDHE key exchange with an AEAD (AES-GCM, ChaCha20-Poly1305,
    AES-CCM). Every CBC suite is flagged, whatever its MAC.
    """
    n = name.upper()
    t = n.split("-")
    r = []
    if "RC4" in n:
        r.append(("RC4", "broken-cipher"))
    if "CBC3" in t or "3DES" in n:
        r.append(("3DES (Sweet32)", "broken-cipher"))
    elif "DES" in t:
        r.append(("single DES", "broken-cipher"))
    if "NULL" in t:
        r.append(("no encryption", "broken-cipher"))
    if n.startswith("EXP"):
        r.append(("export-grade", "broken-cipher"))
    if n.startswith(("ADH", "AECDH")) or "ANON" in n:
        r.append(("anonymous (unauthenticated) key exchange", "anon-kex"))
    elif n.startswith(("DHE-", "EDH-")):
        r.append(("finite-field DHE key exchange (Raccoon, server-chosen params)", "tls12-dhe-kex"))
    elif not n.startswith(("ECDHE-", "PSK", "SRP", "RSA-PSK", "DHE-PSK", "ECDHE-PSK")):
        r.append(("static RSA key exchange (no forward secrecy)", "static-rsa-kex"))
    for c in ("CAMELLIA", "ARIA", "SEED", "IDEA"):
        if c in n:
            r.append((f"{c} (uncommon cipher, little scrutiny)", "uncommon-cipher"))
    aead = any(x in n for x in ("GCM", "CHACHA20", "POLY1305", "CCM"))
    if "CCM8" in n:
        r.append(("CCM_8 has a 64-bit auth tag", "short-tag"))
    whys = [w for w, _ in r]
    if not aead and not any(x in whys for x in ("no encryption", "RC4")):
        mac = "HMAC-MD5" if n.endswith("MD5") else "HMAC-SHA1" if n.endswith("SHA") else "HMAC-SHA2"
        r.append((f"CBC + {mac} (padding-oracle / Lucky13 history)", "cbc"))
    if n.endswith("MD5"):
        r.append(("HMAC-MD5", "md5"))
    return r


# --------------------------------------------------------------------------
# SSH tables
# --------------------------------------------------------------------------
SSH_PSEUDO_KEX = {
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
}
SSH_DH_GROUP_BITS = {
    "diffie-hellman-group1-": 1024,
    "diffie-hellman-group14-": 2048,
    "diffie-hellman-group15-": 3072,
    "diffie-hellman-group16-": 4096,
    "diffie-hellman-group17-": 6144,
    "diffie-hellman-group18-": 8192,
}
SSH_WEAK_SIG = {
    "ssh-rsa": ("ssh-rsa signs with SHA-1", "sha1-signatures"),
    "ssh-rsa-cert-v01@openssh.com": ("ssh-rsa cert signs with SHA-1", "sha1-signatures"),
    "ssh-dss": ("DSA", "dsa"),
    "ssh-dss-cert-v01@openssh.com": ("DSA", "dsa"),
}


def ssh_is_pq_kex(a):
    return any(x in a for x in ("mlkem", "sntrup", "kyber", "frodokem"))


def ssh_is_pq_hostkey(a):
    return any(x in a for x in ("mldsa", "ml-dsa", "slh-dsa", "falcon", "sphincs"))


def ssh_sig_weak(a):
    """(why, rule) for an SSH host-key / user-key signature algorithm, or None."""
    if a in SSH_WEAK_SIG:
        return SSH_WEAK_SIG[a]
    if ssh_is_pq_hostkey(a):  # ML-DSA hybrids like ssh-mldsa44-ed25519 are fine
        return None
    if "ed25519" in a or "nistp256" in a:
        return ECC256_WHY, "ecc-256"
    return None


def ssh_kex_weak(a):
    """[(why, rule)] for an SSH kex algorithm."""
    out = []
    if a.startswith(("curve25519-sha256", "ecdh-sha2-nistp256")):
        out.append((ECC256_WHY, "ecc-256"))
    if a.endswith("-sha1") or (a.startswith("gss-") and "sha1" in a):
        out.append(("SHA-1 based key exchange", "sha1-kex"))
    for prefix, bits in SSH_DH_GROUP_BITS.items():
        if a.startswith(prefix) and dh_size_weakness(bits):
            out.append((dh_size_weakness(bits), None))
    return out


def ssh_cipher_weak(a):
    """(why, rule) or None."""
    if a == "none":
        return "no encryption", "broken-cipher"
    if a.startswith("arcfour"):
        return "RC4", "broken-cipher"
    if a.startswith("3des"):
        return "3DES", "broken-cipher"
    if a.startswith(("blowfish", "cast128")):
        return "64-bit block cipher", "broken-cipher"
    if a.endswith("-cbc") or a.endswith("-cbc@openssh.com") or a == "rijndael-cbc@lysator.liu.se":
        return "CBC mode", "cbc"
    return None


def ssh_mac_weak(a):
    """(why, rule) or None."""
    if a == "none":
        return "no MAC", "broken-cipher"
    if "md5" in a:
        return "HMAC-MD5", "md5"
    if a.endswith("-96") or "-96-" in a or a.endswith("-96@openssh.com"):
        return "truncated 96-bit MAC", "short-tag"
    if a.startswith("hmac-sha1"):
        return "HMAC-SHA1", "hmac-sha1"
    if a.startswith("umac-64"):
        return "64-bit tag", "short-tag"
    return None


# --------------------------------------------------------------------------
# Result model
# --------------------------------------------------------------------------
@dataclass
class Result:
    port: int | None = None
    service: str = ""
    protocol: str = "?"  # tls, starttls/<proto>, ssh, plaintext, unknown
    verdict: str = "UNKNOWN"
    weak: bool = False
    weak_reasons: list = field(default_factory=list)
    opportunistic: bool = False  # weak crypto/fallbacks expected (e.g. MX SMTP)
    pq_exempt: bool = False  # NOT PQ-ready is accepted by config
    pq_exempt_match: str = ""  # the pq_exempt_services entry that matched
    pq_exempt_reason: str = ""
    opportunistic_match: str = ""
    opportunistic_reason: str = ""
    details: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    error: str = ""
    cnsa2: dict | None = None  # {"compliant": bool, "gaps": [...]}
    ssh_auth: dict | None = None  # {"methods": [...]|None, "key_only": bool|None, ...}

    def add_weak(self, item, why, rule=None, alg=None):
        """Record a weak item. Returns True if it counts (isn't allowed by config)."""
        allowed, reason = POLICY.allowed_by(rule, alg or item) or (None, None)
        self.weak_reasons.append(
            {
                "item": item,
                "why": why,
                "rule": rule,
                "allowed": allowed,
                "allowed_reason": reason,
                # set by rank_weak for items from an ordered preference list
                "order": None,
                "preferred_over": None,
            }
        )
        if not allowed:
            self.weak = True
        return not allowed

    def weak_items(self):
        """Weak items that count, i.e. not allowed by config."""
        return list(dict.fromkeys(w["item"] for w in self.weak_reasons if not w["allowed"]))

    def rank_weak(self, start, items):
        """Mark where the weak items recorded since weak_reasons[start] sit in
        `items`, an ordered preference list (as display names).

        A weak item listed ahead of something that isn't weak (or is allowed)
        is "preferred": a peer that supports both gets the weak one. One listed
        only after better items is a "last-resort" that only a peer with
        nothing better would use. With nothing better in the list at all, it's
        the "only" choice. Weak items from unordered sources keep order None.
        """
        batch = self.weak_reasons[start:]
        bad = {w["item"] for w in batch if not w["allowed"]}
        for w in batch:
            if w["item"] not in items:
                continue
            pos = items.index(w["item"])
            later = [i for i in items[pos + 1 :] if i not in bad]
            earlier = [i for i in items[:pos] if i not in bad]
            if later:
                w["order"], w["preferred_over"] = "preferred", later[0]
            else:
                w["order"] = "last-resort" if earlier else "only"

    def weak_last_resort(self):
        """True if every weak item that counts is a last resort in an ordered list."""
        counting = [w for w in self.weak_reasons if not w["allowed"]]
        return bool(counting) and all(w.get("order") == "last-resort" for w in counting)

    def weak_preferred(self):
        """True if a weak item that counts is listed ahead of a better one."""
        return any(w.get("order") == "preferred" for w in self.weak_reasons if not w["allowed"])


# --------------------------------------------------------------------------
# TLS probing via openssl s_client
# --------------------------------------------------------------------------
class TLSProber:
    def __init__(self, host, port, starttls, sni, timeout, xmpphost):
        self.host, self.port = host, port
        self.starttls, self.sni, self.timeout = starttls, sni, timeout
        self.xmpphost = xmpphost
        self.handshakes = 0
        self.last_output = ""

    def _connect_str(self):
        h = f"[{self.host}]" if ":" in self.host else self.host
        return f"{h}:{self.port}"

    def handshake(self, *extra):
        """Return (protocol, cipher) on a successful handshake, otherwise None."""
        cmd = [OPENSSL, "s_client", "-connect", self._connect_str()]
        cmd += ["-servername", self.sni] if self.sni else ["-noservername"]
        if self.starttls:
            cmd += ["-starttls", self.starttls]
            if self.starttls.startswith("xmpp"):
                cmd += ["-xmpphost", self.xmpphost]
        cmd += list(extra)
        self.handshakes += 1
        try:
            p = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            return None
        self.last_output = p.stdout
        m = re.search(r"^New, (\S+), Cipher is (\S+)", p.stdout, re.M)
        if not m or m.group(2) == "(NONE)":
            return None
        return m.group(1), m.group(2)


# How s_client names some groups in "Peer Temp Key", where it differs from ours.
GROUP_OUTPUT_ALIASES = {"prime256v1": "secp256r1"}


def negotiated_group(output, offered):
    """The group (from `offered`) a handshake's s_client output says was used."""
    m = re.search(r"^Negotiated TLS1\.3 group: (\S+)", output, re.M) or re.search(
        r"^(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\s]+)", output, re.M
    )
    if not m:
        return None
    name = GROUP_OUTPUT_ALIASES.get(m.group(1), m.group(1)).lower()
    if name == "dh":  # "Peer Temp Key: DH, 2048 bits"
        bits = re.search(r"Temp Key: DH, (\d+) bits", output)
        name = f"ffdhe{bits.group(1)}" if bits else None
    return next((g for g in offered if g.lower() == name), None)


# How a server treats the weak items in a list, as the detail rows show it.
SERVER_CHOICE_TEXT = {
    "avoids": "avoids weak",
    "prefers": "prefers weak",
    "client": "client's choice",
    "only": "nothing better",
}


def rank_by_server(res, start, prober, base, flag, items, pick, label=str, fmt=None, tail=""):
    """Rank the weak items recorded since weak_reasons[start] by how the
    server chooses among `items`, the ones it accepts (raw names, as the
    command line takes them). `label(item)` gives an item's weak_reasons name.

    Offers the weak items first: a server that still picks a better one avoids
    weak crypto, so the weak items are last resorts. Otherwise offers the
    better ones first: a server that still picks a weak one prefers it. One
    that picks whatever comes first follows the client's order, which leaves
    the weak items unranked. Returns what was found (a SERVER_CHOICE_TEXT key),
    or None if there's nothing to compare or it can't be told.
    """
    batch = res.weak_reasons[start:]
    counting = {w["item"] for w in batch if not w["allowed"]}
    bad = [i for i in items if label(i) in counting]
    good = [i for i in items if label(i) not in counting]
    if not bad:
        return None

    def mark(item_labels, order, over=None):
        for w in batch:
            if w["item"] in item_labels:
                w["order"], w["preferred_over"] = order, over

    if not good:
        mark({label(i) for i in bad}, "only")
        return "only"
    fmt = fmt or (lambda i, n: i)

    def offer(order):
        r = prober.handshake(*base, flag, ":".join(fmt(i, n) for n, i in enumerate(order)) + tail)
        return pick(r)

    p = offer(bad + good)
    if p in good:
        mark({label(i) for i in bad}, "last-resort")
        return "avoids"
    if p not in bad:
        return None
    p2 = offer(good + bad)
    if p2 in bad:
        mark({label(p), label(p2)}, "preferred", label(good[0]))
        return "prefers"
    return "client" if p2 in good else None


def server_tiers(prober, base, flag, items, pick, fmt=None, tail=""):
    """The server's preference among `items` (all ones it accepts), as tiers:
    [[a], [b, c]] means it picks a over anything, then b or c, whichever the
    client lists first. None if a handshake can't be read.

    Each step offers what's left in order and reversed: the same pick both
    times is the server's next choice. Different picks mean a tier, whose
    members are the items the server picks when the client lists them first.
    """
    fmt = fmt or (lambda i, n: i)

    def offer(order):
        r = prober.handshake(*base, flag, ":".join(fmt(i, n) for n, i in enumerate(order)) + tail)
        return pick(r)

    tiers, rest = [], list(items)
    while len(rest) > 1:
        a, b = offer(rest), offer(rest[::-1])
        if a not in rest or b not in rest:
            return None
        if a == b:
            tier = [a]
        else:
            tier = [x for x in rest if x in (a, b) or offer([x] + [y for y in rest if y != x]) == x]
        tiers.append(tier)
        rest = [x for x in rest if x not in tier]
    if rest:
        tiers.append(rest)
    return tiers


def rank_by_tiers(res, start, tiers, label=str):
    """Rank the weak items recorded since weak_reasons[start] by the server's
    preference tiers (see server_tiers). A weak item is preferred if the
    server picks it over something better, a last resort if everything better
    wins over it, and unranked if a better item shares its tier, where the
    client decides. Returns the list's SERVER_CHOICE_TEXT key, or None.
    """
    batch = res.weak_reasons[start:]
    counting = {w["item"] for w in batch if not w["allowed"]}
    if not tiers:
        return None
    flat = list(dict.fromkeys(label(i) for t in tiers for i in t))
    if not any(i in counting for i in flat):
        return None
    tier_of = {}
    for n, t in enumerate(tiers):
        for i in t:
            tier_of.setdefault(label(i), n)
    better = [i for i in flat if i not in counting]
    found = set()
    for w in batch:
        n = tier_of.get(w["item"])
        if n is None:
            continue
        later = [i for i in better if tier_of[i] > n]
        if later:
            w["order"], w["preferred_over"] = "preferred", later[0]
        elif any(tier_of[i] == n for i in better):
            w["order"] = None
        else:
            w["order"] = "last-resort" if better else "only"
        if w["item"] in counting:
            found.add(w["order"])
    if "preferred" in found:
        return "prefers"
    if None in found:
        return "client"
    return "only" if found == {"only"} else "avoids"


def fmt_tiers(tiers, label=str):
    """'a > [b | c]': a is preferred, then b or c as the client lists them."""
    if not tiers:
        return None
    names = [" | ".join(label(i) for i in t) for t in tiers]
    text = " > ".join(f"[{n}]" if len(t) > 1 else n for n, t in zip(names, tiers, strict=True))
    if len(tiers) == 1 and len(tiers[0]) > 1:
        text += " (client's choice)"
    return text


def key_share_first4(g, n):
    """Spell a group with a key share for the first four, OpenSSL's limit, so
    the server picks by preference rather than to save a round trip."""
    return ("*" if n < 4 else "") + g


def probe_certs(res, prober, local_sigalgs, tls13):
    """Ask for a PQ-signed and a classically-signed certificate separately.

    A server can hold both and pick by the client's signature_algorithms.
    Each chain is filed by its leaf key type, not by which probe returned it.
    """
    base = ["-tls1_3"] if tls13 else ["-tls1_2", "-cipher", LEGACY_CIPHERS]
    certs = {}
    probes = [CLASSICAL_SIGALGS]
    if tls13:  # ML-DSA is TLS 1.3 only
        probes.insert(0, PQ_SIGALGS)
    for algs in probes:
        if local_sigalgs is not None:
            algs = [a for a in algs if a in local_sigalgs]
        if not algs or not prober.handshake(*base, "-sigalgs", ":".join(algs)):
            continue
        chain = parse_chain(prober.last_output)
        if chain:
            certs["pq" if is_pq_sig(chain[0]["key"]) else "classical"] = chain
    res.details["pq_cert"] = certs.get("pq")
    res.details["classical_cert"] = certs.get("classical")

    res.details["cert_weak"] = False
    for chain in certs.values():
        for c in chain:
            for why, rule, alg in cert_weakness(c):
                if res.add_weak(f"cert {cn(c['subject'])}", why, rule, alg):
                    res.details["cert_weak"] = True


def chain_fully_pq(chain):
    """Every key is PQ, and every CA signature (not a root's self-signature) is PQ."""
    return all(is_pq_sig(c["key"]) for c in chain) and all(
        is_pq_sig(c["sigalg"]) for c in chain if c["subject"] != c["issuer"]
    )


def cert_fallbacks(d, strict_certs):
    """Reasons the certificates keep a service from being PQ-hardened."""
    pq, classical = d.get("pq_cert"), d.get("classical_cert")
    if not strict_certs:
        return ["weak certificate chain"] if d.get("cert_weak") else []
    why = []
    if not pq:
        why.append("no PQ certificate (--strict-tls-certs)")
    elif not chain_fully_pq(pq):
        why.append("PQ certificate chain has classical keys or signatures (--strict-tls-certs)")
    if classical:
        why.append("classical certificate also offered (--strict-tls-certs)")
    return why


def probe_tls(res, prober, local_groups, local_sigalgs=None, strict_certs=False):
    d = res.details
    versions = []
    choices = {}  # list -> how the server chooses among weak and better items

    # TLS 1.3
    if prober.handshake("-tls1_3"):
        versions.append("TLSv1.3")
        pq = [g for g in PQ_TLS_GROUPS if g in local_groups]
        cl = [g for g in CLASSICAL_TLS_GROUPS if g in local_groups]
        d["pq_groups"] = [g for g in pq if prober.handshake("-tls1_3", "-groups", g)]
        # Skip the per-group probes if no classical group works at all.
        if prober.handshake("-tls1_3", "-groups", ":".join(cl)):
            d["classical_groups_tls13"] = [
                g for g in cl if prober.handshake("-tls1_3", "-groups", g)
            ]
        else:
            d["classical_groups_tls13"] = []
        start = len(res.weak_reasons)
        for g in d["classical_groups_tls13"]:
            w = tls_group_weakness(g)
            if w:
                res.add_weak(group_name(g), w[0], w[1], g)
        groups = d["pq_groups"] + d["classical_groups_tls13"]
        d["tls13_group_order"] = server_tiers(
            prober,
            ["-tls1_3"],
            "-groups",
            groups,
            lambda r: r and negotiated_group(prober.last_output, groups),
            fmt=key_share_first4,
        )
        choices["TLS 1.3 groups"] = rank_by_tiers(
            res, start, d["tls13_group_order"], label=group_name
        )
        start = len(res.weak_reasons)
        d["tls13_suites"] = [
            s for s in TLS13_SUITES if prober.handshake("-tls1_3", "-ciphersuites", s)
        ]
        for s in d["tls13_suites"]:
            w = tls13_weakness(s)
            if w:
                res.add_weak(s, *w)
        d["tls13_suite_order"] = server_tiers(
            prober, ["-tls1_3"], "-ciphersuites", d["tls13_suites"], lambda r: r and r[1]
        )
        choices["TLS 1.3 suites"] = rank_by_tiers(res, start, d["tls13_suite_order"])
    else:
        d["pq_groups"], d["classical_groups_tls13"], d["tls13_suites"] = [], [], []
        d["tls13_group_order"] = d["tls13_suite_order"] = None

    # TLS 1.2: list the accepted ciphers by dropping each one as it is accepted.
    if prober.handshake("-tls1_2", "-cipher", LEGACY_CIPHERS):
        versions.append("TLSv1.2")
        accepted = []
        while len(accepted) < 100:
            cs = LEGACY_CIPHERS + "".join(f":!{c}" for c in accepted)
            r = prober.handshake("-tls1_2", "-cipher", cs)
            if not r or r[1] in accepted:
                break
            accepted.append(r[1])
        d["tls12_ciphers"] = accepted
        start = len(res.weak_reasons)
        for c in accepted:
            for why, rule in tls12_weakness(c):
                res.add_weak(c, why, rule)
        choices["TLS 1.2 ciphers"] = rank_by_server(
            res,
            start,
            prober,
            ["-tls1_2"],
            "-cipher",
            accepted,
            lambda r: r and r[1],
            tail=":@SECLEVEL=0",
        )
        groups12 = []
        if any(c.startswith("ECDHE-") for c in accepted):
            base = ["-tls1_2", "-cipher", LEGACY_CIPHERS]
            local = [g for g in CLASSICAL_TLS_GROUPS if g in local_groups]

            # In TLS 1.2 the client's groups also limit which ECDSA certificates
            # it takes, so a group that fails alone may only be missing the
            # certificate's curve. Try it again ahead of all the others.
            def works12(g):
                return any(
                    prober.handshake(*base, "-groups", ":".join(offer))
                    and negotiated_group(prober.last_output, offer) == g
                    for offer in ([g], [g] + [x for x in local if x != g])
                )

            groups12 = [g for g in local if works12(g)]
        if groups12:
            start = len(res.weak_reasons)
            if any(g in ("x25519", "secp256r1") for g in groups12):
                res.add_weak(
                    "TLS 1.2 ECDHE", f"key exchange over x25519/P-256: {ECC256_WHY}", "ecc-256"
                )
            d["tls12_groups"] = groups12
            d["tls12_group_order"] = server_tiers(
                prober,
                base,
                "-groups",
                groups12,
                lambda r: r and negotiated_group(prober.last_output, groups12),
            )
            choices["TLS 1.2 groups"] = rank_by_tiers(
                res,
                start,
                d["tls12_group_order"],
                label=lambda g: "TLS 1.2 ECDHE" if tls_group_weakness(g) else g,
            )

    for flag, name in (("-tls1_1", "TLSv1.1"), ("-tls1", "TLSv1.0")):
        if prober.handshake(flag, "-cipher", LEGACY_CIPHERS):
            versions.append(name)

    # The highest version both sides support always wins, so versions are
    # already in the server's order.
    start = len(res.weak_reasons)
    for v in versions:
        w = tls_version_weakness(v)
        if w:
            res.add_weak(v, w)
    res.rank_weak(start, versions)
    d["versions"] = versions
    d["server_choice"] = {k: v for k, v in choices.items() if v}
    if versions:
        probe_certs(res, prober, local_sigalgs, tls13="TLSv1.3" in versions)
    d["handshakes"] = prober.handshakes
    if not versions:
        return False

    pq = d.get("pq_cert")
    if not strict_certs and pq and not chain_fully_pq(pq):
        res.notes.append("PQ leaf certificate, but the chain has classical keys or signatures")

    why = []
    if d["classical_groups_tls13"]:
        why.append("classical TLS 1.3 groups accepted")
    if versions != ["TLSv1.3"]:
        why.append("pre-1.3 TLS accepted (always classical kex)")
    why += cert_fallbacks(d, strict_certs)
    if not d["pq_groups"]:
        res.verdict = "NOT PQ-ready"
    elif why:
        res.verdict = "PQ-ready"
        res.notes.append("fallbacks: " + "; ".join(why))
    else:
        res.verdict = "PQ-hardened"
    return True


# --------------------------------------------------------------------------
# SSH probing (KEXINIT is sent in the clear)
# --------------------------------------------------------------------------
class _Buf:
    def __init__(self, sock):
        self.s, self.b = sock, b""

    def _fill(self):
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed")
        self.b += chunk

    def line(self, limit=8192):
        while b"\n" not in self.b:
            if len(self.b) > limit:
                raise ValueError("line too long")
            self._fill()
        ln, self.b = self.b.split(b"\n", 1)
        return ln.rstrip(b"\r")

    def exact(self, n):
        while len(self.b) < n:
            self._fill()
        out, self.b = self.b[:n], self.b[n:]
        return out


def ssh_kexinit(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        buf = _Buf(s)
        s.sendall(b"SSH-2.0-pqc_scan_0.1\r\n")
        for _ in range(64):
            banner = buf.line()
            if banner.startswith(b"SSH-"):
                break
        else:
            raise ValueError("no SSH banner")
        plen, padlen = struct.unpack(">IB", buf.exact(5))
        if plen > 256 * 1024:
            raise ValueError("bogus packet length")
        body = buf.exact(plen - 1)
        payload = body[: len(body) - padlen]
        if payload[0] != 20:
            raise ValueError(f"expected KEXINIT, got msg {payload[0]}")
        off, lists = 17, []
        for _ in range(10):
            (ln,) = struct.unpack(">I", payload[off : off + 4])
            off += 4
            raw = payload[off : off + ln].decode("ascii", "replace")
            lists.append(raw.split(",") if raw else [])
            off += ln
    keys = [
        "kex",
        "hostkey",
        "enc_c2s",
        "enc_s2c",
        "mac_c2s",
        "mac_s2c",
        "comp_c2s",
        "comp_s2c",
        "lang_c2s",
        "lang_s2c",
    ]
    return banner.decode("ascii", "replace"), dict(zip(keys, lists, strict=True))


def ssh_rsa_host_key_bits(host, port, timeout):
    """Fetch the RSA host key with ssh-keyscan and return its modulus size."""
    try:
        p = subprocess.run(
            ["ssh-keyscan", "-t", "rsa", "-p", str(port), "-T", str(int(max(timeout, 1))), host],
            capture_output=True,
            text=True,
            timeout=timeout * 2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "ssh-rsa":
            try:
                blob = base64.b64decode(parts[2])
                off, fields = 0, []
                for _ in range(3):  # string "ssh-rsa", mpint e, mpint n
                    (n,) = struct.unpack(">I", blob[off : off + 4])
                    fields.append(blob[off + 4 : off + 4 + n])
                    off += 4 + n
                return int.from_bytes(fields[2], "big").bit_length()
            except (ValueError, struct.error, IndexError):
                return None
    return None


def parse_ssh_auth_probe(stderr):
    """Parse server-sig-algs and advertised auth methods from `ssh -vvv` stderr.

    Returns (sig_algs, auth_methods), each a list of strings or None.
    """
    algs_m = re.findall(r"server-sig-algs=<([^>]*)>", stderr)
    algs = [a for a in algs_m[-1].split(",") if a] if algs_m else None
    meth_m = re.findall(r"Authentications that can continue:\s*([^\r\n]+)", stderr)
    methods = [m.strip() for m in meth_m[-1].split(",") if m.strip()] if meth_m else None
    return algs, methods


def ssh_auth_probe(host, port, timeout):
    """Return (server-sig-algs, auth_methods) via the local OpenSSH client.

    Both come from a single `ssh -vvv` run with PreferredAuthentications=none:
    server-sig-algs arrives in SSH_MSG_EXT_INFO after encryption starts, and
    the server's refusal lists the authentication methods that can continue.
    The server will log a failed login for the probe user.
    """
    cmd = [
        "ssh", "-vvv", "-p", str(port),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=none",
        "-o", f"ConnectTimeout={int(max(timeout, 1))}",
        "-F", "/dev/null",
        f"pqc-scan@{host}", "true",
    ]  # fmt: skip
    try:
        p = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout * 2,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    return parse_ssh_auth_probe(p.stderr)


def ssh_user_auth_algs(host, port, timeout):
    """Return the server-sig-algs list (accepted user-key algorithms), or None."""
    return ssh_auth_probe(host, port, timeout)[0]


def check_ssh_auth(res, auth_probe=True):
    """Classify an SSH server's advertised authentication methods."""
    if res.protocol != "ssh" or res.verdict in ("ERROR", "UNKNOWN", "CLOSED", "FILTERED"):
        return
    methods = res.details.get("auth_methods")
    if methods is None:
        res.ssh_auth = {
            "methods": None,
            "key_only": None,
            "password_allowed": None,
            "status": "unknown",
        }
        if not auth_probe:
            res.notes.append("SSH auth methods not checked (--no-ssh-auth-probe)")
        return
    has_pw = "password" in methods
    has_kbd = "keyboard-interactive" in methods
    password_allowed = has_pw or has_kbd
    key_only = (
        bool(methods) and "publickey" in methods and not password_allowed and "none" not in methods
    )
    if "none" in methods:
        status = "no auth!"
    elif has_pw and has_kbd:
        status = "password + kbd-interactive"
    elif has_pw:
        status = "password allowed"
    elif has_kbd:
        status = "kbd-interactive allowed"
    elif key_only:
        status = "key-only"
    else:
        status = ", ".join(methods) if methods else "none"
    res.ssh_auth = {
        "methods": methods,
        "key_only": key_only,
        "password_allowed": password_allowed,
        "status": status,
    }


def probe_ssh(res, host, port, timeout, auth_probe=True):
    banner, k = ssh_kexinit(host, port, timeout)
    d = res.details
    d["banner"] = banner
    kex = [a for a in k["kex"] if a not in SSH_PSEUDO_KEX]
    d["kex"] = kex
    d["pq_kex"] = [a for a in kex if ssh_is_pq_kex(a)]
    d["classical_kex"] = [a for a in kex if not ssh_is_pq_kex(a)]
    d["hostkey"] = k["hostkey"]
    d["pq_hostkey"] = [a for a in k["hostkey"] if ssh_is_pq_hostkey(a)]
    d["classical_hostkey"] = [a for a in k["hostkey"] if not ssh_is_pq_hostkey(a)]
    if auth_probe:
        d["user_auth_algs"], d["auth_methods"] = ssh_auth_probe(host, port, timeout)
    else:
        d["user_auth_algs"], d["auth_methods"] = None, None
    ua = d["user_auth_algs"] or []
    d["pq_user_auth_algs"] = [x for x in ua if ssh_is_pq_hostkey(x)]
    d["classical_user_auth_algs"] = [x for x in ua if not ssh_is_pq_hostkey(x)]
    d["ciphers"] = list(dict.fromkeys(k["enc_c2s"] + k["enc_s2c"]))
    d["macs"] = list(dict.fromkeys(k["mac_c2s"] + k["mac_s2c"]))
    d["strict_kex"] = "kex-strict-s-v00@openssh.com" in k["kex"]

    if banner.startswith("SSH-1."):
        res.add_weak("SSH-1", "SSH protocol 1 offered", "ssh-v1")
    for a in kex:
        for why, rule in ssh_kex_weak(a):
            res.add_weak(a, f"kex: {why}", rule)
    for a in d["hostkey"]:
        w = ssh_sig_weak(a)
        if w:
            res.add_weak(a, f"host key: {w[0]}", w[1])
    if any(a.startswith(("rsa-sha2-", "ssh-rsa")) for a in d["hostkey"]):
        bits = ssh_rsa_host_key_bits(host, port, timeout)
        d["rsa_host_key_bits"] = bits
        w = rsa_size_weakness(bits) if bits else None
        if w:
            res.add_weak(f"RSA-{bits} host key", w, alg=f"RSA-{bits}")
    for a in d["user_auth_algs"] or []:
        w = ssh_sig_weak(a)
        if w:
            res.add_weak(a, f"accepted for user keys: {w[0]}", w[1])
    for a in d["ciphers"]:
        w = ssh_cipher_weak(a)
        if w:
            res.add_weak(a, f"cipher: {w[0]}", w[1])
    for a in d["macs"]:
        w = ssh_mac_weak(a)
        if w:
            res.add_weak(a, f"MAC: {w[0]}", w[1])
    terrapin_prone = any(c == "chacha20-poly1305@openssh.com" for c in d["ciphers"]) or any(
        "-etm@" in m for m in d["macs"]
    )
    if terrapin_prone and not d["strict_kex"]:
        res.add_weak(
            "Terrapin", "CVE-2023-48795: ChaCha20/EtM offered without strict kex", "terrapin"
        )

    fallbacks = []
    if d["classical_kex"]:
        fallbacks.append("classical kex")
    if d["classical_hostkey"]:
        fallbacks.append("classical host keys")
    ua = d["user_auth_algs"]
    if ua is None:
        if auth_probe:
            res.notes.append("could not read accepted user-key algorithms (server-sig-algs)")
    elif d["classical_user_auth_algs"]:
        fallbacks.append("classical user keys accepted")

    missing = []
    if not d["pq_kex"]:
        missing.append("no PQ kex")
    if not d["pq_hostkey"]:
        missing.append("no PQ host keys")
    if ua is not None and not d["pq_user_auth_algs"]:
        missing.append("no PQ user keys accepted")
    if missing:
        res.verdict = "NOT PQ-ready"
        if d["pq_kex"] or d["pq_hostkey"] or d["pq_user_auth_algs"]:
            res.notes.append("missing: " + "; ".join(missing))
    elif fallbacks:
        res.verdict = "PQ-ready"
        res.notes.append("fallbacks: " + "; ".join(fallbacks))
    else:
        res.verdict = "PQ-hardened"


# --------------------------------------------------------------------------
# CNSA 2.0 (NSA Commercial National Security Algorithm Suite 2.0)
#   ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512; TLS 1.3 only. Hybrids with
#   P-384 are accepted. A service passes only if everything it accepts is
#   CNSA 2.0, since a client could otherwise negotiate something else.
# --------------------------------------------------------------------------
CNSA2_TLS_GROUPS = {"MLKEM1024", "SecP384r1MLKEM1024"}
CNSA2_TLS_SUITES = {"TLS_AES_256_GCM_SHA384"}
CNSA2_SSH_KEX = {"mlkem1024nistp384-sha384"}
CNSA2_SSH_CIPHERS = {"aes256-gcm@openssh.com"}


def cnsa2_sig_ok(name):
    n = name.upper().replace("-", "").replace("_", "")
    return "MLDSA87" in n and "25519" not in n


def _extra(label, accepted, allowed):
    bad = [a for a in accepted if a not in allowed]
    return [f"{label}: {', '.join(bad)}"] if bad else []


def cnsa2_tls_gaps(d):
    gaps = []
    if d.get("versions") != ["TLSv1.3"]:
        gaps.append(f"TLS 1.3 only (accepts {', '.join(d.get('versions', []))})")
    groups = d.get("pq_groups", []) + d.get("classical_groups_tls13", [])
    if not set(groups) & CNSA2_TLS_GROUPS:
        gaps.append("no ML-KEM-1024 key exchange")
    gaps += _extra("non-CNSA groups accepted", groups, CNSA2_TLS_GROUPS)
    gaps += _extra("non-CNSA suites accepted", d.get("tls13_suites", []), CNSA2_TLS_SUITES)
    if d.get("tls12_ciphers"):
        gaps.append("TLS 1.2 ciphers accepted")
    pq, classical = d.get("pq_cert"), d.get("classical_cert")
    if classical:
        gaps.append(f"classical certificate offered ({classical[0]['key']})")
    if not pq:
        gaps.append("no ML-DSA-87 certificate")
    else:
        bad = [
            f"{cn(c['subject'])}: {c['key']}/{c['sigalg']}"
            for c in pq
            if not cnsa2_sig_ok(c["key"])
            or (c["subject"] != c["issuer"] and not cnsa2_sig_ok(c["sigalg"]))
        ]
        if bad:
            gaps.append("certificate chain not all ML-DSA-87 (" + "; ".join(bad) + ")")
    return gaps


def cnsa2_ssh_gaps(d):
    gaps = []
    if not set(d.get("kex", [])) & CNSA2_SSH_KEX:
        gaps.append("no mlkem1024nistp384-sha384 kex")
    gaps += _extra("non-CNSA kex offered", d.get("kex", []), CNSA2_SSH_KEX)
    gaps += _extra("non-CNSA ciphers offered", d.get("ciphers", []), CNSA2_SSH_CIPHERS)
    if not any(cnsa2_sig_ok(a) for a in d.get("hostkey", [])):
        gaps.append("no ML-DSA-87 host key")
    gaps += _extra(
        "non-CNSA host keys",
        [a for a in d.get("hostkey", []) if not cnsa2_sig_ok(a)],
        set(),
    )
    ua = d.get("user_auth_algs")
    if ua is None:
        gaps.append("could not verify accepted user-key algorithms")
    else:
        gaps += _extra("non-CNSA user keys accepted", [a for a in ua if not cnsa2_sig_ok(a)], set())
    return gaps


def check_cnsa2(res):
    if res.verdict in ("NO CRYPTO", "NO TLS", "ERROR", "UNKNOWN", "CLOSED", "FILTERED"):
        return
    gaps = cnsa2_ssh_gaps(res.details) if res.protocol == "ssh" else cnsa2_tls_gaps(res.details)
    res.cnsa2 = {"compliant": not gaps, "gaps": gaps}


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------
PLAINTEXT_PORTS = {p for p, v in SERVICES.items() if v[1] == "plaintext"}


def port_state(host, port, timeout):
    """'open', 'closed' (connection refused) or 'filtered' (timed out/unreachable)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


# Services where weak crypto and fallbacks are the right call: refusing them
# means falling back to plaintext (RFC 7435). Port 25 is MX-to-MX SMTP.
DEFAULT_OPPORTUNISTIC_SERVICES = {25: "MX-to-MX SMTP: the alternative is often plaintext"}
# No PQ DNSSEC algorithm is standardized yet, so no signed zone can be PQ-ready:
# don't flag what operators can't fix. Drop this once one is.
DEFAULT_PQ_EXEMPT = {"domain": {"*": "no PQ DNSSEC algorithm is standardized yet"}}


def _service_entry(item):
    item = str(item).strip()
    return int(item) if item.isdigit() else item.lower().rstrip(".")


def parse_service_list(spec):
    """Ports and names, with optional reasons -> {entry: reason or None}.

    Takes '25,smtp,*.example.com', [25, "smtp"], or {"wget": "why"} (from a
    config table). Names may be shell-style patterns (*, ?, [...]).
    """
    if spec is None:
        return {}
    if isinstance(spec, dict):
        pairs = spec.items()
    else:
        items = spec.split(",") if isinstance(spec, str) else spec
        pairs = ((i, None) for i in items)
    out = {}
    for item, reason in pairs:
        if str(item).strip():
            out[_service_entry(item)] = reason or None
    return out


def service_match(res, services):
    """The entry a result matches, or None. Ports and exact names win over globs."""
    name = res.service.lower().rstrip(".")
    if res.port in services:
        return res.port
    if name in services:
        return name
    for entry in services:
        if isinstance(entry, str) and fnmatch.fnmatchcase(name, entry):
            return entry
    return None


def service_matches(res, services):
    return service_match(res, services) is not None


def mark_pq_exempt(results, services):
    for r in results:
        if r.verdict != "NOT PQ-ready":
            continue
        entry = service_match(r, services)
        if entry is not None:
            r.pq_exempt = True
            r.pq_exempt_match = str(entry)
            r.pq_exempt_reason = services[entry] or ""
            if r.pq_exempt_reason in r.notes:
                r.notes.remove(r.pq_exempt_reason)  # the exceptions list says it


def mark_opportunistic(res, services):
    entry = service_match(res, services)
    if entry is not None:
        res.opportunistic = True
        res.opportunistic_match = str(entry)
        res.opportunistic_reason = services[entry] or ""


ALLOW_SETTINGS = {"rule": "weak_crypto_allow_rules", "algorithm": "weak_crypto_allow_algorithms"}


def exceptions(r, weak=True):
    """What config excused for a result: [(what, matched setting entry, reason)].

    With weak=False, allowed weak items are left out (the weak table shows them).
    """
    out = []
    if r.pq_exempt:
        out.append(
            ("NOT PQ-ready allowed", f"pq_exempt_services: {r.pq_exempt_match}", r.pq_exempt_reason)
        )
    if r.opportunistic:
        out.append(
            (
                "opportunistic: weak crypto and fallbacks expected",
                f"opportunistic_services: {r.opportunistic_match}",
                r.opportunistic_reason,
            )
        )
    allowed = {}  # (label, reason) -> items
    for w in r.weak_reasons if weak else []:
        if w.get("allowed"):
            allowed.setdefault((w["allowed"], w.get("allowed_reason")), []).append(w["item"])
    for (label, reason), items in allowed.items():
        kind, _, name = label.partition(" ")
        what = "weak crypto allowed: " + ", ".join(dict.fromkeys(items))
        out.append((what, f"{ALLOW_SETTINGS.get(kind, kind)}: {name}", reason or ""))
    return out


def unreachable_result(port, state):
    """A row for a port that was asked for by name but couldn't be reached."""
    res = Result(port=port, service=SERVICES.get(port, ("?",))[0], protocol="-")
    res.verdict = state.upper()
    if state == "closed":
        res.notes.append("connection refused")
    else:
        res.notes.append("no response (firewalled, or blocked on the way)")
        if port == 25:
            res.notes.append("many ISPs and cloud providers block outbound port 25")
    return res


def sniff(host, port, timeout):
    """Return the first bytes the server sends unprompted (b"" if none)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(min(timeout, 3))
            try:
                return s.recv(1024)
            except TimeoutError:
                return b""
    except OSError:
        return b""


def looks_like_http(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            return s.recv(16).startswith(b"HTTP/")
    except OSError:
        return False


def classify(host, port, timeout):
    """Return (label, kind, starttls) for an open port."""
    if port in SERVICES and SERVICES[port][1] not in ("sniff", "plaintext"):
        return SERVICES[port]
    label = SERVICES.get(port, ("?",))[0]
    b = sniff(host, port, timeout)
    if b.startswith(b"SSH-"):
        return ("ssh", "ssh", None)
    if b.startswith(b"220"):
        if b"FTP" in b.upper():
            return ("ftp", "starttls", "ftp")
        return ("smtp", "starttls", "smtp")
    if b.startswith(b"* OK"):
        return ("imap", "starttls", "imap")
    if b.startswith(b"+OK"):
        return ("pop3", "starttls", "pop3")
    if len(b) > 4 and b[4] == 0x0A:  # MySQL handshake v10
        return ("mysql", "starttls", "mysql")
    if b:
        return (label if label != "?" else "unknown", "plaintext", None)
    return (label, "tls-or-plain", None)


def scan_service(host, port, args, local_groups, local_sigalgs=None):
    res = _scan_service(host, port, args, local_groups, local_sigalgs)
    if args.cnsa2:
        check_cnsa2(res)
    if getattr(args, "ssh_auth_methods", False):
        check_ssh_auth(res, auth_probe=args.ssh_auth_probe)
    return res


def _scan_service(host, port, args, local_groups, local_sigalgs=None):
    label, kind, starttls = classify(host, port, args.timeout)
    res = Result(port=port, service=label)
    xmpphost = args.sni or host
    try:
        if kind == "ssh":
            res.protocol = "ssh"
            probe_ssh(res, host, port, args.timeout, args.ssh_auth_probe)
            return res
        if kind == "plaintext":
            res.protocol, res.verdict = "plaintext", "NO CRYPTO"
            res.notes.append("server speaks an unrecognized cleartext protocol")
            return res
        if kind in ("tls", "tls-or-plain"):
            res.protocol = "tls"
            p = TLSProber(host, port, None, args.sni, args.timeout, xmpphost)
            if probe_tls(res, p, local_groups, local_sigalgs, args.strict_tls_certs):
                return res
            if kind == "tls":
                res.verdict, res.error = "NO TLS", "TLS handshake failed for every version"
                return res
            if looks_like_http(host, port, args.timeout):
                res.service, res.protocol = "http", "plaintext"
                res.verdict = "NO CRYPTO"
                res.notes.append("plaintext HTTP")
            else:
                res.protocol, res.verdict = "unknown", "NO CRYPTO"
                res.notes.append("no TLS or SSH detected")
            return res
        # starttls
        res.protocol = f"starttls/{starttls}"
        p = TLSProber(host, port, starttls, args.sni, args.timeout, xmpphost)
        if not probe_tls(res, p, local_groups, local_sigalgs, args.strict_tls_certs):
            res.verdict = "NO TLS"
            res.error = "STARTTLS not offered or handshake failed"
        return res
    except Exception as e:  # noqa: BLE001 - one service must not kill the scan
        res.verdict, res.error = "ERROR", f"{type(e).__name__}: {e}"
        return res


# --------------------------------------------------------------------------
# Environment checks / CLI
# --------------------------------------------------------------------------
def local_tls_groups():
    try:
        out = subprocess.run(
            [OPENSSL, "list", "-tls-groups"], capture_output=True, text=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return set()
    return set(out.strip().replace("\n", ":").split(":"))


def local_tls_sigalgs():
    try:
        out = subprocess.run(
            [OPENSSL, "list", "-tls-signature-algorithms"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return set(out.strip().replace("\n", ":").split(":"))


def local_missing_legacy():
    try:
        out = subprocess.run(
            [OPENSSL, "ciphers", LEGACY_CIPHERS], capture_output=True, text=True
        ).stdout
    except OSError:
        return []
    have = out.strip().split(":")
    checks = {"RC4": "RC4", "3DES": "DES-CBC3", "NULL": "NULL", "EXPORT": "EXP"}
    return [k for k, v in checks.items() if not any(v in c for c in have)]


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


COLORS = {
    "PQ-hardened": "32",
    "PQ-ready": "1;33",
    "NOT PQ-ready": "31",
    "NO CRYPTO": "31",
    "NO TLS": "31",
    "ERROR": "35",
    "CLOSED": "2",
    "FILTERED": "2",
    "UNSIGNED": "31",
    "BOGUS": "1;31",
}


GROUP_ALIASES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


def group_name(g):
    return f"{g} ({GROUP_ALIASES[g]})" if g in GROUP_ALIASES else g


def fmt_server_choice(sc):
    """'TLS 1.3 groups: avoids weak; TLS 1.2 ciphers: client's choice'."""
    if not sc:
        return None
    return "; ".join(f"{k}: {SERVER_CHOICE_TEXT[v]}" for k, v in sc.items())


def fmt_chain(chain):
    if not chain:
        return "(none)"
    return "\n".join(
        f"{'' if i == 0 else '<- '}{cn(c['subject'])}: {c['key']}, "
        f"signed {c['sigalg']}, expires {c['not_after']}"
        for i, c in enumerate(chain)
    )


DETAIL_HOOKS = {}  # protocol -> fn(result) -> rows, for other modes


def detail_rows(r):
    d = r.details
    if r.protocol in DETAIL_HOOKS:
        rows = DETAIL_HOOKS[r.protocol](r)
    elif r.protocol == "ssh":
        ua_known = d.get("user_auth_algs") is not None
        rows = [
            ("banner", d.get("banner")),
            ("PQ kex", d.get("pq_kex")),
            ("classical kex", d.get("classical_kex")),
            ("PQ host keys", d.get("pq_hostkey")),
            ("classical host keys", d.get("classical_hostkey")),
            ("RSA host key size", d.get("rsa_host_key_bits")),
            ("PQ user keys", d.get("pq_user_auth_algs") if ua_known else "(unknown)"),
            (
                "classical user keys",
                d.get("classical_user_auth_algs") if ua_known else "(unknown)",
            ),
            ("ciphers", d.get("ciphers")),
            ("MACs", d.get("macs")),
            (
                "auth methods",
                d.get("auth_methods")
                if d.get("auth_methods") is not None
                else ("(unknown)" if r.ssh_auth is not None else None),
            ),
            ("strict kex", d.get("strict_kex")),
        ]
    elif d.get("versions"):
        rows = [
            ("versions", d.get("versions")),
            *(
                [("TLS 1.3 groups", fmt_tiers(d["tls13_group_order"], group_name))]
                if d.get("tls13_group_order")
                else [
                    ("PQ groups", d.get("pq_groups")),
                    (
                        "classical 1.3 groups",
                        [group_name(g) for g in d.get("classical_groups_tls13", [])],
                    ),
                ]
            ),
            (
                "TLS 1.3 suites",
                fmt_tiers(d.get("tls13_suite_order")) or d.get("tls13_suites"),
            ),
            ("TLS 1.2 ciphers", d.get("tls12_ciphers")),
            (
                "TLS 1.2 groups",
                fmt_tiers(d.get("tls12_group_order"), group_name)
                or [group_name(g) for g in d.get("tls12_groups", [])]
                or None,
            ),
            ("PQ cert", fmt_chain(d.get("pq_cert"))),
            ("classical cert", fmt_chain(d.get("classical_cert"))),
            ("server choice", fmt_server_choice(d.get("server_choice"))),
            ("handshakes", d.get("handshakes")),
        ]
    else:
        rows = []
    out = []
    for k, v in rows:
        if v is None:
            continue
        if isinstance(v, list):
            v = ", ".join(v) if v else "(none)"
        out.append((k, str(v)))
    return out


@dataclass
class View:
    """How a mode labels its results: identifying columns and a panel label."""

    # (header, fn(result), style, justify[, trim]). When the table is too wide,
    # trim columns are cut short (with an ellipsis) before any other column.
    columns: list
    label: Callable


HOST_VIEW = View(
    columns=[
        ("Port", lambda r: f"{r.port}/tcp", "cyan", "right"),
        ("Service", lambda r: r.service, None, "left"),
        ("Transport", lambda r: r.protocol, "dim", "left"),
    ],
    label=lambda r: f"{r.port}/tcp {r.service} ({r.protocol})",
)


def render_plain(results, verbose, color, view=HOST_VIEW):
    def c(code, s):
        return f"\033[{code}m{s}\033[0m" if color else s

    for r in results:
        code = "1;33" if verdict_style(r) == "bold yellow" else COLORS.get(r.verdict, "0")
        head = c(code, verdict_label(r))
        weak = weak_label(r)
        if weak:
            head += ", " + c("1;33" if weak[1] == "bold yellow" else "1;31", weak[0])
        if r.cnsa2 is not None:
            ok = r.cnsa2["compliant"]
            head += "; CNSA 2.0 " + c("32" if ok else "31", "compliant" if ok else "not compliant")
        if r.ssh_auth is not None:
            st = r.ssh_auth["status"]
            if st == "unknown":
                head += "; SSH auth: " + c("2", st)
            elif r.ssh_auth["key_only"]:
                head += "; SSH auth: " + c("32", st)
            elif r.ssh_auth["password_allowed"] or st == "no auth!":
                head += "; SSH auth: " + c("1;31", st)
            else:
                head += "; SSH auth: " + c("1;33", st)
        print(f"  {view.label(r):<40} {head}")
        if not verbose:
            continue
        if r.error:
            print(f"      error: {r.error}")
        for k, v in detail_rows(r):
            v = v.replace("\n", "\n" + " " * 29)
            print(f"      {k + ':':<22} {v}")
        for n in r.notes:
            print(f"      note: {n}")
        for what, matched, reason in exceptions(r, weak=False):
            print(f"      exception: {what} [{matched}]" + (f": {reason}" if reason else ""))
        if r.weak_reasons:
            print("      weak:")
            for w in r.weak_reasons:
                tag = f" [{w.get('rule') or 'threshold'}]"
                if w.get("allowed"):
                    tag += f" ({allowed_text(w)})"
                print(f"        - {w['item']}: {weak_why(w)}{tag}")
        if r.cnsa2 and r.cnsa2["gaps"]:
            print("      CNSA 2.0 gaps:")
            for g in r.cnsa2["gaps"]:
                print(f"        - {g}")
        print()


RICH_STYLES = {
    "PQ-hardened": "bold green",
    "PQ-ready": "bold yellow",
    "NOT PQ-ready": "bold red",
    "NO CRYPTO": "red",
    "NO TLS": "red",
    "ERROR": "magenta",
    "CLOSED": "dim",
    "FILTERED": "dim",
    "UNSIGNED": "red",
    "BOGUS": "bold red",
}


def allowed_text(w):
    """'allowed by rule cbc: legacy appliance' for a weak item allowed by config."""
    reason = w.get("allowed_reason")
    return f"allowed by {w['allowed']}" + (f": {reason}" if reason else "")


def weak_label(r):
    """(text, style) for the weak-crypto part of the verdict, or None.

    Weak crypto listed ahead of something better is red ("preferred"); weak
    crypto that only ever comes after everything better is yellow, since a peer
    would only use it if it had nothing better.
    """
    if not r.weak:
        return None
    if r.opportunistic:
        return "weak crypto allowed (opportunistic)", "bold yellow"
    if r.weak_preferred():
        return "weak crypto preferred!", "bold red"
    if r.weak_last_resort():
        return "weak crypto allowed (last resort)", "bold yellow"
    return "weak crypto allowed!", "bold red"


def weak_why(w):
    """A weak item's reason, with where it sits in its preference list."""
    if w.get("order") == "preferred":
        return f"{w['why']}; preferred over {w['preferred_over']}"
    if w.get("order") == "last-resort":
        return f"{w['why']}; last resort"
    if w.get("order") == "only":
        return f"{w['why']}; nothing better accepted"
    return w["why"]


def verdict_style(r):
    """Exempt NOT PQ-ready verdicts are yellow; weak crypto is styled separately."""
    if r.pq_exempt:
        return "bold yellow"
    return RICH_STYLES.get(r.verdict, "")


def overall_style(r):
    """The result as a whole: red if weak crypto counts, even when exempt."""
    if r.pq_exempt and (weak_label(r) or ("", ""))[1] == "bold red":
        return RICH_STYLES["NOT PQ-ready"]
    return verdict_style(r)


def verdict_label(r):
    return r.verdict + (" (allowed)" if r.pq_exempt else "")


def verdict_text(r):
    t = Text(verdict_label(r), style=verdict_style(r))
    weak = weak_label(r)
    if weak:
        t.append(", " + weak[0], style=weak[1])
    return t


def render_rich(console, title, results, verbose, view=HOST_VIEW):
    t = Table(title=title, box=box.ROUNDED, header_style="bold", title_justify="left")
    for header, _, style, justify, *trim in view.columns:
        # Rich shrinks only wrappable columns until the table fits; the cells
        # themselves are no_wrap Text, so they are cut rather than wrapped.
        t.add_column(header, justify=justify, style=style, no_wrap=not any(trim))
    t.add_column("Verdict", no_wrap=True)
    cnsa = any(r.cnsa2 is not None for r in results)
    if cnsa:
        t.add_column("CNSA 2.0", no_wrap=True)
    ssh_auth_col = any(r.ssh_auth is not None for r in results)
    if ssh_auth_col:
        t.add_column("SSH auth", no_wrap=True)
    notes_col = verbose and any(r.notes or r.error for r in results)
    if verbose:
        t.add_column("Weak crypto", style="red", overflow="fold")
    if notes_col:
        t.add_column("Notes", style="dim", overflow="fold")
    for r in results:
        cells = [
            Text(fn(r), no_wrap=True, overflow="ellipsis") if any(trim) else fn(r)
            for _, fn, _, _, *trim in view.columns
        ] + [verdict_text(r)]
        if cnsa:
            if r.cnsa2 is None:
                cells.append(Text("-", style="dim"))
            elif r.cnsa2["compliant"]:
                cells.append(Text("compliant", style="bold green"))
            else:
                cells.append(Text("not compliant", style="red"))
        if ssh_auth_col:
            if r.ssh_auth is None:
                cells.append(Text("-", style="dim"))
            elif r.ssh_auth["status"] == "unknown":
                cells.append(Text("unknown", style="dim"))
            elif r.ssh_auth["key_only"]:
                cells.append(Text(r.ssh_auth["status"], style="bold green"))
            elif r.ssh_auth["password_allowed"] or r.ssh_auth["status"] == "no auth!":
                cells.append(Text(r.ssh_auth["status"], style="bold red"))
            else:
                cells.append(Text(r.ssh_auth["status"], style="yellow"))
        if verbose:
            cells.append(", ".join(r.weak_items()))
        if notes_col:
            cells.append("; ".join(([f"error: {r.error}"] if r.error else []) + r.notes))
        t.add_row(*cells)
    console.print(t)
    if not verbose:
        return

    for r in results:
        rows = detail_rows(r)
        gaps = (r.cnsa2 or {}).get("gaps", [])
        excused = exceptions(r, weak=False)
        if not (rows or r.weak_reasons or gaps or excused):
            continue
        g = Table.grid(padding=(0, 2))
        g.add_column(style="bold", no_wrap=True)
        g.add_column(overflow="fold")
        for k, v in rows:
            g.add_row(k, Text(v))  # not markup: values can contain [brackets]
        parts = [g]
        if excused:
            x = Table(box=box.SIMPLE_HEAD, header_style="bold yellow", expand=True)
            x.add_column("Exception", overflow="fold")
            x.add_column("Matched", style="dim", overflow="fold")
            x.add_column("Reason", overflow="fold")
            for what, matched, reason in excused:
                x.add_row(what, matched, reason or Text("-", style="dim"))
            parts.append(x)
        if r.weak_reasons:
            w = Table(box=box.SIMPLE_HEAD, header_style="bold red", expand=True)
            w.add_column("Weak item", no_wrap=True)
            w.add_column("Why", overflow="fold")
            w.add_column("Rule", style="dim", no_wrap=True)
            for reason in r.weak_reasons:
                if reason.get("allowed"):
                    w.add_row(
                        Text(reason["item"], style="dim"),
                        Text(f"{weak_why(reason)} ({allowed_text(reason)})", style="dim"),
                        reason.get("rule") or "threshold",
                    )
                else:
                    w.add_row(
                        Text(
                            reason["item"],
                            style="yellow" if reason.get("order") == "last-resort" else "red",
                        ),
                        weak_why(reason),
                        reason.get("rule") or "threshold",
                    )
            parts.append(w)
        if gaps:
            c = Table(box=box.SIMPLE_HEAD, header_style="bold red", expand=True)
            c.add_column("CNSA 2.0 gaps", overflow="fold")
            for gap in gaps:
                c.add_row(gap)
            parts.append(c)
        head = Text.assemble((f"{view.label(r)} ", "bold"), verdict_text(r))
        console.print(
            Panel(
                Group(*parts),
                title=head,
                title_align="left",
                border_style=overall_style(r).replace("bold ", "") or "white",
            )
        )


class Output:
    """Progress messages on stderr, and the results as a table or JSON."""

    def __init__(self, args):
        self.args = args
        self.rich = HAVE_RICH and not args.json and not args.plain
        if self.rich:
            self.out = Console(no_color=not args.color, highlight=False)
            self.err = Console(stderr=True, no_color=not args.color, highlight=False)

    def status(self, msg):
        if self.rich:
            return self.err.status(msg)
        if not self.args.json:
            print(msg, file=sys.stderr)
        return nullcontext()

    def note(self, msg):
        if self.args.json:
            return
        if self.rich:
            self.err.print(Text(msg, style="dim"))
        else:
            print(msg, file=sys.stderr)

    def footnote(self, msg):
        if self.rich:
            self.out.print(Text(msg, style="dim"))
        else:
            print(msg)

    def emit(self, title, results, meta, view=HOST_VIEW):
        try:
            exempt = parse_service_list(self.args.pq_exempt_services)
        except ValueError:
            sys.exit("error: --pq-exempt takes ports and names, e.g. 25,wget,*.example.com")
        mark_pq_exempt(results, exempt)
        if self.args.json:
            print(json.dumps({**meta, "results": [asdict(r) for r in results]}, indent=2))
            return False
        if not results:
            return False
        if self.rich:
            render_rich(self.out, title, results, self.args.verbose, view)
        else:
            render_plain(results, self.args.verbose, sys.stdout.isatty() and self.args.color, view)
        return True


# --------------------------------------------------------------------------
# Config file
# --------------------------------------------------------------------------
CONFIG_SECTION = "pqc-scan"
CONFIG_KEYS = {
    "ports": str,
    "cnsa2": bool,
    "strict_tls_certs": bool,
    "timeout": (int, float),
    "jobs": int,
    "ssh_auth_probe": bool,
    "ssh_auth_methods": bool,
    "color": bool,
    "plain": bool,
    "openssl": str,
    "include_plaintext_ports": bool,
    "user_config": bool,
    "clients": str,
    "opportunistic_services": (list, dict),
    "pq_exempt_services": (list, dict),
    "weak_crypto_allow_rules": (list, dict),
    "weak_crypto_allow_algorithms": (list, dict),
    "tls_min_version": (str, float),
    "rsa_min_bits": int,
    "dh_min_bits": int,
    "resolver": str,
}
# Settings every mode uses; the rest belong to particular modes. A key in a mode's
# table ([pqc-scan.host] etc.) must be one that mode uses. At the top level, a key
# applies to every mode that uses it.
SHARED_CONFIG_KEYS = {
    "color",
    "plain",
    "openssl",
    "pq_exempt_services",
    "weak_crypto_allow_rules",
    "weak_crypto_allow_algorithms",
    "tls_min_version",
    "rsa_min_bits",
    "dh_min_bits",
}
MODE_CONFIG_KEYS = {
    "host": SHARED_CONFIG_KEYS
    | {
        "ports",
        "cnsa2",
        "strict_tls_certs",
        "timeout",
        "jobs",
        "ssh_auth_probe",
        "ssh_auth_methods",
        "include_plaintext_ports",
        "opportunistic_services",
    },
    "local-clients": SHARED_CONFIG_KEYS
    | {"clients", "user_config", "cnsa2", "strict_tls_certs", "timeout"},
    "domain": SHARED_CONFIG_KEYS | {"resolver", "timeout"},
}


def config_paths():
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return ["/etc/pqc-utils/config.toml", os.path.join(xdg, "pqc-utils", "config.toml")]


def _check_config_value(path, where, key, val, allowed):
    want = CONFIG_KEYS.get(key)
    if want is None or key not in allowed:
        hint = ""
        if want is not None:
            modes = [m for m, keys in MODE_CONFIG_KEYS.items() if key in keys]
            hint = f"; it belongs in [{CONFIG_SECTION}] or [{CONFIG_SECTION}.{modes[0]}]"
        sys.exit(f"error: {path}: unknown key {key!r} in [{where}]{hint}")
    if not isinstance(val, want) or (want is not bool and isinstance(val, bool)):
        sys.exit(f"error: {path}: {key} has the wrong type ({type(val).__name__})")
    if isinstance(val, list) and not all(
        isinstance(v, (int, str)) and not isinstance(v, bool) for v in val
    ):
        sys.exit(f"error: {path}: {key} must be a list of ports and names")
    if isinstance(val, dict) and not all(isinstance(v, str) for v in val.values()):
        sys.exit(f"error: {path}: {key}: each port or name must map to a reason (a string)")


def load_config(explicit=None):
    """Merge the [pqc-scan] sections of the config files; later files win.

    Returns the top-level settings, plus a dict per mode table, e.g.
    {"timeout": 5, "domain": {"pq_exempt_services": ["*"]}}.
    """
    paths = [explicit] if explicit else [p for p in config_paths() if os.path.exists(p)]
    merged = {}
    top_keys = set(CONFIG_KEYS)
    for path in paths:
        try:
            with open(path, "rb") as f:
                data = tomllib.load(f)
        except OSError as e:
            sys.exit(f"error: cannot read config {path}: {e.strerror}")
        except tomllib.TOMLDecodeError as e:
            sys.exit(f"error: {path}: {e}")
        section = data.get(CONFIG_SECTION, {})
        if not isinstance(section, dict):
            sys.exit(f"error: {path}: [{CONFIG_SECTION}] must be a table")
        for key, val in section.items():
            if key in MODE_CONFIG_KEYS:
                if not isinstance(val, dict):
                    sys.exit(f"error: {path}: {CONFIG_SECTION}.{key} must be a table")
                for k, v in val.items():
                    where = f"{CONFIG_SECTION}.{key}"
                    _check_config_value(path, where, k, v, MODE_CONFIG_KEYS[key])
                    merged.setdefault(key, {})[k] = v
                continue
            if isinstance(val, dict) and key not in CONFIG_KEYS:
                sys.exit(
                    f"error: {path}: unknown table [{CONFIG_SECTION}.{key}] "
                    f"(modes: {', '.join(MODE_CONFIG_KEYS)})"
                )
            _check_config_value(path, CONFIG_SECTION, key, val, top_keys)
            merged[key] = val
    return merged


def mode_defaults(config, mode):
    """Config defaults for one mode: top-level keys it uses, then its own table."""
    keys = MODE_CONFIG_KEYS.get(mode, SHARED_CONFIG_KEYS)
    out = {k: v for k, v in config.items() if k in keys}
    out.update(config.get(mode, {}))
    return out


def _as_reasons(v):
    """A list, 'a,b' string or {name: reason} table -> {name: reason or None}."""
    if isinstance(v, dict):
        return {str(k).strip(): (r or None) for k, r in v.items() if str(k).strip()}
    return dict.fromkeys(_as_list(v))


def _as_list(v):
    if v is None:
        return []
    items = v.split(",") if isinstance(v, str) else v
    return [str(i).strip() for i in items if str(i).strip()]


def known_algorithms():
    """Algorithm names the scanner could report, for spotting typos."""
    names = set(TLS13_SUITES + PQ_TLS_GROUPS + CLASSICAL_TLS_GROUPS)
    names |= set(PQ_SIGALGS + CLASSICAL_SIGALGS + TLS_VERSION_ORDER)
    try:
        out = subprocess.run(
            [OPENSSL, "ciphers", LEGACY_CIPHERS], capture_output=True, text=True
        ).stdout
        names |= set(out.strip().split(":"))
    except OSError:
        pass
    for q in ("kex", "cipher", "mac", "key", "sig"):
        try:
            out = subprocess.run(["ssh", "-Q", q], capture_output=True, text=True).stdout
            names |= set(out.split())
        except OSError:
            pass
    return names


def policy_from_args(args):
    rules = _as_reasons(args.weak_crypto_allow_rules)
    unknown = [r for r in rules if r not in RULES]
    if unknown:
        sys.exit(f"error: unknown weak-crypto rule(s) {', '.join(unknown)} (see `pqc-scan rules`)")
    algs = _as_reasons(args.weak_crypto_allow_algorithms)
    if algs:
        known = known_algorithms()
        for a in algs:
            if a not in known:
                print(
                    f"warning: allowed algorithm {a!r} isn't one this scanner knows; "
                    "check the spelling",
                    file=sys.stderr,
                )
    tls_min = str(args.tls_min_version)
    if tls_min not in TLS_MIN_VERSIONS:
        sys.exit(f"error: tls_min_version must be one of {', '.join(TLS_MIN_VERSIONS)}")
    for name in ("rsa_min_bits", "dh_min_bits"):
        if getattr(args, name) <= 0:
            sys.exit(f"error: {name} must be positive")
    return WeakPolicy(
        allow_rules=rules,
        allow_algorithms=algs,
        tls_min_version=tls_min,
        rsa_min_bits=args.rsa_min_bits,
        dh_min_bits=args.dh_min_bits,
    )


def _algs_text():
    return ", ".join(
        a + (f" ({why})" if why else "") for a, why in sorted(POLICY.allow_algorithms.items())
    )


def cmd_rules(args):
    if args.json:
        print(
            json.dumps(
                {
                    "rules": [
                        {
                            "id": r,
                            "description": d,
                            "allowed": r in POLICY.allow_rules,
                            "allowed_reason": POLICY.allow_rules.get(r),
                        }
                        for r, d in RULES.items()
                    ],
                    "thresholds": {
                        k: {"default": dflt, "current": getattr(POLICY, k), "description": d}
                        for k, (dflt, d) in THRESHOLDS.items()
                    },
                    "allowed_algorithms": dict(sorted(POLICY.allow_algorithms.items())),
                },
                indent=2,
            )
        )
        return
    if HAVE_RICH and not args.plain:
        con = Console(no_color=not args.color, highlight=False)
        t = Table(title="weak-crypto rules", box=box.ROUNDED, title_justify="left")
        t.add_column("Rule", style="cyan", no_wrap=True)
        t.add_column("Covers", overflow="fold")
        t.add_column("Status", overflow="fold", max_width=40)
        for r, d in RULES.items():
            if r in POLICY.allow_rules:
                why = POLICY.allow_rules[r]
                status = Text("allowed" + (f": {why}" if why else ""), "yellow")
            else:
                status = Text("flagged", "red")
            t.add_row(r, d, status)
        con.print(t)
        t = Table(title="thresholds", box=box.ROUNDED, title_justify="left")
        t.add_column("Setting", style="cyan", no_wrap=True)
        t.add_column("Means", overflow="fold")
        t.add_column("Default", no_wrap=True)
        t.add_column("Current", no_wrap=True)
        for k, (dflt, d) in THRESHOLDS.items():
            cur = getattr(POLICY, k)
            t.add_row(k, d, str(dflt), Text(str(cur), "yellow" if str(cur) != str(dflt) else ""))
        con.print(t)
        if POLICY.allow_algorithms:
            con.print("allowed algorithms: " + _algs_text())
        return
    for r, d in RULES.items():
        why = POLICY.allow_rules.get(r)
        status = "allowed" if r in POLICY.allow_rules else "flagged"
        print(f"  {r:<18} {status:<8} {d}" + (f" (allowed: {why})" if why else ""))
    print()
    for k, (dflt, d) in THRESHOLDS.items():
        print(f"  {k:<18} {getattr(POLICY, k)!s:<8} {d} (default {dflt})")
    if POLICY.allow_algorithms:
        print("\n  allowed algorithms: " + _algs_text())


HOST_DESCRIPTION = """Scan the TCP services on one host and report PQ readiness.

TLS services (direct or STARTTLS) are probed with `openssl s_client`, which
must be OpenSSL >= 3.5 (for ML-KEM and ML-DSA). SSH is probed by reading the
server's KEXINIT, plus the local ssh client and ssh-keyscan for the accepted
user-key algorithms and the RSA host key size.

Limitations: TCP only (no QUIC/DTLS). Only weak ciphers the local OpenSSL can
still offer are detected (RC4, 3DES etc. are usually compiled out). Without
--sni, servers that need SNI may answer with a default vhost.
"""


MODES_EPILOG = """modes:
  host           scan the TCP services on one host (pqc-scan host --help)
  local-clients  check this machine's TLS and SSH clients (pqc-scan local-clients --help)
  domain         check a zone's DNSSEC (pqc-scan domain --help)
  rules          list the weak-crypto rule IDs and thresholds
  version        print the pqc-scan version
  help           show this help message
"""


def build_parser(config=None):
    """Build the CLI parser. `config` (from load_config) supplies defaults."""

    def make_common():
        # A fresh parent per mode: subparsers built from one parent share its
        # option objects, so set_defaults on one mode would change them all.
        common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
        common.add_argument(
            "--config",
            help="config file (default: /etc/pqc-utils/config.toml, then "
            "~/.config/pqc-utils/config.toml; settings go in a [pqc-scan] section)",
        )
        common.add_argument("-v", "--verbose", action="store_true")
        common.add_argument("--json", action="store_true", help="JSON output")
        common.add_argument("--color", action=argparse.BooleanOptionalAction, default=True)
        common.add_argument(
            "--plain",
            action=argparse.BooleanOptionalAction,
            default=False,
            help="plain-text lines instead of tables (the default without rich)",
        )
        common.add_argument("--openssl", default="openssl", help="path to openssl binary")
        common.add_argument(
            "--pq-exempt",
            dest="pq_exempt_services",
            metavar="SERVICES",
            default=[],
            help="ports or names (services, clients or zones) allowed to be NOT PQ-ready; "
            "they're reported as 'NOT PQ-ready (allowed)' (replaces pq_exempt_services; "
            "default: none, or '*' in domain mode)",
        )
        common.add_argument(
            "--no-pq-exempt",
            dest="pq_exempt_services",
            action="store_const",
            const=[],
            help="ignore pq_exempt_services from the config file",
        )
        wc = common.add_argument_group(
            "weak crypto policy", "what counts as weak crypto (see `pqc-scan rules`)"
        )
        wc.add_argument(
            "--allow-rules",
            dest="weak_crypto_allow_rules",
            metavar="RULES",
            default=[],
            help="rule IDs not to flag, e.g. ecc-256,cbc (replaces weak_crypto_allow_rules)",
        )
        wc.add_argument(
            "--allow-algorithms",
            dest="weak_crypto_allow_algorithms",
            metavar="ALGS",
            default=[],
            help="exact algorithm names not to flag, e.g. hmac-sha1-etm@openssh.com "
            "(replaces weak_crypto_allow_algorithms)",
        )
        wc.add_argument(
            "--tls-min-version",
            choices=list(TLS_MIN_VERSIONS),
            default=THRESHOLDS["tls_min_version"][0],
            help="lowest TLS version not flagged (default: %(default)s)",
        )
        wc.add_argument(
            "--rsa-min-bits",
            type=int,
            default=THRESHOLDS["rsa_min_bits"][0],
            help="smallest RSA key not flagged (default: %(default)s)",
        )
        wc.add_argument(
            "--dh-min-bits",
            type=int,
            default=THRESHOLDS["dh_min_bits"][0],
            help="smallest finite-field DH group not flagged (default: %(default)s)",
        )
        return common

    ap = argparse.ArgumentParser(
        prog="pqc-scan",
        description=__doc__,
        epilog=MODES_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    sub = ap.add_subparsers(dest="mode", metavar="MODE", required=True)

    h = sub.add_parser(
        "host",
        parents=[make_common()],
        help="scan the TCP services on one host",
        description=HOST_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    h.add_argument("target", help="hostname or IP address")
    h.add_argument(
        "-p",
        "--port",
        "--ports",
        dest="ports",
        help="port(s) to scan, e.g. 443 or 22,443,8000-8100 "
        "(default: well-known TLS/SSH/mail/db ports)",
    )
    h.add_argument("--all-ports", action="store_true", help="scan 1-65535")
    h.add_argument(
        "--include-plaintext-ports",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="also probe ports expected to be plaintext (e.g. 80) and report "
        "services found to have no crypto",
    )
    h.add_argument("--sni", help="SNI / hostname to send (default: target if it is a name)")
    h.add_argument(
        "--cnsa2",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="also check each service against NSA's CNSA 2.0 suite",
    )
    h.add_argument(
        "--strict-tls-certs",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="TLS is only PQ-hardened with a PQ certificate chain all the way up and "
        "no classical certificate offered (default: strong classical chains are fine)",
    )
    h.add_argument(
        "--opportunistic",
        dest="opportunistic_services",
        metavar="SERVICES",
        default=DEFAULT_OPPORTUNISTIC_SERVICES,
        help="ports or service names where weak crypto and fallbacks are expected; "
        "they're marked rather than flagged. Replaces the default "
        f"({','.join(map(str, DEFAULT_OPPORTUNISTIC_SERVICES))}: MX-to-MX SMTP)",
    )
    h.add_argument(
        "--no-opportunistic",
        dest="opportunistic_services",
        action="store_const",
        const=[],
        help="treat every service strictly, including the defaults",
    )
    h.add_argument("-t", "--timeout", type=float, default=8.0, help="per-connection timeout")
    h.add_argument("-j", "--jobs", type=int, default=8, help="services probed in parallel")
    h.add_argument(
        "--ssh-auth-probe",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="run the local ssh client to read the user-key algorithms sshd accepts "
        "(it shows up as a failed login in the server's logs)",
    )
    h.add_argument(
        "--ssh-auth-methods",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="report whether SSH allows password/keyboard-interactive auth or is key-only "
        "(requires --ssh-auth-probe)",
    )
    lc = sub.add_parser(
        "local-clients",
        parents=[make_common()],
        help="check this machine's TLS and SSH clients",
        description="Check how PQ-ready this machine's TLS and SSH clients are: what "
        "openssl, curl, wget, gnutls-cli and Python actually offer, and the OpenSSH "
        "client's algorithm settings.",
        allow_abbrev=False,
    )
    lc.add_argument(
        "--clients",
        help="comma-separated clients to check (default: all of ssh, openssl, curl, "
        "wget, gnutls-cli, python)",
    )
    lc.add_argument(
        "--user-config",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="check your own setup (~/.ssh/config, ~/.curlrc, $OPENSSL_CONF, ...) "
        "instead of only the system-wide config",
    )
    lc.add_argument(
        "--cnsa2",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="also check each client against NSA's CNSA 2.0 suite",
    )
    lc.add_argument(
        "--strict-tls-certs",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="a TLS client is only PQ-hardened if it accepts PQ server signatures only",
    )
    lc.add_argument("-t", "--timeout", type=float, default=10.0, help="per-client timeout")

    dm = sub.add_parser(
        "domain",
        parents=[make_common()],
        help="check a zone's DNSSEC",
        description="Check a zone's DNSSEC: key and signature algorithms from every "
        "authoritative nameserver, and the DS records at the parent.",
        allow_abbrev=False,
    )
    dm.add_argument("zone", help="the zone, e.g. example.com")
    dm.set_defaults(pq_exempt_services=DEFAULT_PQ_EXEMPT["domain"])
    dm.add_argument(
        "--resolver", help="recursive resolver for NS, DS and validation lookups (default: system)"
    )
    dm.add_argument("-t", "--timeout", type=float, default=5.0, help="per-query timeout")

    rl = sub.add_parser(
        "rules",
        parents=[make_common()],
        help="list the weak-crypto rule IDs and thresholds",
        description="List the weak-crypto rule IDs and thresholds, and the current "
        "settings after the config file and flags.",
        allow_abbrev=False,
    )

    sub.add_parser(
        "version",
        help="print the pqc-scan version",
        description="Print the pqc-scan version.",
        allow_abbrev=False,
    )

    sub.add_parser(
        "help",
        help="show this help message",
        description="Show the top-level help, same as pqc-scan --help.",
        allow_abbrev=False,
    )

    # Defaults on the top-level parser don't reach subcommand options.
    if config:
        for name, p in (("host", h), ("local-clients", lc), ("domain", dm), ("rules", rl)):
            p.set_defaults(**mode_defaults(config, name))
    return ap


def main(argv=None):
    # Parse without the config first, so that --help, help, version and usage
    # errors work even if the config is broken. Then again with its defaults.
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.mode == "help":
        parser.print_help()
        return
    if args.mode == "version":
        print(f"pqc-scan {__version__}")
        return
    args = build_parser(load_config(args.config)).parse_args(argv)
    global POLICY, OPENSSL
    OPENSSL = args.openssl
    POLICY = policy_from_args(args)
    if args.mode == "rules":
        cmd_rules(args)
    elif args.mode == "host":
        cmd_host(args)
    elif args.mode == "domain":
        from pqc_utils.domain import cmd_domain

        cmd_domain(args)
    elif args.mode == "local-clients":
        from pqc_utils.clients import cmd_local_clients

        cmd_local_clients(args)


def cmd_host(args):
    global OPENSSL
    OPENSSL = args.openssl

    groups = local_tls_groups()
    sigalgs = local_tls_sigalgs()
    if "X25519MLKEM768" not in groups:
        sys.exit(f"error: '{OPENSSL}' does not support X25519MLKEM768; need OpenSSL >= 3.5")

    try:
        info = socket.getaddrinfo(args.target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        sys.exit(f"error: cannot resolve {args.target}: {e}")
    host = info[0][4][0]
    if args.sni is None and host != args.target:
        args.sni = args.target

    if args.ports is not None:
        args.ports = str(args.ports)
    if args.all_ports:
        ports = list(range(1, 65536))
    elif args.ports:
        ports = parse_ports(args.ports)
    else:
        ports = sorted(SERVICES)

    o = Output(args)
    title = (f"{args.target} ({host})" if host != args.target else host) + (
        f", SNI={args.sni}" if args.sni else ", no SNI"
    )
    status, note = o.status, o.note

    if not args.include_plaintext_ports:
        skipped = [p for p in ports if p in PLAINTEXT_PORTS]
        ports = [p for p in ports if p not in PLAINTEXT_PORTS]
        if skipped and (args.ports or args.all_ports):
            note(
                f"skipping plaintext port(s) {', '.join(map(str, skipped))} "
                "(use --include-plaintext-ports)"
            )

    # Ports named with --ports always get a row, reachable or not; for the
    # default list and --all-ports, only open ports are shown.
    explicit = bool(args.ports) and not args.all_ports
    connect_timeout = args.timeout if explicit else min(args.timeout, 2)
    with status(f"Port-scanning {title}: {len(ports)} port(s)..."):
        with cf.ThreadPoolExecutor(max_workers=256) as ex:
            states = dict(
                zip(
                    ports,
                    ex.map(lambda p: port_state(host, p, connect_timeout), ports),
                    strict=True,
                )
            )
    open_ports = [p for p in ports if states[p] == "open"]
    if not open_ports and not explicit:
        note("No open ports found.")
    with status(f"Probing {len(open_ports)} open port(s): {', '.join(map(str, open_ports))}..."):
        with cf.ThreadPoolExecutor(max_workers=args.jobs) as ex:
            results = list(
                ex.map(lambda p: scan_service(host, p, args, groups, sigalgs), open_ports)
            )
    if not args.include_plaintext_ports:
        hidden = [r.port for r in results if r.verdict == "NO CRYPTO"]
        results = [r for r in results if r.verdict != "NO CRYPTO"]
        if hidden:
            note(
                f"hiding plaintext service(s) on {', '.join(map(str, hidden))} "
                "(use --include-plaintext-ports)"
            )
    try:
        opportunistic = parse_service_list(args.opportunistic_services)
    except ValueError:
        sys.exit("error: --opportunistic takes ports and service names, e.g. 25,smtp")
    for r in results:
        mark_opportunistic(r, opportunistic)
    if explicit:
        results += [unreachable_result(p, st) for p, st in states.items() if st != "open"]
        filtered = [p for p, st in states.items() if st == "filtered"]
        if filtered and not args.verbose:
            note(
                f"no response on port(s) {', '.join(map(str, filtered))}"
                + (" (many ISPs block outbound port 25)" if 25 in filtered else "")
            )
        results.sort(key=lambda r: r.port)

    meta = {"mode": "host", "target": args.target, "address": host, "sni": args.sni}
    if o.emit(title, results, meta) and args.verbose:
        missing = local_missing_legacy()
        if missing:
            o.footnote(
                f"(local OpenSSL cannot offer {', '.join(missing)}, so servers "
                "accepting those can't be detected)"
            )


if __name__ == "__main__":
    main()
