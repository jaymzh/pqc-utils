"""local-clients mode: how PQ-ready are the TLS and SSH clients on this machine?

TLS clients are checked by what they actually send. Each one connects to a
throwaway listener on 127.0.0.1, which records its ClientHello and hangs up. That
captures the effect of every layer of configuration (OpenSSL's system config,
GnuTLS's priority strings, the client's own defaults) without parsing any of it.

The OpenSSH client is checked with `ssh -G`, which prints its effective
algorithm lists.

Order matters for clients in a way it doesn't for servers:
  * TLS: servers pick from the groups the client sent key shares for. A PQ group
    that is listed without a key share will usually lose to a classical one.
  * SSH: the client's first kex that the server supports wins. A classical kex
    listed before the PQ one wins against any server that supports both.
"""

import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading

from pqc_utils import scan

# --------------------------------------------------------------------------
# TLS codepoints
# --------------------------------------------------------------------------
TLS_VERSIONS = {
    0x0304: "TLSv1.3",
    0x0303: "TLSv1.2",
    0x0302: "TLSv1.1",
    0x0301: "TLSv1.0",
    0x0300: "SSLv3",
}
GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x001F: "brainpoolP256r1tls13",
    0x0020: "brainpoolP384r1tls13",
    0x0021: "brainpoolP512r1tls13",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0103: "ffdhe6144",
    0x0104: "ffdhe8192",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x639A: "SecP256r1Kyber768Draft00",
}
SIGALGS = {
    0x0201: "rsa_pkcs1_sha1",
    0x0202: "dsa_sha1",
    0x0203: "ecdsa_sha1",
    0x0301: "rsa_pkcs1_sha224",
    0x0302: "dsa_sha224",
    0x0303: "ecdsa_sha224",
    0x0401: "rsa_pkcs1_sha256",
    0x0402: "dsa_sha256",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0502: "dsa_sha384",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0602: "dsa_sha512",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x081A: "ecdsa_brainpoolP256r1tls13_sha256",
    0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
    0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
    0x0904: "mldsa44",
    0x0905: "mldsa65",
    0x0906: "mldsa87",
}
TLS13_SUITE_IDS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
}
SIGNALING_SUITES = {0x00FF, 0x5600}  # renegotiation SCSV, fallback SCSV
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIGALGS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033


def is_grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def is_pq_group(name):
    return "MLKEM" in name or "Kyber" in name


def tls12_suite_names(openssl="openssl"):
    """Map TLS 1.2 cipher suite IDs to OpenSSL names, using the local OpenSSL."""
    try:
        out = subprocess.run(
            [openssl, "ciphers", "-V", scan.LEGACY_CIPHERS],
            capture_output=True,
            text=True,
        ).stdout
    except OSError:
        return {}
    names = {}
    for m in re.finditer(r"0x([0-9A-F]{2}),0x([0-9A-F]{2}) - (\S+)", out):
        names[int(m.group(1) + m.group(2), 16)] = m.group(3)
    return names


# --------------------------------------------------------------------------
# ClientHello capture and parsing
# --------------------------------------------------------------------------
def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("client closed the connection")
        buf += chunk
    return buf


def read_client_hello(conn):
    """Read TLS records until a whole ClientHello handshake message is in hand."""
    hs = b""
    while True:
        ctype, _, length = struct.unpack(">BHH", _recv_exact(conn, 5))
        if ctype != 0x16:
            raise ValueError(f"not a TLS handshake record (content type {ctype})")
        hs += _recv_exact(conn, length)
        if len(hs) >= 4:
            if hs[0] != 1:
                raise ValueError(f"expected ClientHello, got handshake type {hs[0]}")
            need = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + need:
                return hs[4 : 4 + need]


def _u16_list(b):
    return [struct.unpack(">H", b[i : i + 2])[0] for i in range(0, len(b) - 1, 2)]


def parse_client_hello(body):
    """Return the raw codepoints a ClientHello offers."""
    off = 2 + 32  # legacy_version, random
    legacy_version = struct.unpack(">H", body[0:2])[0]
    off += 1 + body[off]  # session id
    (n,) = struct.unpack(">H", body[off : off + 2])
    suites = _u16_list(body[off + 2 : off + 2 + n])
    off += 2 + n
    off += 1 + body[off]  # compression methods
    exts = {}
    if off + 2 <= len(body):
        (total,) = struct.unpack(">H", body[off : off + 2])
        off += 2
        end = off + total
        while off + 4 <= end:
            etype, elen = struct.unpack(">HH", body[off : off + 4])
            exts[etype] = body[off + 4 : off + 4 + elen]
            off += 4 + elen

    hello = {"legacy_version": legacy_version, "suites": suites}
    if EXT_SUPPORTED_VERSIONS in exts:
        v = exts[EXT_SUPPORTED_VERSIONS]
        hello["versions"] = _u16_list(v[1 : 1 + v[0]])
    else:  # pre-1.3 client: only the maximum version is visible
        hello["versions"] = [legacy_version]
    if EXT_SUPPORTED_GROUPS in exts:
        hello["groups"] = _u16_list(exts[EXT_SUPPORTED_GROUPS][2:])
    if EXT_SIGALGS in exts:
        hello["sigalgs"] = _u16_list(exts[EXT_SIGALGS][2:])
    if EXT_KEY_SHARE in exts:
        ks, shares, i = exts[EXT_KEY_SHARE], [], 2
        while i + 4 <= len(ks):
            group, klen = struct.unpack(">HH", ks[i : i + 4])
            shares.append(group)
            i += 4 + klen
        hello["key_shares"] = shares
    return hello


def capture_client_hello(argv, env, timeout):
    """Run a client against a local listener; return its parsed ClientHello.

    `argv` may contain "{port}", which is replaced with the listener's port.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    got, client_done = {}, threading.Event()

    def serve():
        # Poll, so we stop soon after a client exits without connecting. A client
        # that connected before exiting is still waiting in the backlog.
        while True:
            try:
                conn, _ = srv.accept()
                break
            except TimeoutError:
                if client_done.is_set():
                    return
        try:
            with conn:
                conn.settimeout(timeout)
                got["hello"] = parse_client_hello(read_client_hello(conn))
        except Exception as e:  # noqa: BLE001 - reported to the caller
            got["error"] = f"{type(e).__name__}: {e}"

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        subprocess.run(
            [a.replace("{port}", str(port)) for a in argv],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        pass
    finally:
        client_done.set()
        t.join(timeout)
        srv.close()
    if "hello" in got:
        return got["hello"]
    raise RuntimeError(got.get("error", "the client never connected"))


# --------------------------------------------------------------------------
# Clients
# --------------------------------------------------------------------------
PYTHON_PROBE = (
    "import socket, ssl, sys\n"
    "ctx = ssl.create_default_context()\n"
    "s = socket.create_connection(('127.0.0.1', int(sys.argv[1])))\n"
    "try:\n"
    "    ctx.wrap_socket(s, server_hostname='localhost')\n"
    "except Exception:\n"
    "    pass\n"
)


def _first_line(argv, env, stream="stdout"):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    lines = (getattr(p, stream) or "").strip().splitlines()
    return lines[0] if lines else ""


def _short_lib(version):
    """'OpenSSL 3.6.5 29 Sep 2026 (Library: ...)' -> 'OpenSSL 3.6.5'."""
    return " ".join(version.split()[:2]) or "?"


def _curl_library(env):
    m = re.search(r"\b(OpenSSL|GnuTLS|wolfSSL|BoringSSL|LibreSSL|mbedTLS|rustls|Schannel|"
                  r"SecureTransport|NSS)/(\S+)", _first_line(["curl", "-V"], env))  # fmt: skip
    return f"{m.group(1)} {m.group(2)}" if m else "?"


def _wget_library(env):
    try:
        out = subprocess.run(["wget", "-V"], capture_output=True, text=True, env=env).stdout
    except OSError:
        return "?"
    m = re.search(r"\+ssl/(\w+)", out)
    return {"gnutls": "GnuTLS", "openssl": "OpenSSL"}.get(m.group(1), m.group(1)) if m else "?"


def tls_clients(openssl, python):
    """(name, argv, library-fn). argv may use {port}."""
    url = "https://127.0.0.1:{port}/"
    return [
        (
            "openssl",
            [openssl, "s_client", "-connect", "127.0.0.1:{port}"],
            lambda env: _short_lib(_first_line([openssl, "version"], env)),
        ),
        (
            "curl",
            ["curl", "-sS", "-o", "/dev/null", url],
            _curl_library,
        ),
        (
            "wget",
            ["wget", "-q", "-O", "/dev/null", "--tries=1", url],
            _wget_library,
        ),
        (
            "gnutls-cli",
            ["gnutls-cli", "--insecure", "-p", "{port}", "127.0.0.1"],
            lambda env: "GnuTLS " + _first_line(["gnutls-cli", "--version"], env).split()[-1],
        ),
        (
            "python",
            [python, "-I", "-c", PYTHON_PROBE, "{port}"],
            lambda env: _short_lib(
                _first_line([python, "-I", "-c", "import ssl; print(ssl.OPENSSL_VERSION)"], env)
            ),
        ),
    ]


CLIENT_NAMES = ["ssh", "openssl", "curl", "wget", "gnutls-cli", "python"]
PROXY_VARS = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")


def client_env(user_config, home):
    """The environment clients run in.

    Without user_config: a scratch $HOME and no OpenSSL/GnuTLS/curl overrides, so
    only system-wide configuration applies. Proxies are always cleared so the
    clients connect to the local listener.
    """
    env = dict(os.environ)
    for k in list(env):
        if k.lower() in PROXY_VARS:
            del env[k]
    if not user_config:
        for k in list(env):
            if k in ("OPENSSL_CONF", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_HOME") or k.startswith(
                ("GNUTLS_", "SSLKEYLOG")
            ):
                del env[k]
        env["HOME"] = home
        env["XDG_CONFIG_HOME"] = os.path.join(home, ".config")
    return env


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def _name(table, v):
    return table.get(v, f"0x{v:04x}")


def sigalg_weakness(name):
    """(why, rule) or None."""
    if name.endswith("sha1"):
        return "SHA-1 signatures", "sha1-signatures"
    if name.startswith("dsa_"):
        return "DSA signatures", "dsa"
    if name in ("ecdsa_secp256r1_sha256", "ed25519", "ecdsa_brainpoolP256r1tls13_sha256"):
        return scan.ECC256_WHY, "ecc-256"
    return None


def analyze_tls_client(res, hello, suite_names, strict_certs):
    d = res.details
    versions = [_name(TLS_VERSIONS, v) for v in hello["versions"] if not is_grease(v)]
    groups = [_name(GROUPS, g) for g in hello.get("groups", []) if not is_grease(g)]
    shares = [_name(GROUPS, g) for g in hello.get("key_shares", []) if not is_grease(g)]
    sigalgs = [_name(SIGALGS, a) for a in hello.get("sigalgs", []) if not is_grease(a)]
    suites = [s for s in hello["suites"] if not is_grease(s) and s not in SIGNALING_SUITES]

    d["versions"] = versions
    d["pq_groups"] = [g for g in groups if is_pq_group(g)]
    d["classical_groups"] = [g for g in groups if not is_pq_group(g)]
    d["key_shares"] = shares
    d["tls13_suites"] = [TLS13_SUITE_IDS[s] for s in suites if s in TLS13_SUITE_IDS]
    d["tls12_ciphers"] = [
        suite_names.get(s, f"0x{s:04x}") for s in suites if s not in TLS13_SUITE_IDS
    ]
    d["pq_sigalgs"] = [a for a in sigalgs if scan.is_pq_sig(a)]
    d["classical_sigalgs"] = [a for a in sigalgs if not scan.is_pq_sig(a)]
    # A group sent with a key share wins over one without, which would cost an
    # extra round trip, so those come first in effect.
    d["group_order"] = [g for g in groups if g in shares] + [g for g in groups if g not in shares]
    d["sigalg_order"] = sigalgs

    # weak crypto. Each list is in the client's order of preference, so each
    # is ranked to tell weak items preferred over better ones from last resorts.
    # Servers often pick by their own preference instead, but many follow the
    # client's.
    start = len(res.weak_reasons)
    for v in versions:
        w = scan.tls_version_weakness(v)
        if w:
            res.add_weak(v, w)
    res.rank_weak(start, versions)
    if "TLSv1.3" not in versions:
        res.notes.append("no TLS 1.3; the lowest version offered isn't visible")
    start = len(res.weak_reasons)
    for s in d["tls13_suites"]:
        w = scan.tls13_weakness(s)
        if w:
            res.add_weak(s, *w)
    res.rank_weak(start, d["tls13_suites"])
    start = len(res.weak_reasons)
    for c in d["tls12_ciphers"]:
        for why, rule in scan.tls12_weakness(c) if not c.startswith("0x") else []:
            res.add_weak(c, why, rule)
    res.rank_weak(start, d["tls12_ciphers"])
    start = len(res.weak_reasons)
    for g in groups:
        w = scan.tls_group_weakness(g)
        if w:
            res.add_weak(scan.group_name(g), w[0], w[1], g)
    res.rank_weak(start, [scan.group_name(g) for g in d["group_order"]])
    start = len(res.weak_reasons)
    for a in sigalgs:
        w = sigalg_weakness(a)
        if w:
            res.add_weak(a, f"accepted for server signatures: {w[0]}", w[1])
    res.rank_weak(start, sigalgs)

    # verdict
    pq_shares = [g for g in shares if is_pq_group(g)]
    if not d["pq_groups"]:
        res.verdict = "NOT PQ-ready"
    elif not pq_shares:
        res.verdict = "NOT PQ-ready"
        res.notes.append(
            "PQ groups offered but no PQ key share is sent, so most servers "
            "will pick a classical group"
        )
    else:
        why = []
        if d["classical_groups"]:
            why.append("classical groups offered")
        if versions != ["TLSv1.3"]:
            why.append("pre-1.3 TLS offered")
        if strict_certs and d["classical_sigalgs"]:
            why.append("classical server signatures accepted (--strict-tls-certs)")
        if why:
            res.verdict = "PQ-ready"
            res.notes.append("fallbacks: " + "; ".join(why))
        else:
            res.verdict = "PQ-hardened"


def cnsa2_tls_client_gaps(d):
    gaps = []
    if d.get("versions") != ["TLSv1.3"]:
        gaps.append(f"TLS 1.3 only (offers {', '.join(d.get('versions', []))})")
    groups = d.get("pq_groups", []) + d.get("classical_groups", [])
    if not set(groups) & scan.CNSA2_TLS_GROUPS:
        gaps.append("no ML-KEM-1024 key exchange")
    bad = [g for g in groups if g not in scan.CNSA2_TLS_GROUPS]
    if bad:
        gaps.append(f"non-CNSA groups offered: {', '.join(bad)}")
    bad = [s for s in d.get("tls13_suites", []) if s not in scan.CNSA2_TLS_SUITES]
    if bad:
        gaps.append(f"non-CNSA suites offered: {', '.join(bad)}")
    if d.get("tls12_ciphers"):
        gaps.append("TLS 1.2 ciphers offered")
    sig = d.get("pq_sigalgs", []) + d.get("classical_sigalgs", [])
    if "mldsa87" not in sig:
        gaps.append("ML-DSA-87 server signatures not accepted")
    bad = [a for a in sig if a != "mldsa87"]
    if bad:
        gaps.append(f"non-CNSA server signatures accepted: {', '.join(bad)}")
    return gaps


def ssh_client_config(env, user_config):
    argv = ["ssh", "-G", "pqc-scan.invalid"]
    if not user_config:
        argv[1:1] = ["-F", "/etc/ssh/ssh_config"]
    p = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=10)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "ssh -G failed")
    cfg = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        cfg[k] = v
    return cfg


def _alglist(cfg, key):
    v = cfg.get(key, "")
    return [a for a in v.split(",") if a]


def analyze_ssh_client(res, cfg, strict_certs):
    d = res.details
    kex = [a for a in _alglist(cfg, "kexalgorithms") if a not in scan.SSH_PSEUDO_KEX]
    hostkey = _alglist(cfg, "hostkeyalgorithms")
    pubkey = _alglist(cfg, "pubkeyacceptedalgorithms")
    d["kex"] = kex
    d["pq_kex"] = [a for a in kex if scan.ssh_is_pq_kex(a)]
    d["classical_kex"] = [a for a in kex if not scan.ssh_is_pq_kex(a)]
    d["hostkey"] = hostkey
    d["pq_hostkey"] = [a for a in hostkey if scan.ssh_is_pq_hostkey(a)]
    d["classical_hostkey"] = [a for a in hostkey if not scan.ssh_is_pq_hostkey(a)]
    d["user_auth_algs"] = pubkey
    d["pq_user_auth_algs"] = [a for a in pubkey if scan.ssh_is_pq_hostkey(a)]
    d["classical_user_auth_algs"] = [a for a in pubkey if not scan.ssh_is_pq_hostkey(a)]
    d["ca_sig_algs"] = _alglist(cfg, "casignaturealgorithms")
    d["ciphers"] = _alglist(cfg, "ciphers")
    d["macs"] = _alglist(cfg, "macs")

    # The client's order decides what's negotiated with a server that supports
    # several, so each list is ranked to tell weak items preferred over better
    # ones from last resorts. CA signature algorithms are only accepted, not
    # negotiated, so they have no order.
    start = len(res.weak_reasons)
    for a in kex:
        for why, rule in scan.ssh_kex_weak(a):
            res.add_weak(a, f"kex: {why}", rule)
    res.rank_weak(start, kex)
    for label, algs, ordered in (
        ("host key", hostkey, True),
        ("own key", pubkey, True),
        ("CA signature", d["ca_sig_algs"], False),
    ):
        start = len(res.weak_reasons)
        for a in algs:
            w = scan.ssh_sig_weak(a)
            if w:
                res.add_weak(a, f"{label}: {w[0]}", w[1])
        if ordered:
            res.rank_weak(start, algs)
    start = len(res.weak_reasons)
    for a in d["ciphers"]:
        w = scan.ssh_cipher_weak(a)
        if w:
            res.add_weak(a, f"cipher: {w[0]}", w[1])
    res.rank_weak(start, d["ciphers"])
    start = len(res.weak_reasons)
    for a in d["macs"]:
        w = scan.ssh_mac_weak(a)
        if w:
            res.add_weak(a, f"MAC: {w[0]}", w[1])
    res.rank_weak(start, d["macs"])

    if not d["pq_kex"]:
        res.verdict = "NOT PQ-ready"
    elif not scan.ssh_is_pq_kex(kex[0]):
        res.verdict = "NOT PQ-ready"
        res.notes.append(
            f"PQ kex offered but {kex[0]} is preferred, so it wins against any "
            "server that supports both"
        )
    elif not d["pq_hostkey"] or not d["pq_user_auth_algs"]:
        res.verdict = "NOT PQ-ready"
        missing = []
        if not d["pq_hostkey"]:
            missing.append("no PQ host keys accepted")
        if not d["pq_user_auth_algs"]:
            missing.append("no PQ user keys offered")
        res.notes.append("missing: " + "; ".join(missing))
    else:
        why = []
        if d["classical_kex"]:
            why.append("classical kex offered")
        if d["classical_hostkey"]:
            why.append("classical host keys accepted")
        if d["classical_user_auth_algs"]:
            why.append("classical user keys offered")
        if why:
            res.verdict = "PQ-ready"
            res.notes.append("fallbacks: " + "; ".join(why))
        else:
            res.verdict = "PQ-hardened"


def _tls_client_rows(r):
    d = r.details

    def ordered(key, label=str):
        return " > ".join(label(i) for i in d.get(key) or []) or "(none)"

    return [
        ("library", d.get("library")),
        ("versions", d.get("versions")),
        ("groups", ordered("group_order", scan.group_name)),
        ("key shares", [scan.group_name(g) for g in d.get("key_shares", [])]),
        ("TLS 1.3 suites", ordered("tls13_suites")),
        ("TLS 1.2 ciphers", ordered("tls12_ciphers")),
        ("sigalgs", ordered("sigalg_order")),
    ]


def _ssh_client_rows(r):
    d = r.details
    return [
        ("library", d.get("library")),
        ("PQ kex", d.get("pq_kex")),
        ("classical kex", d.get("classical_kex")),
        ("PQ host keys", d.get("pq_hostkey")),
        ("classical host keys", d.get("classical_hostkey")),
        ("PQ user keys", d.get("pq_user_auth_algs")),
        ("classical user keys", d.get("classical_user_auth_algs")),
        ("CA signatures", d.get("ca_sig_algs")),
        ("ciphers", d.get("ciphers")),
        ("MACs", d.get("macs")),
    ]


scan.DETAIL_HOOKS["tls-client"] = _tls_client_rows
scan.DETAIL_HOOKS["ssh-client"] = _ssh_client_rows

CLIENT_VIEW = scan.View(
    columns=[
        ("Client", lambda r: r.service, "cyan", "left"),
        ("Library", lambda r: r.details.get("library", ""), "dim", "left", True),
    ],
    label=lambda r: r.service,
)


# --------------------------------------------------------------------------
# Command
# --------------------------------------------------------------------------
def check_client(name, args, env, suite_names):
    res = scan.Result(service=name)
    try:
        if name == "ssh":
            res.protocol = "ssh-client"
            if not shutil.which("ssh"):
                return None
            res.details["library"] = _first_line(["ssh", "-V"], env, "stderr").split(",")[0]
            analyze_ssh_client(res, ssh_client_config(env, args.user_config), args.strict_tls_certs)
        else:
            res.protocol = "tls-client"
            python = shutil.which("python3", path=env.get("PATH")) or "python3"
            spec = {n: (a, lib) for n, a, lib in tls_clients(args.openssl, python)}[name]
            argv, lib = spec
            if not shutil.which(argv[0], path=env.get("PATH")):
                return None
            res.details["library"] = lib(env)
            hello = capture_client_hello(argv, env, args.timeout)
            analyze_tls_client(res, hello, suite_names, args.strict_tls_certs)
    except Exception as e:  # noqa: BLE001 - one client must not kill the run
        res.verdict, res.error = "ERROR", f"{type(e).__name__}: {e}"
    if args.cnsa2 and res.verdict != "ERROR":
        gaps = (
            scan.cnsa2_ssh_gaps(res.details)
            if name == "ssh"
            else cnsa2_tls_client_gaps(res.details)
        )
        res.cnsa2 = {"compliant": not gaps, "gaps": gaps}
    return res


def cmd_local_clients(args):
    scan.OPENSSL = args.openssl
    names = CLIENT_NAMES
    if args.clients:
        names = [c.strip() for c in args.clients.split(",") if c.strip()]
        unknown = [c for c in names if c not in CLIENT_NAMES]
        if unknown:
            raise SystemExit(
                f"error: unknown client(s) {', '.join(unknown)} (known: {', '.join(CLIENT_NAMES)})"
            )
    o = scan.Output(args)
    scope = "your user config" if args.user_config else "system-wide config"
    title = f"local clients ({scope})"
    suite_names = tls12_suite_names(args.openssl)
    with tempfile.TemporaryDirectory(prefix="pqc-scan-home-") as home:
        env = client_env(args.user_config, home)
        with o.status(f"Checking {len(names)} client(s)..."):
            results = [check_client(n, args, env, suite_names) for n in names]
    missing = [n for n, r in zip(names, results, strict=True) if r is None]
    if missing:
        o.note(f"not installed: {', '.join(missing)}")
    results = [r for r in results if r is not None]
    o.emit(title, results, {"mode": "local-clients", "scope": scope}, CLIENT_VIEW)
