"""Verdict logic for TLS and SSH, run against fakes instead of the network."""

import io
import socket
import struct
import threading

import pytest

from pqc_utils import scan

ALL_GROUPS = set(scan.PQ_TLS_GROUPS + scan.CLASSICAL_TLS_GROUPS)


class FakeProber:
    """Answers handshake() like a server with the given configuration."""

    def __init__(
        self, versions, groups=(), suites=(), tls12=(), tls12_groups=None, prefer="server"
    ):
        # Lists are in the server's order; with prefer="client" it takes the
        # client's first choice instead.
        self.versions, self.groups = set(versions), list(groups)
        self.suites, self.tls12 = list(suites) or ["TLS_AES_128_GCM_SHA256"], list(tls12)
        self.tls12_groups, self.prefer = tls12_groups, prefer
        self.cert_curve = None  # an ECDSA certificate's curve, which TLS 1.2 clients must offer
        self.handshakes = 0
        self.last_output = ""
        self.certs = {}  # "pq"/"classical" -> s_client chain output

    def choose(self, offered, supported):
        if self.prefer == "server":
            return next((x for x in supported if x in offered), None)
        return next((x for x in offered if x in supported), None)

    def handshake(self, *args):
        self.handshakes += 1
        a = list(args)
        self.last_output = ""
        if "-sigalgs" in a:
            kind = "pq" if "mldsa" in a[a.index("-sigalgs") + 1] else "classical"
            if kind not in self.certs:
                return None
            self.last_output = self.certs[kind]
        if "-tls1_3" in a:
            if "TLSv1.3" not in self.versions:
                return None
            if "-groups" in a:
                offered = [g.lstrip("*") for g in a[a.index("-groups") + 1].split(":")]
                g = self.choose(offered, self.groups)
                if not g:
                    return None
                self.last_output += f"Negotiated TLS1.3 group: {g}\n"
            if "-ciphersuites" in a:
                s = self.choose(a[a.index("-ciphersuites") + 1].split(":"), self.suites)
                return ("TLSv1.3", s) if s else None
            return ("TLSv1.3", self.suites[0])
        if "-tls1_2" in a:
            if "TLSv1.2" not in self.versions:
                return None
            spec = a[a.index("-cipher") + 1]
            if "-groups" in a and self.tls12_groups is not None:
                offered = a[a.index("-groups") + 1].split(":")
                g = self.choose(offered, self.tls12_groups)
                if not g or (self.cert_curve and self.cert_curve not in offered):
                    return None
                self.last_output += f"Peer Temp Key: ECDH, {g}, 256 bits\n"
            if spec.startswith("ALL"):
                excluded = {p[1:] for p in spec.split(":") if p.startswith("!")}
                left = [c for c in self.tls12 if c not in excluded]
                return ("TLSv1.2", left[0]) if left else None
            c = self.choose(spec.split(":"), self.tls12)
            return ("TLSv1.2", c) if c else None
        if "-tls1_1" in a:
            return ("TLSv1.1", "x") if "TLSv1.1" in self.versions else None
        if "-tls1" in a:
            return ("TLSv1", "x") if "TLSv1.0" in self.versions else None
        return None


def run_tls(prober, strict_certs=False):
    res = scan.Result(port=443, service="https")
    ok = scan.probe_tls(res, prober, ALL_GROUPS, strict_certs=strict_certs)
    return ok, res


def test_tls_hardened():
    ok, res = run_tls(FakeProber(["TLSv1.3"], groups=["X25519MLKEM768"]))
    assert ok and res.verdict == "PQ-hardened" and not res.weak
    assert res.details["pq_groups"] == ["X25519MLKEM768"]


def test_tls_ready_classical_groups():
    ok, res = run_tls(FakeProber(["TLSv1.3"], groups=["X25519MLKEM768", "secp384r1"]))
    assert res.verdict == "PQ-ready" and not res.weak


def test_tls_256bit_groups_weak():
    ok, res = run_tls(FakeProber(["TLSv1.3"], groups=["X25519MLKEM768", "x25519", "secp256r1"]))
    assert res.verdict == "PQ-ready" and res.weak
    assert {"x25519", "secp256r1 (P-256)"} <= set(res.weak_items())


def test_tls_ready_with_tls12_and_weak():
    p = FakeProber(
        ["TLSv1.3", "TLSv1.2"],
        groups=["X25519MLKEM768"],
        tls12=["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA256"],
    )
    ok, res = run_tls(p)
    assert res.verdict == "PQ-ready" and res.weak
    assert res.details["tls12_ciphers"] == ["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA256"]


def test_tls_not_ready_old_versions():
    ok, res = run_tls(FakeProber(["TLSv1.2", "TLSv1.0"], tls12=["ECDHE-RSA-AES128-GCM-SHA256"]))
    assert res.verdict == "NOT PQ-ready" and res.weak
    assert "TLSv1.0" in res.weak_items()


def test_tls_none():
    ok, res = run_tls(FakeProber([]))
    assert not ok


def _namelist(names):
    b = ",".join(names).encode()
    return struct.pack(">I", len(b)) + b


def kexinit_packet(kex, hostkey, ciphers, macs):
    payload = bytes([20]) + b"\0" * 16
    for lst in (kex, hostkey, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += _namelist(lst)
    payload += b"\0" + b"\0\0\0\0"
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad


@pytest.fixture
def user_auth(monkeypatch):
    """Stub out the ssh-client probe for server-sig-algs and auth methods."""
    state = {"algs": ["ssh-mldsa44-ed25519"], "methods": ["publickey"]}
    state["rsa_bits"] = 4096
    monkeypatch.setattr(scan, "ssh_auth_probe", lambda *a: (state["algs"], state["methods"]))
    monkeypatch.setattr(scan, "ssh_rsa_host_key_bits", lambda *a: state["rsa_bits"])
    return state


@pytest.fixture
def ssh_server(user_auth):
    """Fake SSH server that sends a pre-banner line, banner and KEXINIT."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    state = {}

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"hello there\r\nSSH-2.0-FakeSSH\r\n" + state["pkt"])
            conn.recv(1024)

    def start(**kw):
        state["pkt"] = kexinit_packet(**kw)
        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()

    yield start
    srv.close()


def test_ssh_kexinit_parse(ssh_server):
    host, port = ssh_server(
        kex=["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-ed25519"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-256-etm@openssh.com"],
    )
    banner, k = scan.ssh_kexinit(host, port, 5)
    assert banner == "SSH-2.0-FakeSSH"
    assert k["kex"] == ["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"]
    assert k["hostkey"] == ["ssh-ed25519"]


def test_ssh_hardened(ssh_server):
    host, port = ssh_server(
        kex=["mlkem768x25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
        hostkey=["ssh-mldsa44-ed25519"],
        ciphers=["chacha20-poly1305@openssh.com"],
        macs=["hmac-sha2-256-etm@openssh.com"],
    )
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-hardened" and not res.weak


def test_ssh_ready_weak_terrapin(ssh_server):
    host, port = ssh_server(
        kex=["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
        hostkey=["ssh-rsa", "ssh-ed25519", "ssh-mldsa44-ed25519"],
        ciphers=["chacha20-poly1305@openssh.com", "aes128-cbc"],
        macs=["hmac-sha2-256"],
    )
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-ready" and res.weak
    assert {"ssh-rsa", "aes128-cbc", "Terrapin"} <= set(res.weak_items())


def test_ssh_not_ready(ssh_server):
    host, port = ssh_server(
        kex=["curve25519-sha256", "ecdh-sha2-nistp384"],
        hostkey=["ssh-ed25519", "ecdsa-sha2-nistp384"],
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-256"],
    )
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "NOT PQ-ready" and res.weak
    assert set(res.weak_items()) == {"curve25519-sha256", "ssh-ed25519"}


def test_ssh_small_rsa_host_key(ssh_server, user_auth):
    user_auth["rsa_bits"] = 2048
    host, port = _pq_server(ssh_server, ["rsa-sha2-512", "ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert "RSA-2048 host key" in res.weak_items()
    assert "ssh-mldsa44-ed25519" not in res.weak_items()


def _pq_server(ssh_server, hostkey):
    return ssh_server(
        kex=["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"],
        hostkey=hostkey,
        ciphers=["aes256-gcm@openssh.com"],
        macs=["hmac-sha2-256-etm@openssh.com"],
    )


def test_ssh_classical_hostkey_is_fallback(ssh_server):
    host, port = _pq_server(ssh_server, ["rsa-sha2-512", "ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-ready"
    assert any("host keys" in n for n in res.notes)


def test_ssh_classical_user_keys_is_fallback(ssh_server, user_auth):
    user_auth["algs"] = ["ssh-mldsa44-ed25519", "rsa-sha2-512"]
    host, port = _pq_server(ssh_server, ["ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-ready"
    assert any("user keys" in n for n in res.notes)


def test_ssh_user_key_ssh_rsa_is_weak(ssh_server, user_auth):
    user_auth["algs"] = ["ssh-rsa"]
    host, port = _pq_server(ssh_server, ["ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.weak and "ssh-rsa" in res.weak_items()


def test_ssh_unknown_user_keys_noted(ssh_server, user_auth):
    user_auth["algs"] = None
    host, port = _pq_server(ssh_server, ["ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-hardened"
    assert any("could not read" in n for n in res.notes)


def _chain(cn, key, sig):
    return (
        f" 0 s:CN={cn}\n   i:CN=Some CA\n   a:PKEY: {key}; sigalg: {sig}\n"
        "   v:NotBefore: Jan  1 00:00:00 2026 GMT; NotAfter: Jan  1 00:00:00 2027 GMT\n"
    )


def test_tls_dual_certs():
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768"])
    p.certs = {
        "pq": _chain("pq.example", "ML-DSA-65, 15616 (bit)", "ML-DSA-65"),
        "classical": _chain("ec.example", "EC, (prime256v1)", "ecdsa-with-SHA256"),
    }
    ok, res = run_tls(p)
    assert res.details["pq_cert"][0]["key"] == "ML-DSA-65"
    assert res.details["classical_cert"][0]["key"] == "EC P-256"
    assert "cert ec.example" in res.weak_items()
    assert not res.notes or "classical signatures" not in " ".join(res.notes)


def test_tls_pq_leaf_classical_ca():
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768"])
    p.certs = {"pq": _chain("pq.example", "ML-DSA-65, 15616 (bit)", "ecdsa-with-SHA384")}
    ok, res = run_tls(p)
    assert res.details["pq_cert"] and res.details["classical_cert"] is None
    assert any("classical keys or signatures" in n for n in res.notes)
    assert res.verdict == "PQ-hardened"  # non-strict: chain type doesn't matter


def test_tls_weak_cert():
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768"])
    p.certs = {"classical": _chain("old", "RSA, 1024 (bit)", "sha1WithRSAEncryption")}
    ok, res = run_tls(p)
    assert res.weak and "cert old" in res.weak_items()


PQ_LEAF = _chain("pq.example", "ML-DSA-65, 15616 (bit)", "ML-DSA-65")
EC_LEAF = _chain("ec.example", "EC, (secp384r1)", "ecdsa-with-SHA384")


def _hardened_kex(**certs):
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768"])
    p.certs = certs
    return p


def test_classical_cert_ok_when_not_strict():
    ok, res = run_tls(_hardened_kex(classical=EC_LEAF))
    assert res.verdict == "PQ-hardened"


def test_p256_cert_breaks_hardened_when_not_strict():
    p256 = _chain("ec.example", "EC, (prime256v1)", "ecdsa-with-SHA256")
    ok, res = run_tls(_hardened_kex(classical=p256))
    assert res.verdict == "PQ-ready" and res.weak


def test_weak_cert_breaks_hardened_when_not_strict():
    ok, res = run_tls(_hardened_kex(classical=_chain("old", "RSA, 1024 (bit)", "sha256WithRSA")))
    assert res.verdict == "PQ-ready" and res.weak


def test_strict_certs_needs_pq_cert():
    ok, res = run_tls(_hardened_kex(classical=EC_LEAF), strict_certs=True)
    assert res.verdict == "PQ-ready"
    assert "no PQ certificate" in " ".join(res.notes)


def test_strict_certs_dual_cert_is_fallback():
    ok, res = run_tls(_hardened_kex(pq=PQ_LEAF, classical=EC_LEAF), strict_certs=True)
    assert res.verdict == "PQ-ready"
    assert "classical certificate also offered" in " ".join(res.notes)


def test_strict_certs_pq_leaf_classical_ca():
    leaf = _chain("pq.example", "ML-DSA-65, 15616 (bit)", "ecdsa-with-SHA384")
    ok, res = run_tls(_hardened_kex(pq=leaf), strict_certs=True)
    assert res.verdict == "PQ-ready"


def test_strict_certs_full_pq_chain():
    ok, res = run_tls(_hardened_kex(pq=PQ_LEAF), strict_certs=True)
    assert res.verdict == "PQ-hardened"


def test_port_state_open_and_closed():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    assert scan.port_state("127.0.0.1", port, 2) == "open"
    srv.close()
    assert scan.port_state("127.0.0.1", port, 2) == "closed"


def test_unreachable_result():
    r = scan.unreachable_result(25, "filtered")
    assert (r.port, r.service, r.verdict) == (25, "smtp", "FILTERED")
    assert any("port 25" in n for n in r.notes)
    r = scan.unreachable_result(443, "closed")
    assert r.verdict == "CLOSED" and r.notes == ["connection refused"]
    scan.check_cnsa2(r)
    assert r.cnsa2 is None


def test_ssh_pq_kex_without_pq_host_key_not_ready(ssh_server):
    host, port = _pq_server(ssh_server, ["ssh-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "NOT PQ-ready"
    assert any("no PQ host keys" in n for n in res.notes)


def test_ssh_pq_kex_without_pq_user_keys_not_ready(ssh_server, user_auth):
    user_auth["algs"] = ["rsa-sha2-512"]
    host, port = _pq_server(ssh_server, ["ssh-mldsa44-ed25519"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "NOT PQ-ready"
    assert any("no PQ user keys" in n for n in res.notes)


@pytest.mark.parametrize("alg", ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"])
def test_ssh_pq_hostkey_names(alg):
    assert scan.ssh_is_pq_hostkey(alg)
    assert scan.ssh_sig_weak(alg) is None


def test_ssh_mldsa87_p384_hardened(ssh_server, user_auth):
    user_auth["algs"] = ["ssh-mldsa87-p384"]
    host, port = _pq_server(ssh_server, ["ssh-mldsa87-p384"])
    res = scan.Result(port=port, service="ssh")
    scan.probe_ssh(res, host, port, 5)
    assert res.verdict == "PQ-hardened" and not res.weak


def _order(res, item):
    return {w["item"]: (w["order"], w["preferred_over"]) for w in res.weak_reasons}[item]


def test_tls_server_avoids_weak_groups():
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768", "secp384r1", "x25519", "secp256r1"])
    ok, res = run_tls(p)
    assert res.details["server_choice"]["TLS 1.3 groups"] == "avoids"
    assert _order(res, "x25519") == ("last-resort", None)
    assert scan.weak_label(res) == ("weak crypto allowed (last resort)", "bold yellow")


def test_tls_server_prefers_weak_groups():
    p = FakeProber(["TLSv1.3"], groups=["x25519", "X25519MLKEM768"])
    ok, res = run_tls(p)
    assert res.details["server_choice"]["TLS 1.3 groups"] == "prefers"
    assert _order(res, "x25519") == ("preferred", "X25519MLKEM768")
    assert scan.weak_label(res) == ("weak crypto preferred!", "bold red")


def test_tls_server_follows_client_order():
    p = FakeProber(["TLSv1.3"], groups=["X25519MLKEM768", "x25519"], prefer="client")
    ok, res = run_tls(p)
    assert res.details["server_choice"]["TLS 1.3 groups"] == "client"
    assert _order(res, "x25519") == (None, None)
    assert scan.weak_label(res) == ("weak crypto allowed!", "bold red")


def test_tls_server_only_weak_groups():
    ok, res = run_tls(FakeProber(["TLSv1.3"], groups=["x25519"]))
    assert _order(res, "x25519") == ("only", None)


def test_tls12_ciphers_and_versions_ranked():
    p = FakeProber(
        ["TLSv1.3", "TLSv1.2", "TLSv1.0"],
        groups=["X25519MLKEM768"],
        tls12=["ECDHE-RSA-AES128-GCM-SHA256", "AES128-SHA256"],
        tls12_groups=["secp384r1", "x25519"],
    )
    ok, res = run_tls(p)
    assert _order(res, "AES128-SHA256") == ("last-resort", None)
    assert _order(res, "TLSv1.0") == ("last-resort", None)
    assert _order(res, "TLS 1.2 ECDHE") == ("last-resort", None)
    assert res.details["server_choice"] == {"TLS 1.2 ciphers": "avoids", "TLS 1.2 groups": "avoids"}


def test_tls12_weak_cipher_preferred():
    p = FakeProber(
        ["TLSv1.2"],
        tls12=["AES128-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"],
        tls12_groups=["x25519", "secp384r1"],
    )
    ok, res = run_tls(p)
    assert _order(res, "AES128-SHA256") == ("preferred", "ECDHE-RSA-AES128-GCM-SHA256")
    assert _order(res, "TLS 1.2 ECDHE") == ("preferred", "secp384r1")


class TieredServer:
    """Picks by tiers like OpenSSL's "a/b:c" groups: earlier tier wins,
    the client's order decides within one."""

    def __init__(self, tiers):
        self.tiers, self.handshakes, self.last_output = tiers, 0, ""

    def handshake(self, *args):
        self.handshakes += 1
        offered = [g.lstrip("*") for g in args[-1].split(":")]
        for tier in self.tiers:
            for g in offered:
                if g in tier:
                    self.last_output = f"Negotiated TLS1.3 group: {g}\n"
                    return ("TLSv1.3", "x")
        return None


def tiers_of(server, items):
    return scan.server_tiers(
        server,
        ["-tls1_3"],
        "-groups",
        items,
        lambda r: r and scan.negotiated_group(server.last_output, items),
        fmt=scan.key_share_first4,
    )


def test_server_tiers_ipom_style():
    s = TieredServer([["X25519MLKEM768"], ["secp384r1"], ["x25519", "secp256r1"]])
    tiers = tiers_of(s, ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"])
    assert tiers == [["X25519MLKEM768"], ["secp384r1"], ["x25519", "secp256r1"]]
    assert scan.fmt_tiers(tiers, scan.group_name) == (
        "X25519MLKEM768 > secp384r1 (P-384) > [x25519 | secp256r1 (P-256)]"
    )


def test_server_tiers_client_order_and_ranking():
    items = ["X25519MLKEM768", "x25519", "secp384r1"]
    tiers = tiers_of(TieredServer([items]), items)
    assert tiers == [items]
    assert scan.fmt_tiers(tiers) == "[X25519MLKEM768 | x25519 | secp384r1] (client's choice)"
    res = scan.Result()
    res.add_weak("x25519", "weak", "ecc-256")
    assert scan.rank_by_tiers(res, 0, tiers) == "client"
    assert res.weak_reasons[0]["order"] is None


def test_rank_by_tiers_weak_in_middle():
    res = scan.Result()
    res.add_weak("x25519", "weak", "ecc-256")
    tiers = [["X25519MLKEM768"], ["x25519"], ["secp384r1"]]
    assert scan.rank_by_tiers(res, 0, tiers) == "prefers"
    assert res.weak_reasons[0]["preferred_over"] == "secp384r1"


def test_tiers_survive_rich_rendering():
    res = scan.Result(port=443, service="https", protocol="tls", verdict="PQ-ready")
    res.details = {
        "versions": ["TLSv1.3"],
        "tls13_group_order": [["X25519MLKEM768"], ["x25519", "secp256r1"]],
    }
    console = scan.Console(width=150, record=True, file=io.StringIO())
    scan.render_rich(console, "t", [res], verbose=True)
    assert "X25519MLKEM768 > [x25519 | secp256r1 (P-256)]" in console.export_text()


def test_negotiated_group_ffdhe():
    out = "Peer Temp Key: DH, 2048 bits\n"
    assert scan.negotiated_group(out, ["x25519", "ffdhe2048"]) == "ffdhe2048"
    assert scan.negotiated_group(out, ["x25519", "ffdhe3072"]) is None


@pytest.mark.parametrize("prefer,weak", [("client", True), ("server", False)])
def test_tls12_groups_with_p384_certificate(prefer, weak):
    p = FakeProber(
        ["TLSv1.2"],
        tls12=["ECDHE-ECDSA-AES256-GCM-SHA384"],
        tls12_groups=["secp384r1", "x25519", "secp256r1"],
        prefer=prefer,
    )
    p.cert_curve = "secp384r1"
    ok, res = run_tls(p)
    # A server that prefers P-384 never uses the others: every client it can
    # serve offers P-384.
    assert ("TLS 1.2 ECDHE" in res.weak_items()) is weak
    assert res.details["server_choice"].get("TLS 1.2 groups") == ("client" if weak else None)
    assert "secp384r1" in res.details["tls12_groups"]


def test_parse_ssh_auth_probe():
    stderr = (
        "debug1: kex_ext_info_client_parse: server-sig-algs=<ssh-mldsa44-ed25519>\n"
        "debug1: kex_ext_info_client_parse: server-sig-algs=<ssh-mldsa44-ed25519,rsa-sha2-512>\n"
        "debug1: Authentications that can continue: publickey,password\n"
    )
    algs, methods = scan.parse_ssh_auth_probe(stderr)
    assert algs == ["ssh-mldsa44-ed25519", "rsa-sha2-512"]
    assert methods == ["publickey", "password"]
    assert scan.parse_ssh_auth_probe("nothing here\n") == (None, None)


@pytest.mark.parametrize(
    "methods, key_only, pw_allowed, status",
    [
        (["publickey"], True, False, "key-only"),
        (["publickey", "gssapi-with-mic"], True, False, "key-only"),
        (["publickey", "password"], False, True, "password allowed"),
        (["publickey", "keyboard-interactive"], False, True, "kbd-interactive allowed"),
        (
            ["publickey", "password", "keyboard-interactive"],
            False,
            True,
            "password + kbd-interactive",
        ),
        (["none", "publickey"], False, False, "no auth!"),
        (["gssapi-with-mic"], False, False, "gssapi-with-mic"),
        (None, None, None, "unknown"),
    ],
)
def test_check_ssh_auth(methods, key_only, pw_allowed, status):
    res = scan.Result(port=22, service="ssh", protocol="ssh", verdict="PQ-hardened")
    res.details["auth_methods"] = methods
    scan.check_ssh_auth(res)
    assert res.ssh_auth == {
        "methods": methods,
        "key_only": key_only,
        "password_allowed": pw_allowed,
        "status": status,
    }


def test_check_ssh_auth_skips_non_ssh_and_notes_disabled_probe():
    tls = scan.Result(port=443, service="https", protocol="tls", verdict="PQ-ready")
    scan.check_ssh_auth(tls)
    assert tls.ssh_auth is None

    ssh = scan.Result(port=22, service="ssh", protocol="ssh", verdict="PQ-hardened")
    ssh.details["auth_methods"] = None
    scan.check_ssh_auth(ssh, auth_probe=False)
    assert ssh.ssh_auth["status"] == "unknown"
    assert any("--no-ssh-auth-probe" in n for n in ssh.notes)


def test_ssh_auth_rendering(capsys):
    r_key = scan.Result(port=22, service="ssh", protocol="ssh", verdict="PQ-hardened")
    r_key.details = {"auth_methods": ["publickey"]}
    scan.check_ssh_auth(r_key)

    r_pw = scan.Result(port=2222, service="ssh-alt", protocol="ssh", verdict="PQ-ready")
    r_pw.details = {"auth_methods": ["publickey", "password"]}
    scan.check_ssh_auth(r_pw)

    r_tls = scan.Result(port=443, service="https", protocol="tls", verdict="PQ-ready")

    assert ("auth methods", "publickey") in scan.detail_rows(r_key)
    assert ("auth methods", "publickey, password") in scan.detail_rows(r_pw)

    scan.render_plain([r_key, r_pw, r_tls], verbose=False, color=False)
    plain = capsys.readouterr().out
    assert "SSH auth: key-only" in plain
    assert "SSH auth: password allowed" in plain

    console = scan.Console(width=150, record=True, file=io.StringIO())
    scan.render_rich(console, "t", [r_key, r_pw, r_tls], verbose=False)
    rich_out = console.export_text()
    assert "SSH auth" in rich_out
    assert "key-only" in rich_out
    assert "password allowed" in rich_out
