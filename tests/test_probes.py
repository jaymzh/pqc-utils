"""Verdict logic for TLS and SSH, run against fakes instead of the network."""

import socket
import struct
import threading

import pytest

from pqc_utils import scan

ALL_GROUPS = set(scan.PQ_TLS_GROUPS + scan.CLASSICAL_TLS_GROUPS)


class FakeProber:
    """Answers handshake() like a server with the given configuration."""

    def __init__(self, versions, groups=(), suites=(), tls12=()):
        self.versions, self.groups = set(versions), set(groups)
        self.suites, self.tls12 = list(suites) or ["TLS_AES_128_GCM_SHA256"], list(tls12)
        self.handshakes = 0
        self.last_output = ""
        self.certs = {}  # "pq"/"classical" -> s_client chain output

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
                offered = a[a.index("-groups") + 1].split(":")
                if not self.groups & set(offered):
                    return None
            if "-ciphersuites" in a:
                s = a[a.index("-ciphersuites") + 1]
                return ("TLSv1.3", s) if s in self.suites else None
            return ("TLSv1.3", self.suites[0])
        if "-tls1_2" in a:
            if "TLSv1.2" not in self.versions:
                return None
            spec = a[a.index("-cipher") + 1]
            excluded = {p[1:] for p in spec.split(":") if p.startswith("!")}
            left = [c for c in self.tls12 if c not in excluded]
            return ("TLSv1.2", left[0]) if left else None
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
    """Stub out the ssh-client probe for server-sig-algs."""
    state = {"algs": ["ssh-mldsa44-ed25519"]}
    state["rsa_bits"] = 4096
    monkeypatch.setattr(scan, "ssh_user_auth_algs", lambda *a: state["algs"])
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
