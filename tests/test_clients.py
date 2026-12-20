import struct
import sys

import pytest

from pqc_utils import clients, scan


def _ext(etype, body):
    return struct.pack(">HH", etype, len(body)) + body


def _u16s(vals):
    return b"".join(struct.pack(">H", v) for v in vals)


def build_client_hello(versions, groups, shares, sigalgs, suites):
    exts = _ext(0x002B, bytes([2 * len(versions)]) + _u16s(versions))
    exts += _ext(0x000A, struct.pack(">H", 2 * len(groups)) + _u16s(groups))
    exts += _ext(0x000D, struct.pack(">H", 2 * len(sigalgs)) + _u16s(sigalgs))
    ks = b"".join(struct.pack(">HH", g, 4) + b"\0" * 4 for g in shares)
    exts += _ext(0x0033, struct.pack(">H", len(ks)) + ks)
    body = struct.pack(">H", 0x0303) + b"\0" * 32 + b"\0"
    body += struct.pack(">H", 2 * len(suites)) + _u16s(suites) + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    return body


def test_parse_client_hello():
    body = build_client_hello(
        versions=[0x0A0A, 0x0304, 0x0303],  # with a GREASE value
        groups=[0x11EC, 0x001D, 0x0017],
        shares=[0x11EC, 0x001D],
        sigalgs=[0x0905, 0x0804],
        suites=[0x1301, 0xC02F, 0x00FF],
    )
    h = clients.parse_client_hello(body)
    assert h["versions"] == [0x0A0A, 0x0304, 0x0303]
    assert h["groups"] == [0x11EC, 0x001D, 0x0017]
    assert h["key_shares"] == [0x11EC, 0x001D]
    assert h["sigalgs"] == [0x0905, 0x0804]
    assert h["suites"] == [0x1301, 0xC02F, 0x00FF]


def test_grease():
    assert clients.is_grease(0x0A0A) and clients.is_grease(0xFAFA)
    assert not clients.is_grease(0x0A0B) and not clients.is_grease(0x1301)


def analyze(strict_certs=False, **kw):
    hello = clients.parse_client_hello(build_client_hello(**kw))
    res = scan.Result(service="x", protocol="tls-client")
    clients.analyze_tls_client(res, hello, {0xC02F: "ECDHE-RSA-AES128-GCM-SHA256"}, strict_certs)
    return res


def test_tls_client_hardened():
    res = analyze(
        versions=[0x0304], groups=[0x11EC], shares=[0x11EC], sigalgs=[0x0905], suites=[0x1302]
    )
    assert res.verdict == "PQ-hardened" and not res.weak


def test_tls_client_ready_with_fallbacks():
    res = analyze(
        versions=[0x0304, 0x0303],
        groups=[0x11EC, 0x0018],
        shares=[0x11EC],
        sigalgs=[0x0905, 0x0805],
        suites=[0x1302, 0xC02F],
    )
    assert res.verdict == "PQ-ready" and not res.weak


def test_tls_client_pq_without_key_share():
    res = analyze(
        versions=[0x0304],
        groups=[0x11EC, 0x001D],
        shares=[0x001D],
        sigalgs=[0x0805],
        suites=[0x1302],
    )
    assert res.verdict == "NOT PQ-ready"
    assert any("no PQ key share" in n for n in res.notes)
    assert "x25519" in res.weak_items()


def test_tls_client_strict_certs():
    kw = dict(versions=[0x0304], groups=[0x11EC], shares=[0x11EC], suites=[0x1302])
    assert analyze(sigalgs=[0x0905, 0x0805], **kw).verdict == "PQ-hardened"
    assert analyze(sigalgs=[0x0905, 0x0805], strict_certs=True, **kw).verdict == "PQ-ready"


def test_tls_client_weak_items():
    res = analyze(
        versions=[0x0304, 0x0303, 0x0301],
        groups=[0x11EC, 0x0017],
        shares=[0x11EC],
        sigalgs=[0x0201, 0x0403],
        suites=[0x1305],
    )
    weak = set(res.weak_items())
    assert {"TLSv1.0", "secp256r1 (P-256)", "rsa_pkcs1_sha1", "ecdsa_secp256r1_sha256"} <= weak
    assert "TLS_AES_128_CCM_8_SHA256" in weak


def test_tls_client_cnsa2():
    res = analyze(
        versions=[0x0304], groups=[0x11ED], shares=[0x11ED], sigalgs=[0x0906], suites=[0x1302]
    )
    assert clients.cnsa2_tls_client_gaps(res.details) == []
    res = analyze(
        versions=[0x0304], groups=[0x11EC], shares=[0x11EC], sigalgs=[0x0905], suites=[0x1301]
    )
    gaps = " | ".join(clients.cnsa2_tls_client_gaps(res.details))
    assert "no ML-KEM-1024" in gaps and "TLS_AES_128_GCM_SHA256" in gaps and "mldsa65" in gaps


def ssh_cfg(kex, hostkey="ssh-mldsa44-ed25519", pubkey="ssh-mldsa44-ed25519"):
    return {
        "kexalgorithms": kex,
        "hostkeyalgorithms": hostkey,
        "pubkeyacceptedalgorithms": pubkey,
        "casignaturealgorithms": "ssh-mldsa44-ed25519",
        "ciphers": "aes256-gcm@openssh.com",
        "macs": "hmac-sha2-256-etm@openssh.com",
    }


def ssh_analyze(cfg):
    res = scan.Result(service="ssh", protocol="ssh-client")
    clients.analyze_ssh_client(res, cfg, False)
    return res


def test_ssh_client_hardened():
    assert ssh_analyze(ssh_cfg("mlkem768x25519-sha256")).verdict == "PQ-hardened"


def test_ssh_client_ready():
    res = ssh_analyze(ssh_cfg("mlkem768x25519-sha256,ecdh-sha2-nistp384"))
    assert res.verdict == "PQ-ready" and not res.weak


def test_ssh_client_classical_preferred():
    res = ssh_analyze(ssh_cfg("ecdh-sha2-nistp384,mlkem768x25519-sha256"))
    assert res.verdict == "NOT PQ-ready"
    assert any("is preferred" in n for n in res.notes)


def test_ssh_client_weak():
    res = ssh_analyze(
        ssh_cfg("mlkem768x25519-sha256,curve25519-sha256", hostkey="ssh-ed25519", pubkey="ssh-rsa")
    )
    assert {"curve25519-sha256", "ssh-ed25519", "ssh-rsa"} <= set(res.weak_items())


def test_ssh_client_no_pq_host_keys_not_ready():
    res = ssh_analyze(ssh_cfg("mlkem768x25519-sha256", hostkey="rsa-sha2-512"))
    assert res.verdict == "NOT PQ-ready"
    assert any("no PQ host keys" in n for n in res.notes)


def test_ssh_client_no_pq_user_keys_not_ready():
    res = ssh_analyze(ssh_cfg("mlkem768x25519-sha256", pubkey="rsa-sha2-512"))
    assert res.verdict == "NOT PQ-ready"
    assert any("no PQ user keys" in n for n in res.notes)


def test_capture_real_python_client():
    """End to end: capture what this Python's ssl module actually sends."""
    env = clients.client_env(user_config=False, home="/nonexistent")
    hello = clients.capture_client_hello(
        [sys.executable, "-I", "-c", clients.PYTHON_PROBE, "{port}"], env, timeout=10
    )
    res = scan.Result(service="python", protocol="tls-client")
    clients.analyze_tls_client(res, hello, clients.tls12_suite_names(), False)
    assert "TLSv1.3" in res.details["versions"]
    assert res.details["tls13_suites"]
    assert res.verdict in ("PQ-hardened", "PQ-ready", "NOT PQ-ready")


def test_capture_client_that_never_connects():
    env = clients.client_env(user_config=False, home="/nonexistent")
    with pytest.raises(RuntimeError, match="never connected"):
        clients.capture_client_hello([sys.executable, "-c", "pass"], env, timeout=2)


def test_client_env_system(monkeypatch):
    monkeypatch.setenv("OPENSSL_CONF", "/tmp/x.cnf")
    monkeypatch.setenv("https_proxy", "http://proxy:3128")
    monkeypatch.setenv("GNUTLS_SYSTEM_PRIORITY_FILE", "/tmp/p")
    env = clients.client_env(user_config=False, home="/scratch")
    assert env["HOME"] == "/scratch"
    assert "OPENSSL_CONF" not in env and "https_proxy" not in env
    assert "GNUTLS_SYSTEM_PRIORITY_FILE" not in env
    env = clients.client_env(user_config=True, home="/scratch")
    assert env["OPENSSL_CONF"] == "/tmp/x.cnf" and "https_proxy" not in env


def test_cli_local_clients():
    a = scan.build_parser({"strict_tls_certs": True}).parse_args(
        ["local-clients", "--clients", "ssh,curl", "--user-config"]
    )
    assert a.mode == "local-clients" and a.clients == "ssh,curl"
    assert a.user_config and a.strict_tls_certs


def _order(res, item):
    return {w["item"]: (w["order"], w["preferred_over"]) for w in res.weak_reasons}[item]


def test_ssh_client_weak_preferred_vs_last_resort():
    res = ssh_analyze(
        ssh_cfg(
            "mlkem768x25519-sha256,curve25519-sha256",
            hostkey="ssh-ed25519,ssh-mldsa44-ed25519",
        )
    )
    assert _order(res, "curve25519-sha256") == ("last-resort", None)
    assert _order(res, "ssh-ed25519") == ("preferred", "ssh-mldsa44-ed25519")
    assert res.weak_preferred() and not res.weak_last_resort()
    assert scan.weak_label(res) == ("weak crypto preferred!", "bold red")


def test_ssh_client_weak_only_last_resort():
    res = ssh_analyze(
        ssh_cfg(
            "mlkem768x25519-sha256,curve25519-sha256",
            hostkey="ssh-mldsa44-ed25519,ssh-ed25519,ssh-rsa",
        )
    )
    # ssh-rsa after ssh-ed25519: both weak, so nothing better follows either
    assert _order(res, "ssh-ed25519") == ("last-resort", None)
    assert _order(res, "ssh-rsa") == ("last-resort", None)
    assert res.weak_last_resort() and not res.weak_preferred()
    assert scan.weak_label(res) == ("weak crypto allowed (last resort)", "bold yellow")


def test_ssh_client_weak_ca_sigs_unordered():
    cfg = ssh_cfg("mlkem768x25519-sha256")
    cfg["casignaturealgorithms"] = "ssh-mldsa44-ed25519,ssh-ed25519"
    res = ssh_analyze(cfg)
    assert _order(res, "ssh-ed25519") == (None, None)
    assert scan.weak_label(res) == ("weak crypto allowed!", "bold red")


def test_ssh_client_weak_ranked_against_allowed(monkeypatch):
    monkeypatch.setattr(scan, "POLICY", scan.WeakPolicy(allow_rules={"ecc-256": None}))
    res = ssh_analyze(
        ssh_cfg("mlkem768x25519-sha256", hostkey="ssh-rsa,ssh-ed25519", pubkey="ssh-ed25519")
    )
    # ssh-ed25519 is allowed, so it counts as the better option
    assert _order(res, "ssh-rsa") == ("preferred", "ssh-ed25519")


def test_tls_client_weak_order():
    res = analyze(
        versions=[0x0304, 0x0303, 0x0301],
        groups=[0x0017, 0x11EC],
        shares=[0x11EC],
        sigalgs=[0x0201, 0x0804],
        suites=[0x1302],
    )
    assert _order(res, "TLSv1.0") == ("last-resort", None)
    # P-256 is listed first, but only the PQ group has a key share
    assert _order(res, "secp256r1 (P-256)") == ("last-resort", None)
    assert _order(res, "rsa_pkcs1_sha1") == ("preferred", "rsa_pss_rsae_sha256")
    assert res.weak_preferred()


def test_tls_client_weak_key_share_preferred():
    res = analyze(
        versions=[0x0304],
        groups=[0x11EC, 0x001D],
        shares=[0x001D],
        sigalgs=[0x0805],
        suites=[0x1302],
    )
    assert _order(res, "x25519") == ("preferred", scan.group_name("X25519MLKEM768"))


def test_ssh_client_weak_only_option_is_not_last_resort():
    res = ssh_analyze(ssh_cfg("curve25519-sha256"))
    assert _order(res, "curve25519-sha256") == ("only", None)
    assert scan.weak_label(res) == ("weak crypto allowed!", "bold red")


def test_tls_client_rows_in_order():
    res = analyze(
        versions=[0x0304],
        groups=[0x001D, 0x11EC, 0x0018],
        shares=[0x11EC],
        sigalgs=[0x0804, 0x0905],
        suites=[0x1302, 0x1301],
    )
    rows = dict(scan.detail_rows(res))
    # the group with a key share comes first
    assert rows["groups"] == "X25519MLKEM768 > x25519 > secp384r1 (P-384)"
    assert rows["sigalgs"] == "rsa_pss_rsae_sha256 > mldsa65"
    assert rows["TLS 1.3 suites"] == "TLS_AES_256_GCM_SHA384 > TLS_AES_128_GCM_SHA256"
