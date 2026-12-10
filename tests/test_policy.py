"""Customizing weak crypto: allowed rules, allowed algorithms, thresholds."""

import pytest

from pqc_utils import scan


@pytest.fixture
def policy(monkeypatch):
    def set_policy(**kw):
        monkeypatch.setattr(scan, "POLICY", scan.WeakPolicy(**kw))

    return set_policy


def test_default_thresholds(policy):
    policy()
    assert scan.tls_version_weakness("TLSv1.1")
    assert scan.tls_version_weakness("TLSv1.2") is None
    assert scan.rsa_size_weakness(2048) and scan.rsa_size_weakness(3072) is None
    assert scan.tls_group_weakness("ffdhe2048") and scan.tls_group_weakness("ffdhe3072") is None


def test_tls_min_version(policy):
    policy(tls_min_version="1.1")
    assert scan.tls_version_weakness("TLSv1.1") is None
    assert scan.tls_version_weakness("TLSv1.0")
    policy(tls_min_version="1.3")
    assert "tls_min_version" in scan.tls_version_weakness("TLSv1.2")


def test_rsa_min_bits(policy):
    policy(rsa_min_bits=2048)
    assert scan.rsa_size_weakness(2048) is None
    assert "far too small" in scan.rsa_size_weakness(1024)


def test_dh_min_bits_covers_tls_and_ssh(policy):
    policy(dh_min_bits=2048)
    assert scan.tls_group_weakness("ffdhe2048") is None
    assert scan.ssh_kex_weak("diffie-hellman-group14-sha256") == []
    assert scan.ssh_kex_weak("diffie-hellman-group1-sha1")  # 1024-bit, and SHA-1


def test_allowed_rule_doesnt_count(policy):
    policy(allow_rules=frozenset({"ecc-256"}))
    r = scan.Result()
    assert r.add_weak("x25519", "why", "ecc-256", "x25519") is False
    assert not r.weak and r.weak_items() == []
    assert r.weak_reasons[0]["allowed"] == "rule ecc-256"
    assert r.add_weak("AES128-SHA", "why", "cbc") is True
    assert r.weak and r.weak_items() == ["AES128-SHA"]


def test_allowed_algorithm(policy):
    policy(allow_algorithms=frozenset({"hmac-sha1-etm@openssh.com"}))
    r = scan.Result()
    assert r.add_weak("hmac-sha1-etm@openssh.com", "MAC", "hmac-sha1") is False
    assert r.add_weak("hmac-sha1", "MAC", "hmac-sha1") is True


def test_allowed_items_dont_break_hardened(policy):
    """An allowed P-256 cert no longer counts as a weak chain."""
    from tests.test_probes import _chain, _hardened_kex, run_tls

    p256 = _chain("ec.example", "EC, (prime256v1)", "ecdsa-with-SHA256")
    policy()
    ok, res = run_tls(_hardened_kex(classical=p256))
    assert res.verdict == "PQ-ready"
    policy(allow_rules=frozenset({"ecc-256"}))
    ok, res = run_tls(_hardened_kex(classical=p256))
    assert res.verdict == "PQ-hardened" and not res.weak


def args(**kw):
    a = scan.build_parser().parse_args(["rules"])
    for k, v in kw.items():
        setattr(a, k, v)
    return a


def test_policy_from_args():
    p = scan.policy_from_args(
        args(
            weak_crypto_allow_rules="ecc-256, cbc",
            tls_min_version=1.1,  # TOML may give a float
            rsa_min_bits=2048,
        )
    )
    assert set(p.allow_rules) == {"ecc-256", "cbc"}
    assert p.tls_min_version == "1.1" and p.rsa_min_bits == 2048


@pytest.mark.parametrize(
    "kw",
    [
        {"weak_crypto_allow_rules": ["ecc256"]},  # typo
        {"tls_min_version": "1.4"},
        {"rsa_min_bits": 0},
    ],
)
def test_policy_from_args_errors(kw):
    with pytest.raises(SystemExit):
        scan.policy_from_args(args(**kw))


def test_unknown_algorithm_warns(capsys, monkeypatch):
    monkeypatch.setattr(scan, "known_algorithms", lambda: {"hmac-sha1"})
    scan.policy_from_args(args(weak_crypto_allow_algorithms=["hmac-shaa1"]))
    assert "hmac-shaa1" in capsys.readouterr().err


def test_config_types(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(
        "[pqc-scan]\n"
        'weak_crypto_allow_rules = ["ecc-256"]\n'
        'weak_crypto_allow_algorithms = ["hmac-sha1-etm@openssh.com"]\n'
        'tls_min_version = "1.1"\n'
        "rsa_min_bits = 2048\n"
        "dh_min_bits = 2048\n"
    )
    cfg = scan.load_config(str(path))
    a = scan.build_parser(cfg).parse_args(["host", "example.com"])
    p = scan.policy_from_args(a)
    assert set(p.allow_rules) == {"ecc-256"} and p.dh_min_bits == 2048


def test_allow_reasons_from_config(tmp_path, policy, monkeypatch):
    monkeypatch.setattr(scan, "known_algorithms", lambda: {"hmac-sha1-etm@openssh.com"})
    path = tmp_path / "c.toml"
    path.write_text(
        "[pqc-scan.weak_crypto_allow_rules]\n"
        'ecc-256 = "waiting on P-384 support in the load balancer"\n'
        "[pqc-scan.host.weak_crypto_allow_algorithms]\n"
        '"hmac-sha1-etm@openssh.com" = "old switch, replacing in Q3"\n'
    )
    cfg = scan.load_config(str(path))
    p = scan.policy_from_args(scan.build_parser(cfg).parse_args(["host", "x"]))
    assert p.allow_rules == {"ecc-256": "waiting on P-384 support in the load balancer"}
    assert p.allow_algorithms == {"hmac-sha1-etm@openssh.com": "old switch, replacing in Q3"}
    monkeypatch.setattr(scan, "POLICY", p)
    r = scan.Result()
    assert r.add_weak("x25519", "256-bit ECC", "ecc-256", "x25519") is False
    w = r.weak_reasons[0]
    assert w["allowed"] == "rule ecc-256" and "load balancer" in w["allowed_reason"]
    r.add_weak("X25519", "256-bit ECC", "ecc-256", "X25519")
    assert scan.exceptions(r) == [
        (
            "weak crypto allowed: x25519, X25519",
            "weak_crypto_allow_rules: ecc-256",
            "waiting on P-384 support in the load balancer",
        )
    ]
    # domain mode doesn't see the host-only algorithm table
    d = scan.policy_from_args(scan.build_parser(cfg).parse_args(["domain", "x"]))
    assert d.allow_algorithms == {} and "ecc-256" in d.allow_rules


def test_allow_list_has_no_reason(policy):
    policy(allow_rules=["cbc"])
    r = scan.Result()
    r.add_weak("AES128-SHA", "CBC", "cbc")
    assert r.weak_reasons[0]["allowed_reason"] is None
    assert scan.allowed_text(r.weak_reasons[0]) == "allowed by rule cbc"


def test_rules_mode_shows_reasons(capsys, monkeypatch):
    monkeypatch.setattr(
        scan,
        "POLICY",
        scan.WeakPolicy(allow_rules={"cbc": "legacy VPN"}, allow_algorithms={"x": None}),
    )
    a = scan.build_parser().parse_args(["rules", "--json"])
    scan.cmd_rules(a)
    import json

    out = json.loads(capsys.readouterr().out)
    cbc = next(r for r in out["rules"] if r["id"] == "cbc")
    assert cbc["allowed"] and cbc["allowed_reason"] == "legacy VPN"
    assert out["allowed_algorithms"] == {"x": None}
