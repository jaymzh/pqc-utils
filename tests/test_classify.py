import pytest

from pqc_utils import scan


@pytest.mark.parametrize(
    "cipher",
    [
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-ECDSA-AES128-CCM",
    ],
)
def test_tls12_good(cipher):
    assert scan.tls12_weakness(cipher) == []


@pytest.mark.parametrize(
    "cipher, needle",
    [
        ("AES128-GCM-SHA256", "static RSA"),
        ("DHE-RSA-AES256-GCM-SHA384", "finite-field DHE"),
        ("ECDHE-RSA-AES128-SHA256", "CBC + HMAC-SHA2"),
        ("ECDHE-RSA-AES128-SHA", "CBC + HMAC-SHA1"),
        ("ECDHE-ECDSA-AES256-SHA", "CBC + HMAC-SHA1"),
        ("ECDHE-RSA-DES-CBC3-SHA", "3DES"),
        ("RC4-SHA", "RC4"),
        ("ADH-AES128-SHA", "anonymous"),
        ("ECDHE-ECDSA-AES128-CCM8", "CCM_8"),
        ("ECDHE-ARIA128-GCM-SHA256", "ARIA"),
    ],
)
def test_tls12_weak(cipher, needle):
    reasons = scan.tls12_weakness(cipher)
    assert any(needle in why for why, _ in reasons), reasons


@pytest.mark.parametrize(
    "cipher, rule",
    [
        ("AES128-GCM-SHA256", "static-rsa-kex"),
        ("DHE-RSA-AES256-GCM-SHA384", "tls12-dhe-kex"),
        ("ECDHE-RSA-AES128-SHA", "cbc"),
        ("ECDHE-RSA-DES-CBC3-SHA", "broken-cipher"),
        ("ADH-AES128-SHA", "anon-kex"),
        ("ECDHE-ECDSA-AES128-CCM8", "short-tag"),
        ("ECDHE-ARIA128-GCM-SHA256", "uncommon-cipher"),
    ],
)
def test_tls12_rules(cipher, rule):
    assert rule in [r for _, r in scan.tls12_weakness(cipher)]


def test_tls13_suites():
    assert scan.tls13_weakness("TLS_AES_128_CCM_8_SHA256")
    assert scan.tls13_weakness("TLS_AES_256_GCM_SHA384") is None


@pytest.mark.parametrize(
    "alg, pq",
    [
        ("mlkem768x25519-sha256", True),
        ("sntrup761x25519-sha512@openssh.com", True),
        ("curve25519-sha256", False),
        ("ecdh-sha2-nistp256", False),
    ],
)
def test_ssh_pq_kex(alg, pq):
    assert scan.ssh_is_pq_kex(alg) is pq


def test_ssh_weak_algs():
    rules = lambda a: {r for _, r in scan.ssh_kex_weak(a)}  # noqa: E731
    assert rules("diffie-hellman-group1-sha1") == {"sha1-kex", None}  # None: DH size
    assert rules("diffie-hellman-group14-sha256") == {None}  # 2048-bit < dh_min_bits
    assert rules("diffie-hellman-group16-sha512") == set()
    assert rules("curve25519-sha256") == {"ecc-256"}
    assert rules("ecdh-sha2-nistp256") == {"ecc-256"}
    assert scan.ssh_kex_weak("ecdh-sha2-nistp384") == []
    assert scan.ssh_kex_weak("mlkem768x25519-sha256") == []
    assert scan.ssh_cipher_weak("aes128-cbc")
    assert scan.ssh_cipher_weak("3des-cbc")
    assert scan.ssh_cipher_weak("aes256-gcm@openssh.com") is None
    assert scan.ssh_mac_weak("hmac-sha1-96")
    assert scan.ssh_mac_weak("hmac-md5")
    assert scan.ssh_mac_weak("hmac-sha2-256-etm@openssh.com") is None
    assert scan.ssh_mac_weak("hmac-sha1")
    assert scan.ssh_mac_weak("hmac-sha1-etm@openssh.com")
    assert scan.ssh_mac_weak("umac-64-etm@openssh.com")
    assert scan.ssh_mac_weak("umac-128-etm@openssh.com") is None
    assert scan.ssh_mac_weak("hmac-sha1")[1] == "hmac-sha1"
    assert scan.ssh_mac_weak("umac-64-etm@openssh.com")[1] == "short-tag"
    assert scan.ssh_cipher_weak("aes128-cbc")[1] == "cbc"


def test_parse_ports():
    assert scan.parse_ports("22, 443,8000-8002,0,70000") == [22, 443, 8000, 8001, 8002]


CHAIN_OUTPUT = """\
Certificate chain
 0 s:CN=*.example.com
   i:C=US, O=Example CA, CN=EX2
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256
   v:NotBefore: Nov  3 08:26:50 2026 GMT; NotAfter: Jan 26 08:26:49 2027 GMT
 1 s:C=US, O=Example CA, CN=EX2
   i:C=BE, O=Old Root, CN=Old Root CA
   a:PKEY: RSA, 1024 (bit); sigalg: sha1WithRSAEncryption
   v:NotBefore: Dec 13 09:00:00 2023 GMT; NotAfter: Feb 20 14:00:00 2029 GMT
---
"""


def test_parse_chain():
    chain = scan.parse_chain(CHAIN_OUTPUT)
    assert [c["key"] for c in chain] == ["EC P-256", "RSA-1024"]
    assert chain[0]["not_after"] == "2027-01-26"
    assert scan.cn(chain[1]["subject"]) == "EX2"
    assert [rule for _, rule, _ in scan.cert_weakness(chain[0])] == ["ecc-256"]
    assert scan.cert_weakness(chain[1]) == [
        ("RSA-1024: far too small", None, "RSA-1024"),
        ("signed with sha1WithRSAEncryption", "sha1-signatures", "sha1WithRSAEncryption"),
    ]


@pytest.mark.parametrize("bits, weak", [(1024, True), (2048, True), (3072, False), (4096, False)])
def test_rsa_size(bits, weak):
    assert bool(scan.rsa_size_weakness(bits)) is weak


@pytest.mark.parametrize(
    "alg, weak",
    [
        ("ssh-ed25519", True),
        ("ecdsa-sha2-nistp256", True),
        ("sk-ssh-ed25519@openssh.com", True),
        ("ssh-mldsa44-ed25519", False),
        ("ecdsa-sha2-nistp384", False),
        ("rsa-sha2-512", False),
        ("ssh-rsa", True),
    ],
)
def test_ssh_sig_weak(alg, weak):
    assert bool(scan.ssh_sig_weak(alg)) is weak


@pytest.mark.parametrize(
    "name, pq",
    [("ML-DSA-65", True), ("mldsa44", True), ("SLH-DSA-SHA2-128s", True), ("EC P-256", False)],
)
def test_is_pq_sig(name, pq):
    assert scan.is_pq_sig(name) is pq
