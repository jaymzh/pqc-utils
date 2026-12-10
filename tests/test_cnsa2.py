from pqc_utils import scan


def chain(*certs):
    return [
        {"subject": f"CN={s}", "issuer": f"CN={i}", "key": k, "sigalg": sig, "not_after": ""}
        for s, i, k, sig in certs
    ]


MLDSA87_CHAIN = chain(
    ("leaf", "ca", "ML-DSA-87", "ML-DSA-87"),
    ("ca", "root", "ML-DSA-87", "ML-DSA-87"),
)

GOOD_TLS = {
    "versions": ["TLSv1.3"],
    "pq_groups": ["SecP384r1MLKEM1024", "MLKEM1024"],
    "classical_groups_tls13": [],
    "tls13_suites": ["TLS_AES_256_GCM_SHA384"],
    "pq_cert": MLDSA87_CHAIN,
    "classical_cert": None,
}


def test_tls_compliant():
    assert scan.cnsa2_tls_gaps(GOOD_TLS) == []


def test_tls_typical_server():
    d = {
        "versions": ["TLSv1.3", "TLSv1.2"],
        "pq_groups": ["X25519MLKEM768"],
        "classical_groups_tls13": ["x25519", "secp384r1"],
        "tls13_suites": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
        "tls12_ciphers": ["ECDHE-RSA-AES256-GCM-SHA384"],
        "pq_cert": None,
        "classical_cert": chain(("leaf", "ca", "RSA-4096", "sha256WithRSAEncryption")),
    }
    gaps = " | ".join(scan.cnsa2_tls_gaps(d))
    for needle in (
        "TLS 1.3 only",
        "no ML-KEM-1024",
        "X25519MLKEM768",
        "TLS_AES_128_GCM_SHA256",
        "TLS 1.2 ciphers",
        "classical certificate offered",
        "no ML-DSA-87 certificate",
    ):
        assert needle in gaps, needle


def test_tls_mldsa65_chain_fails():
    d = dict(GOOD_TLS, pq_cert=chain(("leaf", "ca", "ML-DSA-65", "ML-DSA-87")))
    assert any("not all ML-DSA-87" in g for g in scan.cnsa2_tls_gaps(d))


def test_tls_mldsa87_leaf_signed_by_p384_ca_fails():
    d = dict(GOOD_TLS, pq_cert=chain(("leaf", "ca", "ML-DSA-87", "ecdsa-with-SHA384")))
    assert any("not all ML-DSA-87" in g for g in scan.cnsa2_tls_gaps(d))


GOOD_SSH = {
    "kex": ["mlkem1024nistp384-sha384"],
    "hostkey": ["ssh-mldsa87"],
    "user_auth_algs": ["ssh-mldsa87"],
    "ciphers": ["aes256-gcm@openssh.com"],
}


def test_ssh_compliant():
    assert scan.cnsa2_ssh_gaps(GOOD_SSH) == []


def test_ssh_mldsa87_p384_hybrid_compliant():
    d = dict(GOOD_SSH, hostkey=["ssh-mldsa87-p384"], user_auth_algs=["ssh-mldsa87-p384"])
    assert scan.cnsa2_ssh_gaps(d) == []


def test_ssh_hybrid_ed25519_hostkey_fails():
    d = dict(GOOD_SSH, hostkey=["ssh-mldsa44-ed25519"], user_auth_algs=None)
    gaps = " | ".join(scan.cnsa2_ssh_gaps(d))
    assert "no ML-DSA-87 host key" in gaps
    assert "could not verify" in gaps


def test_ssh_extra_kex_and_cipher_fail():
    d = dict(
        GOOD_SSH,
        kex=["mlkem1024nistp384-sha384", "mlkem768x25519-sha256"],
        ciphers=["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"],
    )
    gaps = " | ".join(scan.cnsa2_ssh_gaps(d))
    assert "mlkem768x25519-sha256" in gaps and "chacha20-poly1305" in gaps


def test_check_cnsa2_skips_non_crypto():
    r = scan.Result(port=80, service="http", verdict="NO CRYPTO")
    scan.check_cnsa2(r)
    assert r.cnsa2 is None
