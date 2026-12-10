import base64

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from pqc_utils import domain, scan

ZONE = dns.name.from_text("example.com.")
MLDSA65_OID = bytes.fromhex("608648016503040312")  # 2.16.840.1.101.3.4.3.18


def dnskey(flags, alg, key_bytes):
    text = f"{flags} 3 {alg} {base64.b64encode(key_bytes).decode()}"
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, text)


def ds_for(key, digest=2):
    return dns.dnssec.make_ds(ZONE, key, digest, policy=dns.dnssec.allow_all_policy)


def rsa_key(bits):
    return bytes([3, 1, 0, 1]) + (1 << (bits - 1)).to_bytes(bits // 8, "big")


def pq_key():
    return bytes([len(MLDSA65_OID)]) + MLDSA65_OID + b"\x01" * 64


def data(keys, ds=(), validation="validated", servers=None, nsec3param=None):
    servers = servers or {"ns1": keys}
    return {
        "servers": {
            name: {"keys": ks, "sig_algs": {k.algorithm for k in ks}, "nsec3param": nsec3param}
            for name, ks in servers.items()
        },
        "errors": {},
        "ds": list(ds),
        "validation": validation,
    }


def analyze(d):
    res = scan.Result(service="example.com", protocol="dnssec")
    domain.analyze_zone(res, ZONE, d)
    return res


def test_decode_oid():
    assert domain.decode_oid(MLDSA65_OID) == "2.16.840.1.101.3.4.3.18"
    assert domain.private_oid_algorithm(pq_key()) == "ML-DSA-65"
    tagged = bytes([len(MLDSA65_OID) + 2, 0x06, len(MLDSA65_OID)]) + MLDSA65_OID
    assert domain.private_oid_algorithm(tagged) == "ML-DSA-65"
    assert domain.private_oid_algorithm(b"\x03\x2a\x03\x04") is None


def test_rsa_bits():
    assert domain.rsa_bits(rsa_key(2048)) == 2048
    long_exp = bytes([0, 0, 3, 1, 0, 1]) + (1 << 4095).to_bytes(512, "big")
    assert domain.rsa_bits(long_exp) == 4096


def test_unsigned():
    assert analyze(data([])).verdict == "UNSIGNED"


def test_p384_csk_validates():
    k = dnskey(257, 14, b"\x02" * 96)
    res = analyze(data([k], ds=[ds_for(k)]))
    assert res.verdict == "NOT PQ-ready" and not res.weak
    assert res.details["classical_keys"][0].startswith("CSK ")
    assert "matches a DNSKEY" in res.details["ds"][0]


def test_p256_is_weak_and_labels_ksk_zsk():
    ksk, zsk = dnskey(257, 13, b"\x03" * 64), dnskey(256, 13, b"\x04" * 64)
    res = analyze(data([ksk, zsk], ds=[ds_for(ksk)]))
    assert res.weak and all(w["rule"] == "ecc-256" for w in res.weak_reasons)
    assert {lbl.split()[0] for lbl in res.details["classical_keys"]} == {"KSK", "ZSK"}


def test_small_rsa_and_sha1_ds():
    k = dnskey(257, 8, rsa_key(2048))
    res = analyze(data([k], ds=[ds_for(k, digest=1)]))
    rules = {w["rule"] for w in res.weak_reasons}
    assert "sha1-ds" in rules and None in rules  # None: the rsa_min_bits threshold
    assert res.verdict == "NOT PQ-ready"  # the SHA-1 DS still matches, so not BOGUS
    assert "matches a DNSKEY" in res.details["ds"][0]


def test_ds_mismatch_is_bogus():
    k, other = dnskey(257, 14, b"\x02" * 96), dnskey(257, 14, b"\x09" * 96)
    res = analyze(data([k], ds=[ds_for(other)]))
    assert res.verdict == "BOGUS"
    assert "NO MATCHING DNSKEY" in res.details["ds"][0]


def test_resolver_servfail_is_bogus():
    k = dnskey(257, 14, b"\x02" * 96)
    assert analyze(data([k], ds=[ds_for(k)], validation="bogus")).verdict == "BOGUS"


def test_pq_only_and_mixed():
    pq = dnskey(257, 254, pq_key())
    res = analyze(data([pq], ds=[ds_for(pq)]))
    assert res.verdict == "PQ-hardened"
    assert "ML-DSA-65" in res.details["pq_keys"][0]
    classical = dnskey(256, 14, b"\x02" * 96)
    assert analyze(data([pq, classical], ds=[ds_for(pq)])).verdict == "PQ-ready"


def test_inconsistent_nameservers_and_nsec3_note():
    a, b = dnskey(257, 14, b"\x02" * 96), dnskey(257, 14, b"\x05" * 96)
    nsec3 = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.NSEC3PARAM, "1 0 10 aabbcc")
    res = analyze(data(None, ds=[ds_for(a)], servers={"ns1": [a], "ns2": [a, b]}, nsec3param=nsec3))
    notes = " ".join(res.notes)
    assert "different DNSKEY sets" in notes and "RFC 9276" in notes
    assert "iterations 10" in res.details["denial"]


@pytest.mark.parametrize("rule", ["sha1-ds"])
def test_new_rules_registered(rule):
    assert rule in scan.RULES


def test_cli_domain():
    a = scan.build_parser({"resolver": "192.0.2.53"}).parse_args(["domain", "example.com"])
    assert (a.mode, a.zone, a.resolver) == ("domain", "example.com", "192.0.2.53")


def test_zones_exempt_by_default():
    ap = scan.build_parser()
    assert list(ap.parse_args(["domain", "example.com"]).pq_exempt_services) == ["*"]
    assert ap.parse_args(["domain", "x", "--no-pq-exempt"]).pq_exempt_services == []
    assert ap.parse_args(["host", "x"]).pq_exempt_services == []
    assert ap.parse_args(["local-clients"]).pq_exempt_services == []
    cfg = {"domain": {"pq_exempt_services": ["example.org"]}}
    assert scan.build_parser(cfg).parse_args(["domain", "x"]).pq_exempt_services == ["example.org"]
    # A top-level list replaces the default too, as other settings do.
    top = scan.build_parser({"pq_exempt_services": ["wget"]})
    assert top.parse_args(["domain", "x"]).pq_exempt_services == ["wget"]


def test_exempt_reason_not_repeated():
    k = dnskey(257, 14, b"\x02" * 96)
    res = analyze(data([k], ds=[ds_for(k)]))
    a = scan.build_parser().parse_args(["domain", "example.com"])
    scan.mark_pq_exempt([res], scan.parse_service_list(a.pq_exempt_services))
    assert not any("standardized" in n for n in res.notes)  # in the exceptions list
    assert scan.exceptions(res)[0][1:] == (
        "pq_exempt_services: *",
        "no PQ DNSSEC algorithm is standardized yet",
    )
