"""domain mode: check a zone's DNSSEC.

DNSKEYs are fetched from every authoritative nameserver, so inconsistencies
between them show up. DS records come from the parent, via the resolver, and
are checked against the published keys.

No post-quantum DNSSEC algorithm has an IANA number yet. Experiments use
PRIVATEOID (254), where the key starts with an OID naming the algorithm; keys
with an ML-DSA or SLH-DSA OID count as PQ.
"""

import concurrent.futures as cf

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

from pqc_utils import scan

# algorithm number -> (name, (why, rule) if weak by category)
DNSSEC_ALGORITHMS = {
    1: ("RSAMD5", ("MD5-based signatures", "md5")),
    3: ("DSA", ("DSA", "dsa")),
    5: ("RSASHA1", ("SHA-1 signatures", "sha1-signatures")),
    6: ("DSA-NSEC3-SHA1", ("DSA", "dsa")),
    7: ("RSASHA1-NSEC3-SHA1", ("SHA-1 signatures", "sha1-signatures")),
    8: ("RSASHA256", None),
    10: ("RSASHA512", None),
    12: ("ECC-GOST", ("GOST R 34.10-2001, deprecated (RFC 8624)", "uncommon-cipher")),
    13: ("ECDSAP256SHA256", (scan.ECC256_WHY, "ecc-256")),
    14: ("ECDSAP384SHA384", None),
    15: ("ED25519", (scan.ECC256_WHY, "ecc-256")),
    16: ("ED448", None),
    17: ("SM2SM3", ("SM2/SM3 (uncommon)", "uncommon-cipher")),
    23: ("ECC-GOST12", ("GOST R 34.10-2012 (uncommon)", "uncommon-cipher")),
    253: ("PRIVATEDNS", None),
    254: ("PRIVATEOID", None),
}
RSA_ALGORITHMS = {1, 5, 7, 8, 10}
DS_DIGESTS = {
    1: ("SHA-1", ("SHA-1 DS digest", "sha1-ds")),
    2: ("SHA-256", None),
    3: ("GOST R 34.11-94", ("GOST digest (uncommon)", "uncommon-cipher")),
    4: ("SHA-384", None),
    5: ("GOST R 34.11-2012", ("GOST digest (uncommon)", "uncommon-cipher")),
    6: ("SM3", ("SM3 digest (uncommon)", "uncommon-cipher")),
}
# NIST OIDs under 2.16.840.1.101.3.4.3: .17-.19 ML-DSA, .20-.31 SLH-DSA
PQ_OIDS = {f"2.16.840.1.101.3.4.3.{n}": f"ML-DSA-{p}" for n, p in ((17, 44), (18, 65), (19, 87))}
PQ_OIDS.update({f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)})


def decode_oid(der):
    """Decode the body of a DER OBJECT IDENTIFIER."""
    if not der:
        return ""
    first = der[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    val = 0
    for b in der[1:]:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(val)
            val = 0
    return ".".join(map(str, arcs))


def private_oid_algorithm(key_bytes):
    """For PRIVATEOID keys: the algorithm the leading OID names, or None.

    RFC 4034 section A.1.1: one length byte, then a DER-encoded OID. Some
    implementations include the 0x06 tag, so allow for that too.
    """
    if not key_bytes:
        return None
    n = key_bytes[0]
    oid = key_bytes[1 : 1 + n]
    if oid[:1] == b"\x06" and len(oid) > 2 and oid[1] == len(oid) - 2:
        oid = oid[2:]
    return PQ_OIDS.get(decode_oid(oid))


def rsa_bits(key_bytes):
    """Modulus size of an RFC 3110 RSA public key."""
    if not key_bytes:
        return 0
    if key_bytes[0] == 0:
        elen, off = int.from_bytes(key_bytes[1:3], "big"), 3
    else:
        elen, off = key_bytes[0], 1
    return int.from_bytes(key_bytes[off + elen :], "big").bit_length()


def algorithm_name(alg, key_bytes=None):
    name = DNSSEC_ALGORITHMS.get(alg, (f"ALG{alg}", None))[0]
    if alg == 254 and key_bytes is not None:
        pq = private_oid_algorithm(key_bytes)
        if pq:
            return f"PRIVATEOID ({pq})"
    return name


def is_pq_key(key):
    return key.algorithm == 254 and private_oid_algorithm(key.key) is not None


def key_label(key, csk=False):
    """'KSK 12345 ECDSAP384SHA384'. A SEP key with no separate ZSK is a CSK."""
    role = ("CSK" if csk else "KSK") if key.flags & 0x0001 else "ZSK"
    label = f"{role} {dns.dnssec.key_id(key)} {algorithm_name(key.algorithm, key.key)}"
    return label + (" (revoked)" if key.flags & 0x0080 else "")


# --------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------
def make_resolver(resolver_ip, timeout, checking_disabled=True):
    """A resolver for the zone's data. With checking disabled (CD), a validating
    resolver still answers for a bogus zone, so a broken zone can be inspected."""
    r = dns.resolver.Resolver()
    if resolver_ip:
        r.nameservers = [resolver_ip]
    r.use_edns(0, dns.flags.DO, 1232)
    r.flags = dns.flags.RD | (dns.flags.CD if checking_disabled else 0)
    r.lifetime = timeout
    return r


def validation_status(zone, resolver_ip, timeout):
    """'validated', 'not validated' or 'bogus', as a normal query sees it."""
    r = make_resolver(resolver_ip, timeout, checking_disabled=False)
    try:
        ans = r.resolve(zone, "SOA")
    except dns.resolver.NoNameservers:
        return "bogus"  # SERVFAIL here, but the CD lookups worked
    except dns.exception.DNSException:
        return "not validated"
    return "validated" if ans.response.flags & dns.flags.AD else "not validated"


def nameserver_addresses(resolver, zone):
    """{ns-name: [addresses]} for the zone's NS set."""
    out = {}
    for ns in resolver.resolve(zone, "NS"):
        host = ns.target.to_text()
        addrs = []
        for rtype in ("A", "AAAA"):
            try:
                addrs += [a.to_text() for a in resolver.resolve(ns.target, rtype)]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
                pass
        out[host] = addrs
    return out


def query_authoritative(addr, zone, rdtype, timeout):
    q = dns.message.make_query(zone, rdtype, want_dnssec=True, payload=1232)
    q.flags &= ~dns.flags.RD
    resp, _ = dns.query.udp_with_fallback(q, addr, timeout=timeout)
    if resp.rcode() != dns.rcode.NOERROR:
        raise RuntimeError(dns.rcode.to_text(resp.rcode()))
    return resp


def _rrsets(resp, zone, rdtype):
    keys, sig_algs = [], set()
    for rrset in resp.answer:
        if rrset.name != zone:
            continue
        if rrset.rdtype == rdtype:
            keys = list(rrset)
        elif rrset.rdtype == dns.rdatatype.RRSIG:
            sig_algs |= {r.algorithm for r in rrset if r.type_covered == rdtype}
    return keys, sig_algs


def fetch_from_nameserver(addr, zone, timeout):
    """DNSKEYs and RRSIG algorithms as one authoritative server serves them."""
    out = {"keys": [], "sig_algs": set(), "nsec3param": None}
    resp = query_authoritative(addr, zone, dns.rdatatype.DNSKEY, timeout)
    out["keys"], dnskey_sigs = _rrsets(resp, zone, dns.rdatatype.DNSKEY)
    resp = query_authoritative(addr, zone, dns.rdatatype.SOA, timeout)
    _, soa_sigs = _rrsets(resp, zone, dns.rdatatype.SOA)
    out["sig_algs"] = dnskey_sigs | soa_sigs
    resp = query_authoritative(addr, zone, dns.rdatatype.NSEC3PARAM, timeout)
    params, _ = _rrsets(resp, zone, dns.rdatatype.NSEC3PARAM)
    out["nsec3param"] = params[0] if params else None
    return out


def fetch_zone(zone, resolver, timeout, resolver_ip=None):
    """Everything analyze_zone needs, from the resolver and the zone's servers."""
    data = {"servers": {}, "errors": {}, "ds": []}
    try:
        data["ds"] = list(resolver.resolve(zone, "DS"))
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        pass
    data["validation"] = validation_status(zone, resolver_ip, timeout)

    targets = [
        (f"{host} ({addr})", addr)
        for host, addrs in nameserver_addresses(resolver, zone).items()
        for addr in addrs
    ]
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {
            ex.submit(fetch_from_nameserver, addr, zone, timeout): label for label, addr in targets
        }
        for fut in cf.as_completed(futs):
            label = futs[fut]
            try:
                data["servers"][label] = fut.result()
            except Exception as e:  # noqa: BLE001 - one server must not stop the check
                data["errors"][label] = f"{type(e).__name__}: {e}"
    return data


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------
def analyze_zone(res, zone, data):
    d = res.details
    servers = data["servers"]
    d["nameservers"] = sorted(servers) + [f"{s}: {e}" for s, e in sorted(data["errors"].items())]
    if not servers:
        res.verdict, res.error = "ERROR", "no authoritative nameserver answered"
        return

    # Keys: the union, plus a note if the servers disagree.
    keysets = {s: frozenset(k.to_text() for k in v["keys"]) for s, v in servers.items()}
    if len(set(keysets.values())) > 1:
        res.notes.append("nameservers serve different DNSKEY sets (rollover in progress?)")
    keys = {}
    for v in servers.values():
        for k in v["keys"]:
            keys[k.to_text()] = k
    keys = list(keys.values())
    sig_algs = set().union(*(v["sig_algs"] for v in servers.values()))

    csk = not any(not k.flags & 0x0001 for k in keys)  # no ZSKs: SEP keys sign everything
    d["pq_keys"] = [key_label(k, csk) for k in keys if is_pq_key(k)]
    d["classical_keys"] = [key_label(k, csk) for k in keys if not is_pq_key(k)]
    d["signature_algorithms"] = sorted(algorithm_name(a) for a in sig_algs)

    # DS: digest type, and does it match a published KSK?
    ds_rows, ds_ok = [], False
    for ds in data["ds"]:
        digest_name, weak = DS_DIGESTS.get(ds.digest_type, (f"digest {ds.digest_type}", None))
        match = None
        for k in keys:
            if dns.dnssec.key_id(k) == ds.key_tag and k.algorithm == ds.algorithm:
                try:
                    # validating=True: we're checking an existing DS, which RFC 8624
                    # still allows for SHA-1 even though new SHA-1 DSes aren't.
                    if dns.dnssec.make_ds(zone, k, ds.digest_type, validating=True) == ds:
                        match = k
                except (dns.dnssec.UnsupportedAlgorithm, dns.exception.DeniedByPolicy, ValueError):
                    pass
        ds_ok |= match is not None
        status = "matches a DNSKEY" if match else "NO MATCHING DNSKEY"
        ds_rows.append(f"{ds.key_tag} {algorithm_name(ds.algorithm)} {digest_name}: {status}")
        if weak:
            res.add_weak(f"DS {ds.key_tag} {digest_name}", weak[0], weak[1], digest_name)
    d["ds"] = ds_rows

    nsec3 = next((v["nsec3param"] for v in servers.values() if v["nsec3param"]), None)
    if nsec3 is None:
        d["denial"] = "NSEC"
    else:
        salt = nsec3.salt.hex() if nsec3.salt else "none"
        d["denial"] = f"NSEC3 (iterations {nsec3.iterations}, salt {salt})"
        if nsec3.iterations or nsec3.salt:
            res.notes.append("NSEC3 iterations/salt: RFC 9276 recommends 0 iterations and no salt")
    d["validated"] = {
        "validated": "yes (AD set)",
        "not validated": "no AD flag (unsigned, or the resolver doesn't validate)",
        "bogus": "BOGUS: the resolver answers SERVFAIL",
    }[data.get("validation", "not validated")]

    # Weak crypto, per key and per signature algorithm.
    for k in keys:
        name = algorithm_name(k.algorithm, k.key)
        cat = DNSSEC_ALGORITHMS.get(k.algorithm, (None, None))[1]
        if cat:
            res.add_weak(key_label(k, csk), cat[0], cat[1], name)
        if k.algorithm in RSA_ALGORITHMS:
            w = scan.rsa_size_weakness(rsa_bits(k.key))
            if w:
                res.add_weak(key_label(k, csk), w, alg=f"RSA-{rsa_bits(k.key)}")

    # Verdicts
    if not keys:
        res.verdict = "UNSIGNED"
        if data["ds"]:
            res.verdict = "BOGUS"
            res.notes.append("the parent has DS records but the zone has no DNSKEYs")
        return
    if data["ds"] and not ds_ok:
        res.verdict = "BOGUS"
        res.notes.append("no DS record matches a published DNSKEY; validators will reject the zone")
        return
    if data.get("validation") == "bogus":
        res.verdict = "BOGUS"
        res.notes.append(
            "the resolver rejects the zone (SERVFAIL) but answers with checking disabled: "
            "bad or expired signatures?"
        )
        return
    if not data["ds"]:
        res.notes.append("no DS at the parent, so validators treat the zone as unsigned")
    pq = [k for k in keys if is_pq_key(k)]
    if not pq:
        res.verdict = "NOT PQ-ready"
        res.notes.append("no PQ DNSSEC algorithm is standardized yet")
    elif len(pq) < len(keys):
        res.verdict = "PQ-ready"
        res.notes.append("fallbacks: classical keys also published")
    else:
        res.verdict = "PQ-hardened"


def _domain_rows(r):
    d = r.details
    return [
        ("nameservers", d.get("nameservers")),
        ("PQ keys", d.get("pq_keys")),
        ("classical keys", d.get("classical_keys")),
        ("signature algs", d.get("signature_algorithms")),
        ("DS", d.get("ds")),
        ("denial", d.get("denial")),
        ("validated", d.get("validated")),
    ]


scan.DETAIL_HOOKS["dnssec"] = _domain_rows


def _algorithms(r):
    labels = r.details.get("pq_keys", []) + r.details.get("classical_keys", [])
    algs = {a.split(" ", 2)[2].removesuffix(" (revoked)") for a in labels}
    return ", ".join(sorted(algs)) or "-"


DOMAIN_VIEW = scan.View(
    columns=[
        ("Zone", lambda r: r.service, "cyan", "left"),
        ("Algorithms", _algorithms, "dim", "left"),
    ],
    label=lambda r: r.service,
)


def cmd_domain(args):
    o = scan.Output(args)
    resolver = make_resolver(args.resolver, args.timeout)
    try:
        name = dns.name.from_text(args.zone)
        zone = dns.resolver.zone_for_name(name, resolver=resolver)
    except dns.exception.DNSException as e:
        raise SystemExit(f"error: cannot find the zone for {args.zone}: {e}") from e
    if zone != name:
        o.note(f"{args.zone} isn't a zone apex; checking its zone, {zone.to_text()}")
    res = scan.Result(service=zone.to_text(omit_final_dot=True), protocol="dnssec")
    with o.status(f"Checking DNSSEC for {res.service}..."):
        try:
            analyze_zone(res, zone, fetch_zone(zone, resolver, args.timeout, args.resolver))
        except dns.exception.DNSException as e:
            res.verdict, res.error = "ERROR", f"{type(e).__name__}: {e}"
    title = f"{res.service} DNSSEC" + (f" (resolver {args.resolver})" if args.resolver else "")
    o.emit(title, [res], {"mode": "domain", "zone": res.service}, DOMAIN_VIEW)
