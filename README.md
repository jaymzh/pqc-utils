# pqc-utils

[![Lint](https://github.com/jaymzh/pqc-utils/actions/workflows/lint.yml/badge.svg)](https://github.com/jaymzh/pqc-utils/actions/workflows/lint.yml)
[![Unit Tests](https://github.com/jaymzh/pqc-utils/actions/workflows/unit.yml/badge.svg)](https://github.com/jaymzh/pqc-utils/actions/workflows/unit.yml)
[![CodeQL](https://github.com/jaymzh/pqc-utils/actions/workflows/codeql.yml/badge.svg)](https://github.com/jaymzh/pqc-utils/actions/workflows/codeql.yml)

Tools for checking how ready your systems are for post-quantum cryptography.

`pqc-scan` checks servers, the clients on your machine, and DNSSEC zones. For
each one it reports whether it uses post-quantum (PQ) key exchange and
signatures, and whether it still accepts weak cryptography:

| Mode | Checks |
| --- | --- |
| `pqc-scan host <host>` | the TLS and SSH services on a host |
| `pqc-scan local-clients` | this machine's TLS and SSH clients, as configured |
| `pqc-scan domain <zone>` | a zone's DNSSEC |
| `pqc-scan rules` | lists the weak-crypto rules and the current settings |
| `pqc-scan version` | prints the version |
| `pqc-scan help` | shows the help, same as `--help` |

## Overview

```sh
pip install .

pqc-scan host mail.example.com
pqc-scan host 192.0.2.10 -p 22,443 -v
pqc-scan local-clients
pqc-scan domain example.com
```

`-v` adds details for each result: algorithms offered, certificate chains, and
why each weak item was flagged. `--json` gives machine-readable output.

A `host` scan looks like this:

![host scan](images/host-scan.png)

And with `-v`, this is examples of details for SSH and HTTPS:

![ssh details](images/ssh-detail.png)
![https details](images/https-detail.png)

And a `local-clients` scan:

![local client scan](images/client-scan.png)

And a `domain` scan, with detail:

![domain scan](images/domain-scan-with-detail.png)

## Verdicts

* **PQ-hardened:** PQ only, no classical fallbacks. For TLS: TLS 1.3 with PQ
  key exchange only. For SSH: PQ key exchange, host keys and user keys only.
* **PQ-ready:** PQ supported, but classical fallbacks are accepted. For SSH,
  PQ key exchange, a PQ host key and PQ user keys must all be supported.
* **NOT PQ-ready:** no PQ, or none that would be used in practice.

Any verdict can carry **weak crypto allowed!** when something weak (see below)
is accepted, offered or published. Where the order of preference is known, it's
more specific:

* **weak crypto preferred!** (red): something weak is chosen over something
  better, so a peer that supports both may get the weak one.
* **weak crypto allowed (last resort)** (yellow): everything weak is only used
  when nothing better is available.

Order is known for clients' lists, for TLS versions, and for TLS servers that
choose for themselves (see [Server preference](#server-preference)). It isn't
for SSH servers, whose clients decide, or for certificates.

Some results get a different status instead:

* **CLOSED** / **FILTERED:** a port you asked for couldn't be reached.
* **NO TLS** / **NO CRYPTO:** a service that should support TLS doesn't, or a
  plaintext service (shown only with `--include-plaintext-ports`).
* **UNSIGNED** / **BOGUS:** a zone without DNSSEC, or with DNSSEC that
  validators reject.
* **ERROR:** the check itself failed.

## Weak crypto

The default policy is based on Filippo Valsorda's
[What to Make of the NSA Advisory](https://words.filippo.io/nsa-advisory/).
These are flagged by default. Each category has a rule ID, which you can allow
(see [Customizing](#customizing)); `pqc-scan rules` lists them all.

* **256-bit elliptic curves:** P-256, X25519 and Ed25519, in key exchange,
  certificates, SSH keys and DNSSEC. ML-KEM hybrids such as `X25519MLKEM768`
  are fine, since ML-KEM carries their security.
* **Legacy TLS:** anything but ECDHE with an AEAD cipher. That covers CBC
  suites, static-RSA and DHE key exchange, RC4, 3DES, and short-tag modes like
  CCM_8.
* **Legacy SSH:** SHA-1 key exchange, `ssh-rsa` and DSA signatures, CBC
  ciphers, HMAC-SHA1, MD5, truncated MACs, and servers open to Terrapin.
* **SHA-1 and MD5** signatures and digests anywhere, including SHA-1 DNSSEC DS
  records.
* **Below the thresholds:** TLS older than 1.2, RSA keys under 3072 bits, and
  finite-field DH groups under 3072 bits.

## pqc-scan host

`pqc-scan host` scans the well-known ports on a host, or the ones you give with
`-p`, and checks each service it finds:

* **TLS,** direct or via STARTTLS: HTTPS, SMTP, IMAP, POP3, LDAP, FTP, XMPP,
  Sieve, MySQL, Postgres and others. The key exchange groups, versions and
  cipher suites the server accepts, and its certificates.
* **SSH:** key exchange, host keys, accepted user-key algorithms, ciphers and
  MACs. Pass `--ssh-auth-methods` to also report whether the server is
  `key-only` or allows `password` / `keyboard-interactive` authentication.

Services on unknown ports are identified from what the server sends first.
Ports expected to be plaintext, like 80, are skipped unless you pass
`--include-plaintext-ports`. A port named with `-p` that doesn't answer is
reported as CLOSED or FILTERED.

```sh
pqc-scan host 192.0.2.10                  # well-known ports
pqc-scan host 192.0.2.10 -p 22,443,8000-8100 --sni www.example.com
pqc-scan host 192.0.2.10 --all-ports --json
```

### Certificates

A TLS 1.3 server can hold both a PQ (ML-DSA) certificate and a classical one,
so the scanner asks for each. With `-v` it shows each chain.

By default, a strong classical certificate chain doesn't stop a service from
being PQ-hardened, but a weak one does. With `--strict-tls-certs`, PQ-hardened
also requires a PQ certificate with PQ keys and signatures all the way up the
chain, and no classical certificate offered alongside it.

### Server preference

For TLS 1.3 groups and suites and TLS 1.2 ECDHE groups, the scanner works out
the server's order of preference by offering what's left in order and then
reversed, removing each pick in turn. With `-v` these lists are shown in that
order: `a > b` means the server picks `a` over `b`, and `[a | b]` that it takes
whichever the client lists first, as with OpenSSL's `a/b:c` group tiers. TLS
1.3 groups are offered with key shares (up to four, OpenSSL's limit), so the
server isn't steered by which group saves a round trip.

Each weak item is ranked by that order: **preferred** if the server picks it
over something better, a **last resort** if everything better wins over it,
and unranked if the client decides between it and something better. TLS 1.2
ciphers, of which there can be dozens, are tested more cheaply: offered weak
ones first, then better ones first.

`-v` sums this up for each list as `server choice`: **avoids weak**,
**prefers weak**, **client's choice** or **nothing better**.

### Limitations

* TCP only (no QUIC or DTLS).
* Only weak ciphers the local OpenSSL can still offer are detected. Modern
  builds leave out RC4, 3DES and export ciphers; `-v` says which are missing.
* A TLS service takes about 30–90 handshakes, which rate limiters may notice.
* Reading the user-key algorithms sshd accepts shows up as a failed login in
  the server's logs. `--no-ssh-auth-probe` skips it.

## pqc-scan local-clients

`pqc-scan local-clients` checks the TLS and SSH clients on this machine:

* **TLS clients** (`openssl`, `curl`, `wget`, `gnutls-cli`, Python's `ssl`)
  are checked by what they actually send. Each connects to a throwaway listener
  on 127.0.0.1, which records its ClientHello and hangs up, so every layer of
  configuration is reflected.
* **The OpenSSH client** is checked with `ssh -G`, which prints its effective
  algorithm lists.

For clients, order matters. A PQ group sent without a key share usually loses
to a classical one, and an SSH client that lists a classical key exchange first
negotiates it with any server that supports both. Either makes a client NOT
PQ-ready.

Order also decides whether weak crypto counts as preferred or as a last resort
(see [Verdicts](#verdicts)). With `-v`, each TLS client's groups, ciphers and
signature algorithms are shown in order, as `a > b`. TLS groups sent with a key
share count as ahead of those without. SSH CA signature algorithms are only
accepted, not negotiated, so weak ones there are always just **weak crypto
allowed!**

By default only the system-wide configuration is checked: clients run with a
scratch `$HOME`, without `$OPENSSL_CONF` and similar overrides, and `ssh` reads
only `/etc/ssh/ssh_config`. `--user-config` checks your own setup instead.

```sh
pqc-scan local-clients -v --clients ssh,curl
pqc-scan local-clients --user-config
```

## pqc-scan domain

`pqc-scan domain` checks a zone's DNSSEC:

* **Keys:** the DNSKEYs served by every authoritative nameserver, with a note
  if the servers disagree.
* **Chain of trust:** the DS records at the parent, and whether each one
  matches a published key.
* **Signatures and denial of existence:** the RRSIG algorithms, and NSEC or
  NSEC3, with a note when NSEC3 settings go against RFC 9276.
* **Validation:** whether your resolver (or `--resolver`) validates the zone.

Queries are sent with checking disabled, so even a BOGUS zone is reported in
full.

No PQ DNSSEC algorithm is standardized yet. Keys using the private algorithm
254 with an ML-DSA or SLH-DSA OID count as PQ. Every other signed zone is NOT
PQ-ready, so zones are [PQ-exempt](#pq-exemptions) by default and show as
**NOT PQ-ready (allowed)**. Weak crypto is still flagged, as are unsigned and
bogus zones.

```sh
pqc-scan domain example.com -v --resolver 9.9.9.9
```

## CNSA 2.0

`--cnsa2`, in `host` and `local-clients` modes, also checks against NSA's CNSA
2.0 suite. A service passes only if everything it accepts is CNSA 2.0, since a
client could otherwise negotiate something weaker.

* **TLS:** TLS 1.3 only; ML-KEM-1024, pure or hybrid with P-384;
  `TLS_AES_256_GCM_SHA384` only; ML-DSA-87 throughout the certificate chain.
* **SSH:** `mlkem1024nistp384-sha384` key exchange, AES-256-GCM, and ML-DSA-87
  host and user keys.

The result shows as a CNSA 2.0 column, and `-v` lists each gap.

## JSON output

`--json` prints the results as JSON instead of a table, for feeding into
monitoring or other tools. The output has a `results` list with one object per
service, client or zone. Each object includes:

* `verdict`, and `weak`, which is true when weak crypto counts against it
* `weak_reasons`: each weak item, its rule, and whether config allowed it, and
  why. Where order is known, `order` is `preferred` (with the better item it
  wins over in `preferred_over`), `last-resort`, or `only` when nothing better
  is accepted; otherwise it's null
* `pq_exempt` and `opportunistic`, with the entry that matched and its reason
* for TLS services, `details.server_choice`: for each list, `avoids`,
  `prefers`, `client` or `only` (nothing better accepted); and the server's
  preference as tiers in `tls13_group_order`, `tls13_suite_order` and
  `tls12_group_order`, e.g. `[["X25519MLKEM768"], ["x25519", "secp256r1"]]`
* `details`, `notes`, `error`, `cnsa2` and `ssh_auth` (when `--ssh-auth-methods`
  is set; `details.auth_methods` also lists the advertised SSH auth methods
  whenever `--ssh-auth-probe` runs)

Exceptions never change `verdict`: an exempt zone is still `NOT PQ-ready`, with
`"pq_exempt": true`.

## Customizing

Settings can go in the [config file](#configuration) or on the command line.
A command-line flag replaces the config file's value.

### Weak-crypto policy

* **Thresholds:** `tls_min_version` (default `1.2`), `rsa_min_bits` (`3072`)
  and `dh_min_bits` (`3072`). Anything at or above a threshold isn't flagged.
* **Rules:** `weak_crypto_allow_rules` allows whole categories, such as
  `ecc-256` or `cbc`.
* **Algorithms:** `weak_crypto_allow_algorithms` allows exact names, such as
  `hmac-sha1-etm@openssh.com` or `ECDHE-RSA-AES128-SHA`.

```toml
[pqc-scan]
rsa_min_bits = 2048
weak_crypto_allow_rules = ["ecc-256"]
```

The flags are `--tls-min-version`, `--rsa-min-bits`, `--dh-min-bits`,
`--allow-rules` and `--allow-algorithms`. An unknown rule ID is an error, and an
unrecognized algorithm name gets a warning.

### PQ exemptions

For things that can't be PQ-ready yet, `pq_exempt_services` (or `--pq-exempt`)
turns NOT PQ-ready into **NOT PQ-ready (allowed)**. It's shown in yellow, unless
weak crypto is also allowed. JSON still reports the verdict as `NOT PQ-ready`,
with `"pq_exempt": true`.

```toml
[pqc-scan.local-clients]
pq_exempt_services = ["wget", "gnutls*"]
```

It's empty by default, except in `domain` mode, where it's `*`. Setting it
replaces the default, and `--no-pq-exempt` clears it.

### Opportunistic services

Some services should accept weak crypto and classical fallbacks, because
refusing them means plaintext instead. MX-to-MX SMTP on port 25 is the usual
example (RFC 7435). For these, "weak crypto allowed" is marked as expected
rather than flagged. `opportunistic_services` (or `--opportunistic`) applies
in `host` mode; it defaults to `[25]`, and `--no-opportunistic` clears it.

### Entries and reasons

`pq_exempt_services` and `opportunistic_services` take ports, or names as
shown in the results (services, clients or zones). Names can use shell-style
wildcards: `*.example.com` matches subzones, but not `example.com` itself.

Any of these lists can instead be a table that gives a reason for each entry:

```toml
[pqc-scan.local-clients.pq_exempt_services]
wget = "built against GnuTLS, which has no ML-KEM yet"

[pqc-scan.weak_crypto_allow_rules]
ecc-256 = "load balancer can't do P-384 yet; NET-123"
```

With `-v`, each result lists what was excused, which entry matched, and the
reason. Allowed weak items are still listed, dimmed. If both a port or exact
name and a wildcard match, the exact match's reason is used.

## Configuration

`pqc-scan` reads `/etc/pqc-utils/config.toml` and then
`~/.config/pqc-utils/config.toml`, with later files taking precedence. You can
also give a file with `--config`. On/off settings have `--no-…` flags to
override the config.

Settings in `[pqc-scan]` apply to every mode that uses them. A mode's own
table (`[pqc-scan.host]`, `[pqc-scan.local-clients]` or `[pqc-scan.domain]`)
holds that mode's settings, and can override shared ones for that mode only.

```toml
[pqc-scan]
weak_crypto_allow_rules = ["cbc"]

[pqc-scan.host]
strict_tls_certs = true
ports = "22,443,993"

[pqc-scan.domain]
rsa_min_bits = 2048
```

[`pqc-utils.toml.example`](pqc-utils.toml.example) lists every setting.

## Requirements

* Python 3.11+
* OpenSSL 3.5 or newer, for ML-KEM and ML-DSA (on `$PATH`, or `--openssl`)
* The OpenSSH client (`ssh`, `ssh-keyscan`), for SSH checks
* [`dnspython`](https://www.dnspython.org/), and optionally
  [`rich`](https://github.com/Textualize/rich) for table output (without it, or
  with `--plain`, results print as plain-text lines)

## Development

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
pip install --no-deps --no-build-isolation -e .
ruff check . && ruff format --check . && pytest
```

Dependencies are pinned with hashes. Edit `requirements.in` or
`requirements-dev.in`, then regenerate:

```sh
pip-compile --generate-hashes --strip-extras -o requirements.txt requirements.in
pip-compile --generate-hashes --strip-extras --allow-unsafe \
    -o requirements-dev.txt requirements-dev.in
```

Pull requests need a DCO sign-off on every commit (`git commit -s`).
