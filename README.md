# pqc-utils

Utilities for checking how ready your services are for post-quantum cryptography.

## pqc-scan

`pqc-scan` connects to the TCP services on a host and reports, for each one,
whether its key exchange is post-quantum safe:

* **PQ-hardened:** PQ only. For TLS: TLS 1.3 with PQ key exchange only. For
  SSH: PQ kex, host keys and user keys only.
* **PQ-ready:** PQ key exchange supported, but classical fallbacks accepted.
* **NOT PQ-ready:** no PQ key exchange.

The scan also flags **weak crypto allowed!** when a service accepts anything
Filippo Valsorda considers weak:

* **Legacy TLS:** anything but ECDHE with an AEAD (AES-GCM, ChaCha20-Poly1305,
  AES-CCM). That covers every CBC suite whatever its MAC, static-RSA and DHE key
  exchange, 3DES, RC4, CCM_8, and TLS 1.0/1.1.
* **Legacy SSH:** SHA-1 kex, `ssh-rsa`/`ssh-dss` signatures, CBC-mode ciphers,
  HMAC-SHA1, MD5, and truncated or 64-bit MACs.
* **256-bit elliptic curves:** P-256, X25519 and Ed25519 are treated as broken,
  following [his reading of the December 2026 NSA advisory](https://words.filippo.io/nsa-advisory/).
  This covers TLS groups, TLS 1.2 ECDHE, certificate keys, SSH kex, and SSH host
  and user keys. ML-KEM hybrids such as `X25519MLKEM768` and
  `mlkem768x25519-sha256` are fine, because ML-KEM carries their security.
* **Small keys:** RSA below 3072 bits in certificates or SSH host keys, and
  finite-field DH groups below 3072 bits (`ffdhe2048`, SSH `group14`).
* **Terrapin:** SSH servers open to it are flagged.

AES-128 isn't flagged: Grover's algorithm doesn't make it practically
attackable.

### CNSA 2.0

`--cnsa2` also checks each service against NSA's CNSA 2.0 suite. A service
passes only if everything it accepts is CNSA 2.0, since a client could
otherwise negotiate something weaker.

* **TLS:** TLS 1.3 only. ML-KEM-1024 key exchange, pure or hybrid with P-384
  (`MLKEM1024`, `SecP384r1MLKEM1024`). `TLS_AES_256_GCM_SHA384` only. ML-DSA-87
  keys and signatures throughout the certificate chain.
* **SSH:** `mlkem1024nistp384-sha384` kex only, AES-256-GCM only, and ML-DSA-87
  host keys and accepted user keys.

The result shows as a CNSA 2.0 column; `-v` lists each gap.

### Certificates

In TLS 1.3 the scanner asks separately for a PQ-signed (ML-DSA) and a
classically-signed certificate, since a server can hold both. With `-v` it
shows each chain.

By default a strong classical chain doesn't stop a service from being
PQ-hardened, but a weak one does. With `--strict-tls-certs`, PQ-hardened
requires a PQ certificate with PQ keys and signatures all the way up the chain,
and no classical certificate offered alongside it. That's the same rule SSH
host keys get.

Supported services:

* **Direct TLS:** HTTPS, IMAPS, POP3S, SMTPS, LDAPS, DNS-over-TLS, FTPS,
  and others.
* **STARTTLS:** SMTP and submission, IMAP, POP3, FTP, MySQL, Postgres, LDAP,
  XMPP and Sieve.
* **SSH:** kex, host-key, cipher and MAC algorithms.

Services on ports it doesn't know are identified from what the server sends
first.

### Requirements

* Python 3.11+
* OpenSSH client tools (`ssh`, `ssh-keyscan`), for SSH user-key and RSA
  host-key checks
* OpenSSL **3.5 or newer** on `$PATH` (or `--openssl /path/to/openssl`), for
  the ML-KEM groups
* [`rich`](https://github.com/Textualize/rich) for table output (optional;
  without it the output is plain text)

### Usage

The first argument is the mode: `host` scans the TCP services on a hostname or
IP address, `local-clients` checks this machine's clients, `domain` checks a
zone's DNSSEC (see below), and `rules` lists the weak-crypto rules and
thresholds.

```sh
pip install .            # or: pip install -r requirements.txt && ./bin/pqc-scan ...

pqc-scan host 192.0.2.10                  # well-known ports
pqc-scan host mail.example.com -v         # details and the reason for each weak item
pqc-scan host 192.0.2.10 -p 22,443,8000-8100 --sni www.example.com
pqc-scan host 192.0.2.10 --all-ports --json
pqc-scan host 192.0.2.10 --port 443 --strict-tls-certs
pqc-scan host 192.0.2.10 --cnsa2 -v
```

Ports expected to be plaintext, like 80, are skipped. Services found to be
plaintext are left out of the report. Use `--include-plaintext-ports` to
include both.

### Exceptions

Several settings excuse things the scanner would otherwise flag: PQ exemptions,
opportunistic services, and allowed weak crypto, all described below. With
`-v`, each service's details show what was excused, which setting and entry
matched, and the reason, if one was given. Allowed weak crypto appears, dimmed,
in the service's weak-crypto list, with the rule or algorithm that allowed it
and the reason.

### PQ exemptions

Some things can't be PQ-ready yet, such as a DNSSEC zone or a client whose TLS
library has no ML-KEM. List them in `pq_exempt_services`, or with
`--pq-exempt`, and a NOT PQ-ready verdict shows as **NOT PQ-ready (allowed)**,
in yellow unless the service also allows weak crypto. Entries are ports or
names (of services, clients or zones), and names can use shell-style
wildcards. It's usually set per mode (see [Configuration](#configuration)).
For example:

```toml
[pqc-scan.local-clients]
pq_exempt_services = ["wget", "gnutls*"]
```

To record why something is exempt, use a table mapping each entry to a reason
instead of a list. Reasons show up in `-v` output and in JSON
(`pq_exempt_reason`). An exact name or port takes precedence over a glob:

```toml
[pqc-scan.local-clients.pq_exempt_services]
wget = "Debian's wget uses GnuTLS, which has no ML-KEM yet"
"gnutls*" = "waiting on GnuTLS 3.9"
```

A glob like `*.example.com` matches subzones but not `example.com` itself.

It's empty by default, except in `domain` mode, where it's `*`, with the
reason that no PQ DNSSEC algorithm is standardized yet, so no signed zone can
be PQ-ready. Setting the list replaces that default, and `--no-pq-exempt`
clears it, along with any list from the config file.

The verdict itself doesn't change. JSON output reports `NOT PQ-ready`, with
`"pq_exempt": true` beside it.

### Customizing weak crypto

Three kinds of setting change what counts as weak, either in the config file
or on the command line:

* **Thresholds**, for anything ordered: `tls_min_version` (default `1.2`),
  `rsa_min_bits` (`3072`) and `dh_min_bits` (`3072`). Anything at or above the
  threshold isn't flagged.
* **Rules**, for whole categories: `weak_crypto_allow_rules`, e.g. `ecc-256` or
  `cbc`. `pqc-scan rules` lists them all, with the current settings.
* **Algorithms**, for one exact item: `weak_crypto_allow_algorithms`, e.g.
  `hmac-sha1-etm@openssh.com` or `ECDHE-RSA-AES128-SHA`.

```toml
[pqc-scan]
tls_min_version = "1.1"     # TLS 1.1 is fine, TLS 1.0 still flagged
rsa_min_bits = 2048         # RSA-2048 is fine, RSA-1024 still flagged
weak_crypto_allow_rules = ["ecc-256"]
weak_crypto_allow_algorithms = ["hmac-sha1-etm@openssh.com"]
```

Like `pq_exempt_services`, either allow list can be a table of reasons instead
of a list. Reasons show up in `-v` output, in JSON (`allowed_reason`) and in
`pqc-scan rules`:

```toml
[pqc-scan.weak_crypto_allow_rules]
ecc-256 = "load balancer can't do P-384 yet; NET-123"

[pqc-scan.weak_crypto_allow_algorithms]
"hmac-sha1-etm@openssh.com" = "old switch, replaced in Q3"
```

The flags are `--tls-min-version`, `--rsa-min-bits`, `--dh-min-bits`,
`--allow-rules` and `--allow-algorithms`. As with other settings, a flag
replaces the config file's value. Allowed items no longer count as weak, but
`-v` still lists them, marked with the rule or algorithm that allowed them. An
unknown rule ID is an error. An unrecognized algorithm name gets a warning,
since it may be a typo.

### Opportunistic services

Some services should accept weak crypto and classical fallbacks, because
refusing them means falling back to plaintext. MX-to-MX SMTP on port 25 is the
usual example (RFC 7435), and port 25 is treated this way by default. They're
still checked and get their usual verdict, but "weak crypto allowed" is marked
as expected rather than flagged.

Set your own list with `--opportunistic 25,smtp` or `opportunistic_services` in
the config file; either replaces the default. `--no-opportunistic`, or
`opportunistic_services = []`, treats every service strictly. It applies only
to `host` mode, so it's usually set under `[pqc-scan.host]`. Entries are ports
or service names as shown in the Service column, and names can use shell-style
wildcards.

To record why a service is opportunistic, use a table mapping each entry to a
reason instead of a list. Reasons show up in `-v` output and in JSON
(`opportunistic_reason`).
An exact name or port takes precedence over a glob:

```toml
[pqc-scan.host.opportunistic_services]
25 = "MX-to-MX SMTP; the alternative is plaintext"
5269 = "XMPP server-to-server"
```

### Configuration

Defaults can be set in `/etc/pqc-utils/config.toml` and
`~/.config/pqc-utils/config.toml`, under a `[pqc-scan]` section. Later files
win, and command-line flags win over both; each on/off option has a `--no-…`
form for overriding the config. See
[`pqc-utils.toml.example`](pqc-utils.toml.example).

Settings in `[pqc-scan]` apply to every mode that uses them. Each mode also has
its own table, `[pqc-scan.host]`, `[pqc-scan.local-clients]` or
`[pqc-scan.domain]`. A mode's table holds settings for that mode, and can
override any shared setting just for that mode. A key in a mode's table must be
one that mode uses, so `ports` under `[pqc-scan.domain]` is an error.

```toml
[pqc-scan]
weak_crypto_allow_rules = ["cbc"]

[pqc-scan.host]
strict_tls_certs = true

[pqc-scan.domain]
rsa_min_bits = 2048           # only for DNSSEC keys
```

`pqc-scan rules` shows the shared settings.

### Limitations

* TCP only (no QUIC or DTLS).
* It can only detect weak ciphers that the local OpenSSL can still offer.
  Modern builds usually leave out RC4, 3DES and export ciphers; `-v` says
  which ones are missing.
* A TLS service takes about 15–30 handshakes. Rate limiters may notice.

## pqc-scan local-clients

`pqc-scan local-clients` checks the TLS and SSH clients on this machine, using
the same verdicts and weak-crypto rules as `host`.

* **TLS clients** (`openssl`, `curl`, `wget`, `gnutls-cli`, Python's `ssl`) are
  checked by what they actually send. Each one connects to a throwaway listener
  on 127.0.0.1, which records its ClientHello and hangs up. That reflects every
  layer of configuration, from OpenSSL's system config and GnuTLS's priority
  strings to the client's own defaults.
* **The OpenSSH client** is checked with `ssh -G`, which prints its effective
  algorithm lists.

For clients, order matters. A PQ group sent without a key share usually loses
to a classical one, and an SSH client that lists a classical kex before the PQ
one negotiates classical with any server that supports both. Either makes a
client NOT PQ-ready.

By default only system-wide configuration applies: clients run with a scratch
`$HOME` and without `$OPENSSL_CONF` and similar overrides, and `ssh` reads only
`/etc/ssh/ssh_config`. `--user-config` checks your own setup instead.

```sh
pqc-scan local-clients
pqc-scan local-clients -v --clients ssh,curl
pqc-scan local-clients --user-config --cnsa2
```

## pqc-scan domain

`pqc-scan domain example.com` checks a zone's DNSSEC:

* **Keys:** the zone's DNSKEYs, fetched from every authoritative nameserver,
  with a note if the servers disagree, e.g. mid-rollover.
* **Chain of trust:** the DS records at the parent, and whether each one
  matches a published key.
* **Signatures and denial:** which algorithms the RRSIGs use, and NSEC or
  NSEC3, with a note when NSEC3 iterations or a salt go against RFC 9276.
* **Validation:** whether your resolver validates the zone.

A zone with no keys is **UNSIGNED**. One that validators reject is **BOGUS**:
either no DS matches a published key, or the resolver answers SERVFAIL. Lookups
use checking-disabled queries, so even a bogus zone is reported in full.

No post-quantum DNSSEC algorithm has an IANA number yet, so signed zones come
out NOT PQ-ready, shown by default as **NOT PQ-ready (allowed)** (see
[PQ exemptions](#pq-exemptions)). Weak crypto, unsigned zones and bogus zones
are still flagged. Keys using PRIVATEOID (254) with an ML-DSA or SLH-DSA OID
count as PQ. The weak-crypto rules apply: algorithms 13 (ECDSA P-256) and 15
(Ed25519) fall under `ecc-256`, 5 and 7 under `sha1-signatures`, RSA keys under
`rsa_min_bits`, and SHA-1 DS digests under `sha1-ds`.

```sh
pqc-scan domain example.com -v
pqc-scan domain example.com --resolver 9.9.9.9
```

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
