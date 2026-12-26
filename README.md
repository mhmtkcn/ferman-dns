# Ferman DNS

A small authoritative-only DNS server for Linux. One static binary (about
2 MB), no dependencies outside the Go standard library.
It reads standard zone files and answers over UDP and TCP. Idle memory is
around 8 MB.

A ferman was an Ottoman sultan's written decree: the final word, which nobody
down the chain could overrule. An authoritative DNS answer is the same thing
for a domain.

> **Before production use.** Use this software at your own risk. We
> recommend testing each release in a staging environment that mirrors
> production. In particular, check zone transfers, DNSSEC signatures and
> responses to queries.

## Post-quantum status

**Post-quantum ready.** Ferman uses no public-key cryptography of its own: zone-transfer signing (TSIG) uses shared-secret HMAC-SHA256 or HMAC-SHA512, which a quantum computer cannot meaningfully weaken. DNSSEC zones signed elsewhere are served without Ferman ever reading the signature algorithm, so zones signed with a post-quantum algorithm will be served unchanged once one is standardized.

Not post-quantum yet: the DNSSEC algorithms in use today (RSA, ECDSA, Ed25519) are not post-quantum, and post-quantum DNSSEC is still an IETF draft; that changes in the signer and the validators, not in Ferman. Release signatures and build provenance are not post-quantum yet (they use ECDSA through Sigstore); ML-DSA signing is planned.

## What it does

- Standard RFC 1035 zone files: `$ORIGIN`, `$TTL`, `@`, relative names,
  parentheses, TTL units (`1h`, `15m`, `1w`)
- Record types: SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, DS,
  DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS, CDNSKEY, plus any other type
  through RFC 3597 generic syntax (`TYPE65 \# 3 000100`)
- DNSSEC: serves zones signed elsewhere (tested with ldns-signzone and
  BIND's dnssec-signzone; any signer that writes standard zone files), with signatures for clients that set the DO bit, DS records
  from the parent side of each delegation, and NSEC or NSEC3 proofs
  (including opt-out) for NXDOMAIN, NODATA, wildcard and unsigned-delegation
  answers
- Wildcards, empty non-terminals, CNAME chasing, delegations with glue
- Correct NXDOMAIN / NODATA answers with the SOA and negative-caching TTL
- EDNS0, truncation with TC and TCP fallback, name compression, 0x20 case
  preservation, minimal ANY answers (RFC 8482)
- REFUSED for anything it is not authoritative for. It never recurses.
- Zone transfers as a (hidden) primary: AXFR to an allow-list, NOTIFY to
  secondaries when a serial changes, TSIG (HMAC-SHA256 or HMAC-SHA512) on
  both
- Response rate limiting on UDP (20 answers per second per client network
  and answer, by default), so it can't be used as an amplifier
- `kill -USR1` logs query counters: by transport, by response code, and
  per zone
- `SIGHUP` reloads the zones atomically. If a zone fails to parse, the old
  zones keep serving.
- Binds each local address separately, so replies always leave from the
  address that was queried (multi-homed and anycast hosts).
- Says which node answered: NSID (RFC 5001) and `CH TXT id.server` /
  `hostname.bind` (RFC 4892), for anycast debugging. `version.bind` is
  refused, so nothing about the software leaks.

## What it does not do

- DNSSEC signing: sign zones with your usual signer and point Ferman at
  the signed files
- IXFR, or being a secondary itself. It is a primary only: secondaries
  fetch whole zones with AXFR.
- Dynamic updates

If you need any of those, use NSD or Knot DNS.

## Standards and interoperability

Ferman implements the authoritative-server subset of the DNS protocol. The
following RFCs describe the behavior it implements or relies on. This is a
feature-to-standard map, not a claim of complete RFC conformance or
certification.

| Area | IETF references | Ferman scope |
|---|---|---|
| DNS messages, zones and authority | [RFC 1034](https://www.rfc-editor.org/info/rfc1034), [RFC 1035](https://www.rfc-editor.org/info/rfc1035), [RFC 2181](https://www.rfc-editor.org/info/rfc2181) | Authoritative answers, delegations, zone files, UDP and TCP; no recursion |
| Negative answers and wildcards | [RFC 2308](https://www.rfc-editor.org/info/rfc2308), [RFC 4592](https://www.rfc-editor.org/info/rfc4592) | Negative responses with the SOA and wildcard processing |
| Generic record types | [RFC 3597](https://www.rfc-editor.org/info/rfc3597) | Generic record syntax for types not recognized by name |
| EDNS and TCP transport | [RFC 6891](https://www.rfc-editor.org/info/rfc6891), [RFC 7766](https://www.rfc-editor.org/info/rfc7766) | EDNS0, truncation and TCP queries |
| Minimal ANY responses | [RFC 8482](https://www.rfc-editor.org/info/rfc8482) | Minimal responses to ANY queries |
| DNSSEC authoritative responses | [RFC 4033](https://www.rfc-editor.org/info/rfc4033), [RFC 4034](https://www.rfc-editor.org/info/rfc4034), [RFC 4035](https://www.rfc-editor.org/info/rfc4035), [RFC 5155](https://www.rfc-editor.org/info/rfc5155), [RFC 3225](https://www.rfc-editor.org/info/rfc3225) | Serves externally signed zones and denial-of-existence records; does not sign zones or validate signatures |
| DNSSEC operational guidance | [RFC 9276](https://www.rfc-editor.org/info/rfc9276), [RFC 9364](https://www.rfc-editor.org/info/rfc9364) | NSEC3 configuration guidance and DNSSEC best current practice |
| Zone transfers and notifications | [RFC 5936](https://www.rfc-editor.org/info/rfc5936), [RFC 1996](https://www.rfc-editor.org/info/rfc1996), [RFC 8945](https://www.rfc-editor.org/info/rfc8945) | AXFR, outgoing NOTIFY, and TSIG using HMAC-SHA256 or HMAC-SHA512 |
| Server identification | [RFC 5001](https://www.rfc-editor.org/info/rfc5001), [RFC 4892](https://www.rfc-editor.org/info/rfc4892) | NSID and server identifier queries |

IXFR ([RFC 1995](https://www.rfc-editor.org/info/rfc1995)) and dynamic updates
([RFC 2136](https://www.rfc-editor.org/info/rfc2136)) are intentionally out of
scope, as are recursive resolution and DNSSEC signing.

The functional checks are in `tests/run.sh`; additional interoperability
checks against NSD and Unbound are documented in the [Test](#test) section.
Consult the linked RFCs, including their updates and errata, when evaluating
protocol requirements. External interoperability testing is not equivalent
to an independent, exhaustive standards-conformance assessment.

## Build

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ferman .

Needs Go 1.25 or newer. Cross-compile for ARM servers with `GOARCH=arm64`.

## Install

### From a package

Download the package for your system from the
[latest release](https://github.com/mhmtkcn/ferman-dns/releases/latest), then:

    sudo apt install ./ferman_0.1.0_amd64.deb        # Debian, Ubuntu
    sudo dnf install ./ferman-0.1.0-1.x86_64.rpm     # Fedora, RHEL, Rocky, Alma

ARM64 packages (`arm64` / `aarch64`) are there too. Each release also has
plain `.tar.gz` archives and a `SHA256SUMS` file.

On macOS, or with Homebrew on Linux:

    brew install mhmtkcn/tap/ferman

The package installs the binary to `/usr/bin`, a systemd unit and the man
page (`man ferman`). It does not start the service. Put your zone files in
`/etc/ferman/zones` (there is an example in
`/usr/share/doc/ferman/examples`), run `sudo ferman -check`, then `sudo
systemctl enable --now ferman`.

### From source

    install -m 755 ferman /usr/local/bin/
    mkdir -p /etc/ferman/zones
    cp zones/example.com.zone /etc/ferman/zones/yourdomain.com.zone
    ferman -check                      # validate zones
    cp ferman.service /etc/systemd/system/
    systemctl enable --now ferman

One file per zone, named `<zone>.zone`. The file name sets the origin, so
`example.com.zone` serves `example.com`, and `2.0.192.in-addr.arpa.zone`
serves that reverse zone.

After editing a zone, bump the SOA serial and run:

    systemctl reload ferman

## Flags

    -zones DIR     directory of *.zone files (default /etc/ferman/zones)
    -listen ADDR   address to listen on, repeatable (default ":53")
    -allow-transfer CIDR   who may fetch zones with AXFR (repeatable; default nobody)
    -notify ADDR   secondary to notify when a zone changes (repeatable)
    -tsig-file FILE  private TSIG key file (preferred)
    -tsig [ALG:]NAME:SECRET  legacy command-line TSIG key
    -rrl N         UDP answers per second per client network and answer (default 20, 0 = off)
    -rrl-slip N    over the limit, send every Nth answer truncated, drop the rest (default 2)
    -rescan DUR    how often to look for new local addresses (default 5s)
    -nsid NAME     name given in NSID and CH TXT id.server (default: host name; "" turns it off)
    -check         parse the zones, report errors, exit
    -version       print the version and exit

`-listen :53` listens on every address the host has, one socket per
address so replies leave from the address that was asked. It looks again
every 5 seconds (`-rescan`): an anycast address added to `lo` later is
served within seconds, and one that is removed is let go. Addresses given
explicitly (`-listen 192.0.2.53:53 -listen [2001:db8::53]:53`) are bound
once, at startup.

## Zone transfers

Ferman can be the hidden primary behind NSD, Knot, BIND or a secondary DNS
provider:

    ferman -allow-transfer 203.0.113.0/24 -notify 203.0.113.53 \
           -tsig-file /etc/ferman/xfr.secret

- `-allow-transfer CIDR` (repeatable): who may fetch zones with AXFR, over
  TCP only. Nobody, unless you say so.
- `-notify ADDR[:PORT]` (repeatable): sent a NOTIFY at startup and whenever
  a reload changes a zone's serial, so secondaries fetch it in seconds.
- `-tsig-file FILE`: private regular file containing one line in the format
  `[ALGORITHM:]NAME:BASE64SECRET` (mode 0600 or 0400; no symlink). NOTIFY is signed, and an AXFR
  request without a valid signature is refused even from an allowed
  address. The algorithm is `hmac-sha256` (the default) or `hmac-sha512`,
  and a request signed with the other one is refused too. Make a secret
  with `openssl rand -base64 32` (64 for SHA-512). Note that command-line
  flags are visible to local users in `ps`; the legacy `-tsig` flag is
  retained for compatibility but emits a warning. Use the private key file instead.

Bump the SOA serial on every change, as with any primary.

## Post-quantum

What a quantum computer would break here is public-key cryptography, and
Ferman uses none on the wire today:

- **TSIG** is HMAC with a shared secret. Grover's algorithm at most halves
  its strength, so a 256-bit secret keeps 128 bits, the post-quantum
  target. `hmac-sha512` with a 512-bit secret is there for policies that
  want more margin.
- **Answers** are public data sent in the clear, as with every
  authoritative server; there is nothing to decrypt later.
- **DNSSEC** is where it will matter: today's signatures are RSA and
  elliptic curve, which a quantum computer could forge. Post-quantum DNSSEC
  algorithms are still IETF drafts with no assigned numbers, and resolvers
  can't validate them yet. Ferman serves signed zones without looking at
  the algorithm, so when one exists, zones signed with it work unchanged;
  the work is in the signer and the validators.

## DNSSEC

Sign zones with the tool you already use and give Ferman the signed files:

    ldns-signzone -o example.com example.com.zone Kexample.com.+013+12345
    mv example.com.zone.signed /etc/ferman/zones/example.com.zone
    kill -HUP $(pidof ferman)

or `dnssec-signzone -S -o example.com example.com.zone`. Tested with both;
other signers that write standard zone files (Knot, OpenDNSSEC) should work
the same way. Re-sign before the signatures expire; Ferman doesn't
watch their dates.

### Automated rollover checks

The optional `tools/rollover.py` runs outside the daemon. Use a separate
Python 3.12 environment with `python -m pip install 'dnspython[dnssec]==2.7.0'`.
It needs public zone data only. Obtain a fresh, authenticated parent DS RRset
from your delegation workflow, in master file format with TTL and an absolute
owner name. Do not substitute the child's CDS or a locally generated DS.

Run this check hourly from monitoring. Alert on any nonzero exit. The default
72-hour signature window is a local warning threshold, configurable with
`--min-hours`.

    python tools/rollover.py example.com. live.zone --parent-ds parent.ds

Before publishing a signed update, add the proposed file:

    python tools/rollover.py example.com. live.zone --parent-ds parent.ds --candidate next.zone

1. Prepublish a new zone signing key (ZSK) while the existing key still signs.
   Require an advancing SOA serial. A successful check prints JSON with key
   tags and remaining signature coverage in seconds.
2. Confirm publication on every authoritative server. Measure elapsed seconds
   from the last confirmation. For a switch to the staged key, append
   `--stable-for SECONDS --prior-ttl SECONDS` using the DNSKEY TTL from before
   publication. Wait at least the larger of that TTL and the current DNSKEY
   TTL, plus your operational safety margin. The tool trusts these inputs.
   Without them, candidate data requires signatures from keys already signing
   current data. Never infer propagation from a file timestamp.
3. Keep the old DNSKEY until old signed data has drained from caches. All
   DNSKEY removals require separate manual review. For key signing key (KSK)
   changes, verify parent DS publication and expiry of old cached DS records
   independently. Never automate retirement on the basis of this check.

Scope: single-algorithm zones with SHA-256 or SHA-384 parent DS records.
Every supplied DS must match a published key. At least one matching key must
validate the apex DNSKEY set. The tool checks signature coverage of signed
data, skipping delegation NS and glue. It does not prove denial-chain
completeness, check every cached trust path, query servers, sign, publish,
or reload. Run the signer's full zone verification and Ferman's `-check`
before deployment. An expired live zone requires a separate recovery process.

Timing follows the prepublication model in [RFC 7583](https://www.rfc-editor.org/rfc/rfc7583).
[RFC 7344](https://www.rfc-editor.org/rfc/rfc7344) and
[RFC 8078](https://www.rfc-editor.org/rfc/rfc8078) describe parent coordination
via CDS/CDNSKEY. Ferman serves those records but does not change the parent DS.

### Serving signed zones

For clients that set the DO bit, every answer from a signed zone comes with
its RRSIG records, referrals to a signed child carry the signed DS, and a
DS query is answered by the parent zone, even when Ferman also serves the
child. Negative answers carry the proof a validator needs, picked from the
signer's NSEC or NSEC3 chain (RFC 4035, RFC 5155):

- NXDOMAIN: the name and any wildcard that could have matched don't exist
  (with NSEC3, the closest encloser proof plus the wildcard)
- NODATA: the name exists without that type, including empty
  non-terminals and wildcards
- wildcard answers: the exact name doesn't exist
- referrals to unsigned children: there is no DS. With NSEC3 opt-out,
  where unsigned delegations have no NSEC3 of their own, the closest
  provable encloser and the opt-out span that covers the delegation.

Clients that don't ask never see a DNSSEC record. Answers too big
for UDP (large DNSKEY sets, RSA signatures) are truncated so the resolver
retries over TCP. AXFR sends every signature, so secondaries get the
signed zone.

Ferman never checks or interprets signatures: DNSKEY, RRSIG and DS records
are bytes it hands out. Any algorithm works, including future post-quantum
ones, with no change to Ferman.

Two things to know. Signed zone files can only hold the record types Ferman
reads (listed above): signers print the types they know by name, so a
signed zone with, say, HTTPS or TLSA records won't load yet. And NSEC3 owner names are hashed for
every negative answer. Ferman rejects signed zones using nonzero NSEC3 extra iterations (RFC 9276); re-sign with zero iterations before loading or reloading.

## Rate limiting

A spoofed 60-byte query can buy a 500-byte answer aimed at someone else.
Ferman limits UDP answers to 20 per second (`-rrl`) for each client network
(/24 or /56) and each kind of answer, and all answers to one network to 50
times that. A flood can't get a new budget by varying the query: a zone's
NXDOMAINs share one, and so do its NODATA answers, the names under one
delegation or wildcard, all types at a CNAME, and errors. Over the limit, every second answer (`-rrl-slip`) goes back empty with the TC
bit set, so a real resolver retries over TCP, which can't be spoofed; the
rest are dropped. TCP answers are never limited. `-rrl 0` turns it off.

Ferman holds up to 512 TCP connections, at most 32 of them from one client
network (/24 or /56). 32 are kept for `-allow-transfer` clients, so
secondaries still get in when the rest are in use.

## Which node answered?

On an anycast address every node looks the same from outside. Ask it:

    dig @198.51.100.53 id.server CH TXT +short
    dig @198.51.100.53 example.com +nsid

Both return the host name, or what you set with `-nsid`. The NSID is only
sent to clients that ask for it.

## Verify a download

Every file in a release comes with SLSA build provenance, signed by the
GitHub Actions run that built it:

    gh attestation verify ferman_0.2.0_amd64.deb --owner mhmtkcn

## Test

    dig @127.0.0.1 example.com SOA +norec

`tests/xfr.sh` runs NSD as a real secondary: it fetches the zones from
Ferman with signed AXFR, gets a signed NOTIFY on reload and fetches again.
`ALG=hmac-sha512 sh tests/xfr.sh` runs it with the other algorithm.

`tests/dnssec.sh` signs zones with two signers (ldns-signzone and BIND's
dnssec-signzone; ECDSA P-256, Ed25519 and RSA), serves them, and has
Unbound validate the answers from trust anchors, including a secure
delegation to a child signed by the other tool, unsigned children under
NSEC and NSEC3 opt-out, NXDOMAIN, NODATA and wildcard proofs, and a
tampered record that must fail.

`tests/rebind.sh` (as root) checks that addresses added and removed at run
time are picked up, and the counters.

`tests/run.sh` builds Ferman, serves the zone in `tests/zones` on
127.0.0.1:5354 and runs `tests/smoke.py`, the functional and fuzz suite
(needs `dnspython`).

## License

BSD 3-Clause. See LICENSE.

## Project information

Project overview: [Ferman DNS](https://mehmet.akcin.net/tools/ferman/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).
