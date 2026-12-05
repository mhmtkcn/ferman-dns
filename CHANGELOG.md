# Changelog

All notable changes to Ferman DNS are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [0.6.0] - 2026-12-05

### Added
- TSIG with HMAC-SHA512: `-tsig hmac-sha512:NAME:SECRET`. HMAC-SHA256 stays the default, and a request signed with the wrong algorithm is refused
- A post-quantum section in the README: what a quantum computer could and could not break in Ferman

### Changed
- Needs Go 1.25
- `tests/xfr.sh` runs against NSD with either algorithm (`ALG=hmac-sha512`)

## [0.5.0] - 2026-12-05

### Added
- Zone transfers as a hidden primary: AXFR over TCP to `-allow-transfer` networks, NOTIFY to `-notify` secondaries at startup and when a reload changes a serial, and TSIG (HMAC-SHA256) on both with `-tsig` (#6)
- `tests/xfr.sh`, which runs NSD as a real secondary against Ferman

## [0.4.0] - 2026-12-05

### Added
- Response rate limiting on UDP, on by default: 20 answers per second per client network and answer, with every second answer over the limit sent truncated so real clients retry over TCP (`-rrl`, `-rrl-slip`) (#5)
- Rate-limiting counters in the SIGUSR1 report

## [0.3.0] - 2026-12-05

### Added
- Addresses added to the host after startup are served within seconds, and removed ones are released, when listening on a wildcard address; `-rescan` sets how often to look (#2)
- `kill -USR1` logs query counters by transport, response code and zone (#4)

## [0.2.0] - 2026-12-05

### Added
- NSID (RFC 5001) and CH TXT `id.server` / `hostname.bind` (RFC 4892), so you can tell which anycast node answered; set with `-nsid` (#1)
- SLSA build provenance for every release file, checkable with `gh attestation verify` (#3)
- `tests/run.sh` and the zone fixture the test suite runs against

## [0.1.0] - 2026-12-05

First release.

### Added
- Authoritative-only DNS server over UDP and TCP, reading standard RFC 1035 zone files
- Record types SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, and any other type in RFC 3597 generic form
- Wildcards, empty non-terminals, CNAME chasing, delegations with glue
- NXDOMAIN and NODATA answers with the SOA and negative-caching TTL
- EDNS0, truncation with TCP fallback, name compression, 0x20 case preservation, minimal ANY answers (RFC 8482)
- Atomic zone reload on SIGHUP that keeps the old zones if a new one fails to parse
- `-check` to validate zones, `-version` to print the version
- Hardened systemd unit, man page, and .deb and .rpm packages

[0.6.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.6.0
[0.5.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.5.0
[0.4.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.4.0
[0.3.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.3.0
[0.2.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.2.0
[0.1.0]: https://github.com/mhmtkcn/ferman-dns/releases/tag/v0.1.0
