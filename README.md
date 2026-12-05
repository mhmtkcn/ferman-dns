# Ferman DNS

A small authoritative-only DNS server for Linux. One static binary (about
2 MB), one source file, no dependencies outside the Go standard library.
It reads standard zone files and answers over UDP and TCP. Idle memory is
around 8 MB.

A ferman was an Ottoman sultan's written decree: the final word, which nobody
down the chain could overrule. An authoritative DNS answer is the same thing
for a domain.

## What it does

- Standard RFC 1035 zone files: `$ORIGIN`, `$TTL`, `@`, relative names,
  parentheses, TTL units (`1h`, `15m`, `1w`)
- Record types: SOA, NS, A, AAAA, CNAME, MX, TXT, PTR, SRV, CAA, plus any
  other type through RFC 3597 generic syntax (`TYPE65 \# 3 000100`)
- Wildcards, empty non-terminals, CNAME chasing, delegations with glue
- Correct NXDOMAIN / NODATA answers with the SOA and negative-caching TTL
- EDNS0, truncation with TC and TCP fallback, name compression, 0x20 case
  preservation, minimal ANY answers (RFC 8482)
- REFUSED for anything it is not authoritative for. It never recurses.
- `SIGHUP` reloads the zones atomically. If a zone fails to parse, the old
  zones keep serving.
- Binds each local address separately, so replies always leave from the
  address that was queried (multi-homed and anycast hosts).

## What it does not do

- DNSSEC signing
- Zone transfers (AXFR/IXFR) and NOTIFY. Sync zone files between servers
  with rsync, git or your config management, then reload.
- Dynamic updates
- Response rate limiting. Put nftables rate limits in front of it if it
  faces the open internet.

If you need any of those, use NSD or Knot DNS.

## Build

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ferman .

Cross-compile for ARM servers with `GOARCH=arm64`.

## Install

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
    -check         parse the zones, report errors, exit

`-listen :53` listens on every address the host has at startup. If you add
an address later, restart the service. To pin it, pass addresses
explicitly: `-listen 192.0.2.53:53 -listen [2001:db8::53]:53`.

## Test

    dig @127.0.0.1 example.com SOA +norec

`tests/smoke.py` is the functional and fuzz suite (needs `dnspython`). It expects
the server on 127.0.0.1:5354 and takes a scratch directory holding `pid` and
`zones/` as its argument; read the top of the file before running it.

## License

BSD 3-Clause. See LICENSE.
