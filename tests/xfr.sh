#!/bin/sh
# Zone transfers against a real secondary: NSD fetches the zone from
# Ferman with TSIG-signed AXFR, then a reload with a new serial sends a
# signed NOTIFY and NSD fetches again. tests/xfr.py adds the refusal cases.
# Needs nsd and dnspython. ALG=hmac-sha512 tests the other algorithm.
set -e
ALG=${ALG:-hmac-sha256}
cd "$(dirname "$0")/.."
T=$(mktemp -d)
KEY=$(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(64)).decode())')
trap 'kill $F $N $F2 2>/dev/null; cp "$T"/*.log /tmp/claude-0/s/464557630661/scratchpad/ 2>/dev/null; rm -rf "$T"' EXIT
mkdir "$T/zones" "$T/nsd"
cp tests/zones/example.com.zone "$T/zones/"
# a zone big enough to need several AXFR messages, each signed
python3 -c "
print('\$TTL 300\n@ SOA ns hostmaster 1 3600 900 604800 300\n@ NS ns\nns A 192.0.2.1')
for i in range(3000): print('h%d A 10.%d.%d.%d' % (i, i >> 16, (i >> 8) & 255, i & 255))
" > "$T/zones/big.test.zone"
go build -o "$T/ferman" .
"$T/ferman" -listen 127.0.0.1:5360 -zones "$T/zones" -rrl 0 -allow-transfer 127.0.0.0/8 \
  -notify 127.0.0.2:5361 -tsig "$ALG:xfr-key:$KEY" > "$T/ferman.log" 2>&1 &
F=$!
"$T/ferman" -listen 127.0.0.1:5362 -zones "$T/zones" -rrl 0 -allow-transfer 10.0.0.0/8 > "$T/ferman2.log" 2>&1 &
F2=$!
cat > "$T/nsd.conf" <<C
server:
  ip-address: 127.0.0.2@5361
  port: 5361
  zonesdir: "$T/nsd"
  zonelistfile: "$T/nsd/zone.list"
  xfrdfile: "$T/nsd/xfrd.state"
  pidfile: "$T/nsd/nsd.pid"
  database: ""
  username: ""
  chroot: ""
  verbosity: 2
remote-control:
  control-enable: no
key:
  name: xfr-key
  algorithm: $ALG
  secret: "$KEY"
zone:
  name: example.com
  zonefile: example.com.zone
  request-xfr: AXFR 127.0.0.1@5360 xfr-key
  allow-notify: 127.0.0.1 xfr-key
C
sleep 0.5
nsd -d -c "$T/nsd.conf" > "$T/nsd.log" 2>&1 &
N=$!
ALG=$ALG python3 tests/xfr.py "$T" "$KEY" $F
