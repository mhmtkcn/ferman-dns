#!/bin/sh
# DNSSEC end to end: zones are signed fresh on every run by two different
# signers (ldns-signzone and BIND's dnssec-signzone), served by Ferman, and
# validated by Unbound from trust anchors. tests/dnssec.py checks what the
# validator concludes (secure, insecure, bogus) and what Ferman sends.
#
# Needs ldnsutils, bind9-utils, unbound and dnspython.
#
# Ports: 15354 Ferman with every zone, 15355 Ferman with the child zones,
# 15356 Ferman with a tampered zone, 15353 and 15357 Unbound.
set -e
cd "$(dirname "$0")/.."
T=$(mktemp -d)
PIDS=
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; [ -n "$KEEP" ] || rm -rf "$T"' EXIT
S=tests/dnssec
mkdir "$T/keys" "$T/all" "$T/child" "$T/bad"

# --- sign. Each zone gets one combined signing key (flags 257).
ldnskey() { # zone algorithm -> key basename in $T/keys
	(cd "$T/keys" && ldns-keygen -k -a "$2" "$1")
}
bindkey() { # zone algorithm -> key basename in $T/keys
	dnssec-keygen -q -K "$T/keys" -a "$2" -f KSK -n ZONE "$1"
}

# children first, so their DS records can go into the parents
k=$(bindkey sec.nsec.test ED25519)
cp "$S/sec.nsec.test.zone" "$T/sec.zone"
dnssec-signzone -q -K "$T/keys" -d "$T/keys" -z -S -o sec.nsec.test -f "$T/sec.signed" "$T/sec.zone" >/dev/null
ds_sec=$(cat "$T/keys/dsset-sec.nsec.test." | grep ' DS ' | head -1)

k=$(ldnskey nsec.test ECDSAP256SHA256)
# two extra RSA keys, so the DNSKEY answer is too big for UDP
r1=$(cd "$T/keys" && ldns-keygen -k -a RSASHA256 -b 2048 nsec.test)
r2=$(cd "$T/keys" && ldns-keygen -k -a RSASHA256 -b 2048 nsec.test)
{ cat "$S/nsec.test.zone"; echo "$ds_sec"; } > "$T/nsec.zone"
ldns-signzone -o nsec.test -f "$T/nsec.signed" "$T/nsec.zone" "$T/keys/$k" "$T/keys/$r1" "$T/keys/$r2"
ldns-key2ds -n -2 "$T/keys/$k.key" > "$T/anchors"

k=$(ldnskey nsec3.test ED25519)
ldns-signzone -n -s c0ffee -t 0 -o nsec3.test -f "$T/nsec3.signed" "$S/nsec3.test.zone" "$T/keys/$k"
ldns-key2ds -n -2 "$T/keys/$k.key" >> "$T/anchors"

k=$(bindkey optout.test ECDSAP256SHA256)
cp "$S/optout.test.zone" "$T/optout.zone"
dnssec-signzone -q -K "$T/keys" -d "$T/keys" -z -S -3 - -A -o optout.test -f "$T/optout.signed" "$T/optout.zone" >/dev/null
grep ' DS ' "$T/keys/dsset-optout.test." | head -1 >> "$T/anchors"

for z in nsec nsec3 optout; do
	ldns-verify-zone -k "$T/anchors" "$T/$z.signed" >/dev/null 2>&1 || ldns-verify-zone "$T/$z.signed"
done

cp "$T/nsec.signed" "$T/all/nsec.test.zone"
cp "$T/nsec3.signed" "$T/all/nsec3.test.zone"
cp "$T/optout.signed" "$T/all/optout.test.zone"
cp "$T/sec.signed" "$T/all/sec.nsec.test.zone"
cp "$S/insec.nsec.test.zone" "$S/insec.optout.test.zone" "$T/all/"
cp "$T/all/sec.nsec.test.zone" "$T/all/insec.nsec.test.zone" "$T/all/insec.optout.test.zone" "$T/child/"
# tampered: www.nsec.test's address changed after signing
sed 's/192\.0\.2\.10$/192.0.2.66/' "$T/nsec.signed" > "$T/bad/nsec.test.zone"
grep -q 192.0.2.66 "$T/bad/nsec.test.zone"

# --- serve
go build -o "$T/ferman" .
"$T/ferman" -listen 127.0.0.1:15354 -zones "$T/all" -rrl 0 -allow-transfer 127.0.0.0/8 > "$T/all.log" 2>&1 &
PIDS="$PIDS $!"
"$T/ferman" -listen 127.0.0.1:15355 -zones "$T/child" -rrl 0 > "$T/child.log" 2>&1 &
PIDS="$PIDS $!"
"$T/ferman" -listen 127.0.0.1:15356 -zones "$T/bad" -rrl 0 > "$T/bad.log" 2>&1 &
PIDS="$PIDS $!"

unbound_conf() { # port ferman-port child-port
	cat <<U
server:
  interface: 127.0.0.1@$1
  port: $1
  do-not-query-localhost: no
  username: ""
  chroot: ""
  directory: "$T"
  pidfile: "$T/unbound-$1.pid"
  use-syslog: no
  logfile: "$T/unbound-$1.log"
  verbosity: 1
  val-log-level: 2
  trust-anchor-file: "$T/anchors"
  aggressive-nsec: no
  qname-minimisation: no
  module-config: "validator iterator"
  local-zone: "test." nodefault
remote-control:
  control-enable: no
U
	for z in nsec.test nsec3.test optout.test; do
		printf 'stub-zone:\n  name: "%s"\n  stub-addr: 127.0.0.1@%s\n' $z $2
	done
	for z in sec.nsec.test insec.nsec.test insec.optout.test; do
		printf 'stub-zone:\n  name: "%s"\n  stub-addr: 127.0.0.1@%s\n' $z $3
	done
}
unbound_conf 15353 15354 15355 > "$T/unbound.conf"
unbound_conf 15357 15356 15355 > "$T/unbound-bad.conf"
unbound -d -c "$T/unbound.conf" > /dev/null 2>&1 &
PIDS="$PIDS $!"
unbound -d -c "$T/unbound-bad.conf" > /dev/null 2>&1 &
PIDS="$PIDS $!"
sleep 1

python3 tests/dnssec.py "$T"
