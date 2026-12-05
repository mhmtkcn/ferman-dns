#!/bin/sh
# Builds Ferman, serves tests/zones on 127.0.0.1:5354 from a scratch copy,
# and runs tests/smoke.py against it. Needs dnspython.
set -e
cd "$(dirname "$0")/.."
T=$(mktemp -d)
trap 'kill $(cat "$T/pid") $R 2>/dev/null; rm -rf "$T"' EXIT
mkdir "$T/zones" && cp tests/zones/*.zone "$T/zones/"
go build -o "$T/ferman" .
"$T/ferman" -listen 127.0.0.1:5354 -zones "$T/zones" -nsid test-node -rrl 0 > "$T/log" 2>&1 &
echo $! > "$T/pid"
sleep 0.5
python3 tests/smoke.py "$T"
# rate limiting, on a second instance with a small budget
"$T/ferman" -listen 127.0.0.1:5357 -zones tests/zones -rrl 10 -rrl-slip 2 > "$T/rrl.log" 2>&1 &
R=$!
sleep 0.5
python3 tests/rrl.py 5357
