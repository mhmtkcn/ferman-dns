"""Read-only DNSSEC preflight for an externally signed zone."""
import argparse
import json
from pathlib import Path
import sys
import time

import dns.dnssec as sec
import dns.exception
import dns.name
import dns.rdataset
import dns.rdatatype as rt
import dns.zone


def load(path, origin, parent=False):
    return dns.zone.from_text(
        path.read_text(encoding="utf-8"), origin=origin, relativize=False,
        allow_include=False, allow_directives=("$ORIGIN", "$TTL"),
        check_origin=not parent,
    )


def require(zone, kind, covers=rt.NONE):
    records = zone.get_rdataset(zone.origin, kind, covers)
    if not records:
        raise ValueError(f"missing apex {rt.to_text(kind)} {rt.to_text(covers)}")
    return records


def check(zone, ds, now, margin, known=None, active=None):
    apex = zone.origin
    keys = require(zone, rt.DNSKEY)
    if len({key.algorithm for key in keys}) != 1:
        raise ValueError("multiple signing algorithms require manual review")
    if any(key.protocol != 3 or key.flags not in (256, 257) for key in keys):
        raise ValueError("unexpected DNSKEY protocol or flags")
    anchors = []
    for record in ds:
        if record.digest_type not in (2, 4):
            raise ValueError("expected SHA-256 or SHA-384 DS")
        matches = [k for k in keys if sec.make_ds(apex, k, record.digest_type) == record]
        if not matches:
            raise ValueError(f"parent DS {record.key_tag} has no matching DNSKEY")
        anchors.extend(matches)

    cuts = {name for name, _ in zone.iterate_rdatasets(rt.NS) if name != apex}
    if not any(zone.iterate_rdatasets(rt.NSEC)) and not any(zone.iterate_rdatasets(rt.NSEC3)):
        raise ValueError("missing denial-of-existence records")
    signing = dns.rdataset.from_rdata_list(0, list(keys if known is None else known))
    root = dns.rdataset.from_rdata_list(0, anchors)
    earliest = None
    for owner, records in zone.iterate_rdatasets():
        kind = records.rdtype
        if kind == rt.RRSIG:
            continue
        # Delegation NS and glue are outside the signed data of this zone.
        if kind not in (rt.DS, rt.NSEC, rt.NSEC3) and any(
                ancestor in cuts for ancestor in ancestors(owner, apex)):
            continue
        sigs = zone.get_rdataset(owner, rt.RRSIG, kind) or ()
        trusted = root if owner == apex and kind == rt.DNSKEY else signing
        valid = []
        for sig in sigs:
            if sig.signer != apex or sig.expiration <= now + margin:
                continue
            try:
                sec.validate_rrsig((owner, records), sig,
                                   {apex: trusted},
                                   now=now)
            except (sec.ValidationFailure, sec.UnsupportedAlgorithm):
                continue
            if active is not None and trusted is signing:
                for key in keys:
                    if key.algorithm != sig.algorithm or sec.key_id(key) != sig.key_tag:
                        continue
                    try:
                        sec.validate_rrsig((owner, records), sig,
                                           {apex: dns.rdataset.from_rdata(0, key)}, now=now)
                    except (sec.ValidationFailure, sec.UnsupportedAlgorithm):
                        continue
                    active.add(key)
            valid.append(sig.expiration)
        if not valid:
            raise ValueError(f"{owner} {rt.to_text(kind)} lacks a valid signature through the requested window")
        expiry = max(valid)
        earliest = expiry if earliest is None else min(earliest, expiry)
    return {"serial": next(iter(require(zone, rt.SOA))).serial,
            "key_tags": sorted(sec.key_id(k) for k in keys),
            "coverage_seconds": earliest - now}


def ancestors(name, apex):
    while name != apex:
        yield name
        name = name.parent()


def inspect(current, parent, candidate, now, margin, stable_for=0, prior_ttl=None):
    ds = require(parent, rt.DS)
    active = set()
    result = {"current": check(current, ds, now, 0 if candidate is not None else margin,
                               active=active if candidate is not None else None)}
    if candidate is None:
        return result
    before = set(require(current, rt.DNSKEY))
    after = set(require(candidate, rt.DNSKEY))
    if before - after:
        raise ValueError("DNSKEY removal requires manual review of parent DS and cache lifetimes")
    if not 0 < (next(iter(require(candidate, rt.SOA))).serial -
                result["current"]["serial"]) % (1 << 32) < (1 << 31):
        raise ValueError("candidate SOA serial must advance")
    # Until the previous DNSKEY cache can have drained, require a signature
    # from a key already signing zone data, even for a prepublished key.
    eligible = active
    if prior_ttl is not None and stable_for >= max(prior_ttl, require(current, rt.DNSKEY).ttl):
        eligible = before
    result["candidate"] = check(candidate, ds, now, margin, eligible)
    result["published_tags"] = sorted(sec.key_id(k) for k in after - before)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin")
    parser.add_argument("current", type=Path)
    parser.add_argument("--parent-ds", type=Path, required=True)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--min-hours", type=int, default=72)
    parser.add_argument("--stable-for", type=int, help="seconds since all servers published the current DNSKEY set")
    parser.add_argument("--prior-ttl", type=int, help="DNSKEY TTL before prepublication, in seconds")
    args = parser.parse_args()
    if (args.stable_for is None) != (args.prior_ttl is None):
        parser.error("supply both --stable-for and --prior-ttl")
    if args.stable_for is not None and min(args.stable_for, args.prior_ttl) < 0:
        parser.error("timing values cannot be negative")
    if args.min_hours < 0:
        parser.error("--min-hours cannot be negative")
    try:
        origin = dns.name.from_text(args.origin)
        report = inspect(load(args.current, origin), load(args.parent_ds, origin, True),
                         load(args.candidate, origin) if args.candidate else None,
                         int(time.time()), args.min_hours * 3600, args.stable_for or 0, args.prior_ttl)
    except (OSError, ValueError, dns.exception.DNSException) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
