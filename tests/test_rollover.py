"""Offline, ephemeral Ed25519 signatures for the rollover preflight."""
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.dnssec as sec
import dns.name
import dns.rdatatype as rt
import dns.zone

from tools.rollover import inspect

NOW = 1800000000
APEX = dns.name.from_text("example.test.")


def key(flags):
    secret = Ed25519PrivateKey.generate()
    return secret, sec.make_dnskey(secret.public_key(), "ED25519", flags=flags)


def zone(serial, keys, signer, lifetime=604800):
    data = f"""$TTL 3600
@ IN SOA ns.example.org. hostmaster {serial} 7200 3600 86400 300
@ IN NS ns.example.org.
@ IN NSEC @ NS SOA RRSIG NSEC DNSKEY
"""
    data += "".join(f"@ IN DNSKEY {public}\n" for _, public in keys)
    z = dns.zone.from_text(data, origin=APEX, relativize=False)
    for name, records in list(z.iterate_rdatasets()):
        secret, public = keys[0] if records.rdtype == rt.DNSKEY else signer
        sig = sec.sign((name, records), secret, APEX, public,
                       inception=NOW - 3600, expiration=NOW + lifetime)
        z.find_rdataset(name, rt.RRSIG, records.rdtype, create=True).add(sig, 3600)
    return z


class Rollover(unittest.TestCase):
    def setUp(self):
        self.ksk, self.old, self.new = key(257), key(256), key(256)
        self.keys = [self.ksk, self.old]
        self.live = zone(10, self.keys, self.old)
        ds = sec.make_ds(APEX, self.ksk[1], "SHA256")
        self.parent = dns.zone.from_text(f"@ 3600 IN DS {ds}", origin=APEX,
                                         relativize=False, check_origin=False)

    def run_check(self, candidate=None):
        return inspect(self.live, self.parent, candidate, NOW, 259200)

    def test_publish_then_switch(self):
        overlap = self.keys + [self.new]
        staged = zone(11, overlap, self.old)
        self.assertEqual(self.run_check(staged)["published_tags"], [sec.key_id(self.new[1])])
        self.live = staged
        switch = zone(12, overlap, self.new)
        for elapsed, ttl in [(0, None), (3599, 60), (3600, 7200)]:
            with self.assertRaisesRegex(ValueError, "signature"):
                inspect(staged, self.parent, switch, NOW, 259200, elapsed, ttl)
        report = inspect(staged, self.parent, switch, NOW, 259200, 7200, 7200)
        self.assertEqual(report["candidate"]["serial"], 12)

    def test_early_switch(self):
        with self.assertRaisesRegex(ValueError, "signature"):
            self.run_check(zone(11, self.keys + [self.new], self.new))

    def test_removal(self):
        with self.assertRaisesRegex(ValueError, "removal"):
            self.run_check(zone(11, [self.ksk, self.new], self.new))

    def test_parent_mismatch(self):
        self.live = zone(11, [key(257), self.old], self.old)
        with self.assertRaisesRegex(ValueError, "parent DS"):
            self.run_check()

    def test_renew_before_expiry(self):
        self.live = zone(10, self.keys, self.old, 3600)
        with self.assertRaisesRegex(ValueError, "signature"):
            self.run_check()
        self.run_check(zone(11, self.keys, self.old))

    def test_tamper(self):
        self.live.replace_rdataset(APEX, dns.rdataset.from_text("IN", "NS", 300, "other.test."))
        with self.assertRaisesRegex(ValueError, "signature"):
            self.run_check()

    def test_serial(self):
        with self.assertRaisesRegex(ValueError, "serial"):
            self.run_check(zone(10, self.keys, self.old))
        self.live = zone(4294967295, self.keys, self.old)
        self.run_check(zone(0, self.keys, self.old))
