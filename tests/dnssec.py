"""DNSSEC checks for tests/dnssec.sh. Unbound on 15353 validates zones that
Ferman serves on 15354 (and child zones on 15355); Unbound on 15357 sees a
tampered copy served on 15356."""
import sys, socket
import dns.message, dns.query, dns.rdatatype, dns.rcode, dns.flags, dns.name

T = sys.argv[1]
fails = 0
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond:
        fails += 1

def resolver(name, typ, port=15353):
    q = dns.message.make_query(name, typ, want_dnssec=True, payload=4096)
    q.flags |= dns.flags.AD
    return dns.query.udp_with_fallback(q, '127.0.0.1', port=port, timeout=5)[0]

def secure(r):
    return bool(r.flags & dns.flags.AD)

def direct(name, typ, port=15354, do=True, tcp=False, payload=1232):
    q = dns.message.make_query(name, typ, want_dnssec=do, use_edns=0, payload=payload)
    f = dns.query.tcp if tcp else dns.query.udp
    return f(q, '127.0.0.1', port=port, timeout=5)

def types(section):
    return [(str(rs.name), dns.rdatatype.to_text(rs.rdtype)) for rs in section]

def sigs(section):
    return [dns.rdatatype.to_text(rs.covers) for rs in section if rs.rdtype == dns.rdatatype.RRSIG]

def addr(r):
    return [rd.address for rs in r.answer if rs.rdtype in (1, 28) for rd in rs]

# --- validated by Unbound: positive answers
for z in ('nsec.test', 'nsec3.test', 'optout.test'):
    r = resolver('www.' + z, 'A')
    ok(f'{z}: www A validates (secure)', r.rcode() == 0 and secure(r) and addr(r) == ['192.0.2.10'])
    r = resolver(z, 'DNSKEY')
    ok(f'{z}: DNSKEY validates', r.rcode() == 0 and secure(r))
for z in ('nsec.test', 'nsec3.test'):
    r = resolver('alias.' + z, 'A')
    ok(f'{z}: CNAME chain validates', r.rcode() == 0 and secure(r) and '192.0.2.10' in addr(r))
    r = resolver('mail.' + z, 'MX')
    ok(f'{z}: MX validates', r.rcode() == 0 and secure(r))
r = resolver('www.sec.nsec.test', 'A')
ok('secure delegation: child (other signer, Ed25519) validates through the parent DS', r.rcode() == 0 and secure(r) and addr(r) == ['192.0.2.20'])
r = resolver('www.nsec.test', 'A', port=15357)
ok('tampered record: the validator rejects it (SERVFAIL)', r.rcode() == dns.rcode.SERVFAIL)
r = resolver('mail.nsec.test', 'MX', port=15357)
ok('tampered zone: untouched records still validate', r.rcode() == 0 and secure(r))

# --- what Ferman sends
r = direct('www.nsec.test', 'A', do=False)
ok('no DO bit: no DNSSEC records at all', not sigs(r.answer + r.authority + r.additional) and r.ednsflags & dns.flags.DO == 0)
r = direct('www.nsec.test', 'A')
ok('DO bit: answer signed (3 keys, 3 signatures) and DO echoed', sigs(r.answer).count('A') == 1 and len([1 for rs in r.answer if rs.rdtype == 46 for _ in rs]) == 3 and r.ednsflags & dns.flags.DO)
r = direct('www.nsec.test', 'A', payload=4096)
ok('signed answer fits UDP', not r.flags & dns.flags.TC)
r = direct('nsec.test', 'DNSKEY')
ok('large DNSKEY answer is truncated over UDP', bool(r.flags & dns.flags.TC) and not r.answer)
r = direct('nsec.test', 'DNSKEY', tcp=True)
ok('... and complete over TCP (3 keys + 3 signatures)', sum(len(rs) for rs in r.answer if rs.rdtype == 48) == 3 and sum(len(rs) for rs in r.answer if rs.rdtype == 46) == 3)
r = direct('nsec.test', 'DNSKEY', do=False)
ok('DNSKEY without DO: keys only, fits', sum(len(rs) for rs in r.answer if rs.rdtype == 48) == 3 and not sigs(r.answer))
r = direct('sec.nsec.test', 'DS')
ok('DS answered by the parent, signed, even with the child served here', r.rcode() == 0 and r.flags & dns.flags.AA and ('sec.nsec.test.', 'DS') in types(r.answer) and 'DS' in sigs(r.answer))
r = direct('www.sec.nsec.test', 'A', port=15356)
ok('referral to a secure child carries the signed DS', not r.flags & dns.flags.AA and ('sec.nsec.test.', 'NS') in types(r.authority) and ('sec.nsec.test.', 'DS') in types(r.authority) and 'DS' in sigs(r.authority) and 'NS' not in sigs(r.authority))
r = direct('www.sec.nsec.test', 'A', port=15356, do=False)
ok('referral without DO has no DS', ('sec.nsec.test.', 'DS') not in types(r.authority))
r = direct('nsec.test', 'RRSIG', tcp=True)
ok('RRSIG query returns the signatures', len(r.answer) > 0 and all(rs.rdtype == 46 for rs in r.answer))
r = direct('nsec.test', 'ANY')
ok('ANY with DO returns one real, signed RRset', len([rs for rs in r.answer if rs.rdtype != 46]) == 1 and sigs(r.answer))
r = direct('nsec.test', 'ANY', do=False)
ok('ANY without DO is still the RFC 8482 HINFO', types(r.answer) == [('nsec.test.', 'HINFO')])
r = direct('www.insec.nsec.test', 'A')
ok('unsigned zone with DO: plain answer', r.rcode() == 0 and not sigs(r.answer))
# --- denial of existence, validated by Unbound
def txt(r):
    return [b''.join(rd.strings).decode() for rs in r.answer if rs.rdtype == 16 for rd in rs]

# Under NSEC3 opt-out, a proof whose next closer name falls in an opt-out
# span only shows that no signed name is there, so validators treat those
# answers as insecure (RFC 5155 9.2): right answer, no AD bit, never bogus.
def secure_or_optout(r, z):
    return secure(r) if z != 'optout.test' else r.rcode() != dns.rcode.SERVFAIL

for z in ('nsec.test', 'nsec3.test', 'optout.test'):
    r = resolver('nope.' + z, 'A')
    ok(f'{z}: NXDOMAIN validates', r.rcode() == dns.rcode.NXDOMAIN and secure_or_optout(r, z))
    r = resolver('nope.www.' + z, 'A')
    ok(f'{z}: NXDOMAIN below an existing name validates', r.rcode() == dns.rcode.NXDOMAIN and secure_or_optout(r, z))
    r = resolver('www.' + z, 'TXT')
    ok(f'{z}: NODATA validates', r.rcode() == 0 and not r.answer and secure(r))
    r = resolver('b.' + z, 'TXT')
    ok(f'{z}: NODATA at an empty non-terminal validates', r.rcode() == 0 and not r.answer and secure(r))
    r = resolver('foo.wild.' + z, 'TXT')
    ok(f'{z}: wildcard answer validates', r.rcode() == 0 and secure_or_optout(r, z) and txt(r) == ['from the wildcard'])
    r = resolver('two.labels.wild.' + z, 'TXT')
    ok(f'{z}: wildcard two labels down validates', r.rcode() == 0 and secure_or_optout(r, z) and txt(r) == ['from the wildcard'])
    r = resolver('foo.wild.' + z, 'A')
    ok(f'{z}: wildcard NODATA validates', r.rcode() == 0 and not r.answer and secure_or_optout(r, z))

r = resolver('www.insec.nsec.test', 'A')
ok('insecure delegation (NSEC proves no DS): answered, not validated, not bogus', r.rcode() == 0 and not secure(r) and addr(r) == ['192.0.2.30'])
r = resolver('www.insec.optout.test', 'A')
ok('insecure delegation under NSEC3 opt-out: answered, not bogus', r.rcode() == 0 and not secure(r) and addr(r) == ['192.0.2.40'])
r = resolver('insec.nsec.test', 'DS')
ok('DS NODATA from the parent validates', r.rcode() == 0 and not r.answer and secure(r))
r = resolver('nope.nsec.test', 'A', port=15357)
ok('tampered zone: denial for untouched names still validates', r.rcode() == dns.rcode.NXDOMAIN and secure(r))

# --- the proofs Ferman sends
def n3(section):
    return [rd for rs in section if rs.rdtype == 50 for rd in rs]
r = direct('nope.nsec.test', 'A', do=False)
ok('NXDOMAIN without DO: SOA only', types(r.authority) == [('nsec.test.', 'SOA')])
r = direct('www.ext.nsec.test', 'A')
ok('NSEC referral to an unsigned child: signed NSEC at the cut, no DS', ('ext.nsec.test.', 'NSEC') in types(r.authority) and 'NSEC' in sigs(r.authority) and ('ext.nsec.test.', 'DS') not in types(r.authority))
r = direct('www.ext.nsec3.test', 'A')
ok('NSEC3 referral to an unsigned child: matching NSEC3, signed', len(n3(r.authority)) == 1 and 'NSEC3' in sigs(r.authority))
for name in ('www.d1.optout.test', 'www.x.d2.optout.test'):
    r = direct(name, 'A')
    ok(f'opt-out referral ({name.split(".", 1)[1]}): closest provable encloser plus an opt-out span',
       not r.flags & dns.flags.AA and len(n3(r.authority)) == 2 and any(rd.flags & 1 for rd in n3(r.authority)))
r = direct('nope.nsec3.test', 'A')
ok('NSEC3 NXDOMAIN: closest encloser, next closer and wildcard, no duplicates', 2 <= len(n3(r.authority)) <= 3 and len(r.authority) == len(set((str(rs.name), rs.rdtype, rs.covers) for rs in r.authority)))
r = direct('insec.nsec.test', 'DS', tcp=True)
ok('DS NODATA answered from the parent zone with its NSEC', r.rcode() == 0 and ('nsec.test.', 'SOA') in types(r.authority) and ('insec.nsec.test.', 'NSEC') in types(r.authority))

import random
random.seed(7)
bad = 0
for i in range(600):
    z = random.choice(['nsec.test', 'nsec3.test', 'optout.test', 'sec.nsec.test'])
    labels = random.choice(['', 'www.', 'nope.', 'a.b.', 'b.', 'x.wild.', 'q.r.wild.', 'ext.', 'd1.', 'x.d2.', 'd2.', 'y.x.d2.', '*.wild.', 'insec.', 'sec.', 'z.sec.'])
    t = random.choice(['A', 'AAAA', 'TXT', 'NS', 'DS', 'DNSKEY', 'NSEC', 'NSEC3', 'RRSIG', 'ANY', 'SOA', 'MX', 'CNAME', 'TYPE999'])
    r = direct(labels + z, t, tcp=True)
    bad += r.rcode() == dns.rcode.SERVFAIL
ok('600 mixed DNSSEC queries over the signed zones: no server errors', bad == 0)

import dns.zone, dns.xfr
for z, f in (('nsec3.test', 'nsec3.signed'), ('optout.test', 'optout.signed')):
    got = dns.zone.from_xfr(dns.query.xfr('127.0.0.1', z, port=15354))
    want = dns.zone.from_file(f'{T}/{f}', z, relativize=True)
    ok(f'{z}: AXFR carries every signature and NSEC3 record', got == want)

print('FAILS', fails)
sys.exit(1 if fails else 0)
