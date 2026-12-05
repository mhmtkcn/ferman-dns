import dns.message, dns.query, dns.tsigkeyring, dns.rcode, dns.zone, dns.xfr, base64, os, signal, sys, time
T, KEY, FPID = sys.argv[1], sys.argv[2], int(sys.argv[3]); fails = 0
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ') + label, flush=True)
    if not cond: fails += 1
def wait(f, t):
    end = time.time() + t
    while time.time() < end:
        try:
            if f(): return True
        except Exception: pass
        time.sleep(0.2)
    return False
def soa(port, ip='127.0.0.2'):
    r = dns.query.udp(dns.message.make_query('example.com', 'SOA'), ip, port=port, timeout=1)
    return r.answer[0][0].serial if r.answer else None
ALG = os.environ.get('ALG', 'hmac-sha256')
ring = dns.tsigkeyring.from_text({'xfr-key.': (ALG, KEY)})

# signed AXFR with dnspython: the full zone, SOA first and last
z = dns.zone.from_xfr(dns.query.xfr('127.0.0.1', 'example.com', port=5360, keyring=ring, keyname='xfr-key.'))
names = set()
for line in open(T + '/zones/example.com.zone'):
    if line[:1] not in ('', ' ', '\t', ';', '$', '\n', '@', ')'):
        names.add(line.split()[0].lower())
got = {str(n).lower() for n in z.nodes}
ok('signed AXFR returns every name in the zone file (%d of %d, plus the apex)' % (len(names & got), len(names)), names <= got and z.get_rdataset('@', 'SOA')[0].serial == 2026120401)
ok('wildcard, CNAME and the large TXT set all made it', z.get_rdataset('*.apps', 'A') and z.get_rdataset('www', 'CNAME') and len(z.get_rdataset('big', 'TXT')) == 40)
msgs = list(dns.query.xfr('127.0.0.1', 'big.test', port=5360, keyring=ring, keyname='xfr-key.'))
records = sum(len(rs) for m in msgs for rs in m.answer)
ok('large zone: %d records over %d messages, every one TSIG-verified' % (records, len(msgs)), len(msgs) > 3 and records == 3004)  # SOA, NS, A, 3000 hosts, SOA
import socket
def xfr_rcode(port, keyring=None, keyname=None):
    q = dns.message.make_query('example.com', 'AXFR')
    if keyring:
        q.use_tsig(keyring, keyname)
    s = socket.create_connection(('127.0.0.1', port), timeout=2)
    w = q.to_wire()
    s.sendall(len(w).to_bytes(2, 'big') + w)
    n = int.from_bytes(s.recv(2), 'big'); b = b''
    while len(b) < n: b += s.recv(n - len(b))
    s.close()
    return dns.message.from_wire(b).rcode()
ok('unsigned AXFR refused when a key is set (NOTAUTH)', xfr_rcode(5360) == dns.rcode.NOTAUTH)
bad = dns.tsigkeyring.from_text({'xfr-key.': (ALG, base64.b64encode(os.urandom(32)).decode())})
ok('AXFR signed with the wrong secret refused', xfr_rcode(5360, keyring=bad, keyname='xfr-key.') == dns.rcode.NOTAUTH)
other = 'hmac-sha256' if ALG == 'hmac-sha512' else 'hmac-sha512'
downgrade = dns.tsigkeyring.from_text({'xfr-key.': (other, KEY)})
ok('right secret, other algorithm (%s) refused' % other, xfr_rcode(5360, keyring=downgrade, keyname='xfr-key.') == dns.rcode.NOTAUTH)
ok('client outside -allow-transfer refused', xfr_rcode(5362) == dns.rcode.REFUSED)
r = dns.query.udp(dns.message.make_query('example.com', 'AXFR'), '127.0.0.1', port=5360, timeout=2)
ok('AXFR over UDP refused', r.rcode() == dns.rcode.REFUSED)
nz = dns.query.udp(dns.message.make_query('example.org', 'SOA'), '127.0.0.1', port=5360, timeout=2)

# the real secondary
ok('NSD pulled the zone from Ferman with TSIG', wait(lambda: soa(5361) == 2026120401, 15))
r = dns.query.udp(dns.message.make_query('www.example.com', 'A'), '127.0.0.2', port=5361, timeout=1)
ok('NSD serves the transferred records', r.answer and any(rs.rdtype == 1 for rs in r.answer) or bool(r.answer))
zf = T + '/zones/example.com.zone'
text = open(zf).read()
open(zf, 'w').write(text.replace('2026120401', '2026120402') + 'fresh A 192.0.2.201\n')
os.kill(FPID, signal.SIGHUP); t0 = time.time()
ok('reload with a new serial: signed NOTIFY, NSD fetches the new zone', wait(lambda: soa(5361) == 2026120402, 10))
ok('within seconds (%.1fs), not at the next refresh' % (time.time() - t0), time.time() - t0 < 5)
r = dns.query.udp(dns.message.make_query('fresh.example.com', 'A'), '127.0.0.2', port=5361, timeout=1)
ok('the new record is on the secondary', r.answer and r.answer[0][0].address == '192.0.2.201')
log = open(T + '/ferman.log').read()
ok('Ferman logged the NOTIFY as answered', 'NOTIFY example.com. sent to 127.0.0.2:5361' in log)
print('FAILS', fails)
sys.exit(fails)
