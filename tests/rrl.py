"""Response rate limiting. usage: python3 tests/rrl.py PORT (server run with -rrl 10 -rrl-slip 2)"""
import dns.message, dns.query, socket, sys, time
P = int(sys.argv[1]); fails = 0
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond: fails += 1
def burst(name, n, t='A'):
    names = name if isinstance(name, list) else [name] * n
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.3)
    for nm in names:
        s.sendto(dns.message.make_query(nm, t).to_wire(), ('127.0.0.1', P))
    full = tc = 0
    try:
        while True:
            r = dns.message.from_wire(s.recv(4096))
            if r.flags & dns.flags.TC: tc += 1
            else: full += 1
    except socket.timeout:
        pass
    return full, tc
full, tc = burst('example.com', 100)
ok('100 identical queries at once: about 10 answered (got %d)' % full, 9 <= full <= 12)
ok('the rest: about half sent back truncated, half dropped (got %d truncated)' % tc, 40 <= tc <= 50)
full, tc = burst('www.example.com', 5)
ok('a different name has its own budget', full == 5)
full, tc = burst(['r%d.example.com' % i for i in range(40)], 0)
ok('random-subdomain NXDOMAIN flood shares one budget per zone (%d of 40 answered)' % full, full <= 12)
time.sleep(1.2)
full, tc = burst('example.com', 5)
ok('budget refills over time', full == 5)
m = dns.message.make_query('example.com', 'A')
r = dns.query.tcp(m, '127.0.0.1', port=P, timeout=2)
ok('TCP is never limited', r.answer)
sys.exit(fails)
