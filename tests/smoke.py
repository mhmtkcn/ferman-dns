import dns.message, dns.query, dns.rdatatype as T, dns.rcode as R, dns.flags as F, dns.name, socket, sys, os, signal, time, random, struct
S="127.0.0.1"; P=5354; fails=0
def q(name, t, tcp=False, edns=-1, **kw):
    m=dns.message.make_query(name, t, use_edns=edns, **kw)
    return (dns.query.tcp if tcp else dns.query.udp)(m, S, port=P, timeout=2)
def ok(label, cond):
    global fails
    print(('PASS ' if cond else 'FAIL ')+label)
    if not cond: fails+=1
AA=lambda r: bool(r.flags & F.AA)
r=q('example.com','A'); ok('apex A', r.rcode()==R.NOERROR and AA(r) and r.answer[0][0].address=='192.0.2.10' and not (r.flags&F.RA))
r=q('example.com','AAAA'); ok('apex AAAA', r.answer[0][0].address=='2001:db8::10')
r=q('ExAmPlE.CoM','SOA'); ok('SOA + case preserved', r.answer[0][0].serial==2026120401 and r.question[0].name.to_text()=='ExAmPlE.CoM.' and r.answer[0].name.to_text()=='ExAmPlE.CoM.')
r=q('example.com','NS'); ok('NS + additional', len(r.answer[0])==2 and len(r.additional)==2)
r=q('example.com','MX'); ok('MX + additional', r.answer[0][0].preference==10 and r.additional[0][0].address=='192.0.2.25')
r=q('example.com','CAA'); ok('CAA', r.answer[0][0].value==b'letsencrypt.org')
r=q('_sip._tcp.example.com','SRV'); ok('SRV', r.answer[0][0].port==5060 and r.answer[0][0].target.to_text()=='sip.example.com.')
r=q('nope.example.com','A'); ok('NXDOMAIN + SOA, neg ttl', r.rcode()==R.NXDOMAIN and AA(r) and r.authority[0].rdtype==T.SOA and r.authority[0].ttl==300)
r=q('ns1.example.com','AAAA'); ok('NODATA', r.rcode()==R.NOERROR and not r.answer and r.authority[0].rdtype==T.SOA)
r=q('deep.sub.example.com','A'); ok('empty non-terminal NODATA', r.rcode()==R.NOERROR and not r.answer and r.authority[0].rdtype==T.SOA)
r=q('x.deep.sub.example.com','A'); ok('below ENT NXDOMAIN', r.rcode()==R.NXDOMAIN)
r=q('Foo.apps.example.com','A'); ok('wildcard', r.answer[0][0].address=='192.0.2.80' and r.answer[0].name.to_text()=='Foo.apps.example.com.')
r=q('a.b.apps.example.com','A'); ok('wildcard multi-label', r.answer[0][0].address=='192.0.2.80')
r=q('foo.apps.example.com','MX'); ok('wildcard NODATA', r.rcode()==R.NOERROR and not r.answer)
r=q('apps.example.com','A'); ok('wildcard parent ENT', r.rcode()==R.NOERROR and not r.answer)
r=q('www.example.com','A'); ok('CNAME chase', len(r.answer)==2 and r.answer[0].rdtype==T.CNAME and r.answer[0].ttl==300 and r.answer[1][0].address=='192.0.2.10')
r=q('chain.example.com','AAAA'); ok('CNAME 2 hops', len(r.answer)==3 and r.answer[2].rdtype==T.AAAA)
r=q('www.example.com','CNAME'); ok('CNAME direct', len(r.answer)==1)
r=q('ext.example.com','A'); ok('CNAME out of zone', len(r.answer)==1 and r.rcode()==R.NOERROR and AA(r))
r=q('host.lab.example.com','A'); ok('referral + glue, no AA', not AA(r) and not r.answer and r.authority[0].rdtype==T.NS and r.authority[0].name.to_text()=='lab.example.com.' and r.additional[0][0].address=='203.0.113.1')
r=q('lab.example.com','NS'); ok('referral at cut', not AA(r) and not r.answer and r.authority[0].rdtype==T.NS)
r=q('google.com','A'); ok('REFUSED out of zone', r.rcode()==R.REFUSED and not AA(r))
r=q('com','NS'); ok('REFUSED parent', r.rcode()==R.REFUSED)
r=q('example.com','A',tcp=True); ok('TCP', r.answer[0][0].address=='192.0.2.10')
r=q('big.example.com','TXT'); ok('UDP 512 truncation', bool(r.flags&F.TC) and not r.answer)
r=q('big.example.com','TXT',edns=0,payload=4096); ok('EDNS still TC over 1232', bool(r.flags&F.TC) and r.edns==0 and r.payload==1232)
r=q('big.example.com','TXT',tcp=True); ok('TCP full rrset', len(r.answer[0])==40)
r=q('long.example.com','TXT',edns=0); ok('long TXT auto-split', b''.join(r.answer[0][0].strings)==b'k'*600 and len(r.answer[0][0].strings)==3)
r=q('example.com','A',edns=0); ok('EDNS OPT echoed', r.edns==0)
r=q('example.com','A'); ok('no OPT without EDNS', r.edns==-1)
r=q('example.com','A',edns=1); ok('BADVERS', r.rcode()==R.BADVERS)
r=q('example.com','ANY'); ok('ANY -> HINFO', r.answer[0].rdtype==T.HINFO)
r=q('svc.example.com',65); ok('generic TYPE65', r.answer[0].rdtype==65)
r=q('example.com','AXFR',tcp=True); ok('AXFR refused', r.rcode()==R.REFUSED)
m=dns.message.make_query('example.com','A'); m.set_opcode(5); r=dns.query.udp(m,S,port=P,timeout=2); ok('UPDATE -> NOTIMP', r.rcode()==R.NOTIMP)
# two queries on one TCP connection
s=socket.create_connection((S,P)); 
for n in ('example.com','ns1.example.com'):
    w=dns.message.make_query(n,'A').to_wire(); s.sendall(struct.pack('!H',len(w))+w)
    l=struct.unpack('!H',s.recv(2))[0]; r=dns.message.from_wire(s.recv(l))
ok('TCP pipelined', r.answer[0][0].address=='192.0.2.53'); s.close()
# robustness: garbage must not kill the server, responses must be ignored
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); random.seed(1)
base=dns.message.make_query('www.example.com','A',use_edns=0).to_wire()
for i in range(20000):
    b=bytearray(base)
    for _ in range(random.randint(1,4)): b[random.randrange(len(b))]=random.randrange(256)
    u.sendto(bytes(b[:random.randint(0,len(b))]) if i%3==0 else bytes(b),(S,P))
    if i%50==0: u.sendto(os.urandom(random.randint(0,80)),(S,P))
resp=dns.message.make_response(dns.message.make_query('example.com','A')).to_wire()
u.settimeout(0.3); 
try:
    while True: u.recv(4096)
except socket.timeout: pass
u.sendto(resp,(S,P))
try: u.recv(4096); ok('responses dropped', False)
except socket.timeout: ok('responses dropped', True)
r=q('example.com','A'); ok('alive after 20k fuzzed packets', r.rcode()==R.NOERROR)
# server identity (NSID, CHAOS)
import dns.edns
r=q('example.com','A',edns=0,options=[dns.edns.GenericOption(dns.edns.NSID, b'')])
ok('NSID returned when asked', any(o.otype==dns.edns.NSID and o.to_wire()==b'test-node' for o in r.options))
r=q('example.com','A',edns=0); ok('no NSID when not asked', not r.options)
r=q('id.server','TXT',rdclass='CH'); ok('CH TXT id.server', r.rcode()==R.NOERROR and r.answer and r.answer[0][0].strings==(b'test-node',) and r.answer[0].rdclass==3)
r=q('hostname.bind','TXT',rdclass='CH'); ok('CH TXT hostname.bind', r.answer and r.answer[0][0].strings==(b'test-node',))
r=q('version.bind','TXT',rdclass='CH'); ok('CH version.bind refused (no version leak)', r.rcode()==R.REFUSED)
# reload
pid=int(open(sys.argv[1]+'/pid').read()); zf=sys.argv[1]+'/zones/example.com.zone'; z=open(zf).read()
open(zf,'w').write(z.replace('2026120401','2026120402')+'new A 192.0.2.77\n'); os.kill(pid,signal.SIGHUP); time.sleep(0.3)
r=q('new.example.com','A'); ok('SIGHUP reload', r.answer and r.answer[0][0].address=='192.0.2.77')
open(zf,'w').write(z+'broken A not-an-ip\n'); os.kill(pid,signal.SIGHUP); time.sleep(0.3)
r=q('new.example.com','A'); ok('bad reload keeps old zones', r.answer and r.answer[0][0].address=='192.0.2.77')
print('FAILS',fails)
