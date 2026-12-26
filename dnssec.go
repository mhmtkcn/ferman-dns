package main

import (
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- DNSSEC

// Ferman serves zones that were signed elsewhere (ldns-signzone,
// dnssec-signzone, Knot, OpenDNSSEC...). It never signs and never checks a
// signature: DNSKEY, RRSIG and DS records are kept as opaque bytes and
// handed out as they are. That keeps the server out of the cryptography, so
// a new signing algorithm, such as a post-quantum one, needs no change here.
//
// What it does do is pick the right records for each answer when the client
// sets the DO bit (RFC 3225, RFC 4035 section 3): signatures for every
// RRset, DS records at delegations, served from the parent side.

var base32hex = base32.HexEncoding.WithPadding(base32.NoPadding)

// mnemonics for RRSIG "type covered" and NSEC/NSEC3 type bitmaps, which can
// name any type, not just the ones Ferman can parse.
var typeMnemonics = map[string]uint16{
	"A": 1, "NS": 2, "MD": 3, "MF": 4, "CNAME": 5, "SOA": 6, "MB": 7, "MG": 8,
	"MR": 9, "NULL": 10, "WKS": 11, "PTR": 12, "HINFO": 13, "MINFO": 14, "MX": 15,
	"TXT": 16, "RP": 17, "AFSDB": 18, "X25": 19, "ISDN": 20, "RT": 21, "NSAP": 22,
	"NSAP-PTR": 23, "SIG": 24, "KEY": 25, "PX": 26, "GPOS": 27, "AAAA": 28,
	"LOC": 29, "NXT": 30, "EID": 31, "NIMLOC": 32, "SRV": 33, "ATMA": 34,
	"NAPTR": 35, "KX": 36, "CERT": 37, "A6": 38, "DNAME": 39, "SINK": 40,
	"APL": 42, "DS": 43, "SSHFP": 44, "IPSECKEY": 45, "RRSIG": 46, "NSEC": 47,
	"DNSKEY": 48, "DHCID": 49, "NSEC3": 50, "NSEC3PARAM": 51, "TLSA": 52,
	"SMIMEA": 53, "HIP": 55, "NINFO": 56, "RKEY": 57, "TALINK": 58, "CDS": 59,
	"CDNSKEY": 60, "OPENPGPKEY": 61, "CSYNC": 62, "ZONEMD": 63, "SVCB": 64,
	"HTTPS": 65, "SPF": 99, "UINFO": 100, "UID": 101, "GID": 102, "UNSPEC": 103,
	"NID": 104, "L32": 105, "L64": 106, "LP": 107, "EUI48": 108, "EUI64": 109,
	"URI": 256, "CAA": 257, "AVC": 258, "DOA": 259, "AMTRELAY": 260,
	"TA": 32768, "DLV": 32769,
}

func typeNumber(s string) (uint16, error) {
	u := strings.ToUpper(s)
	if t, ok := typeMnemonics[u]; ok {
		return t, nil
	}
	if strings.HasPrefix(u, "TYPE") {
		if v, err := strconv.ParseUint(u[4:], 10, 16); err == nil {
			return uint16(v), nil
		}
	}
	return 0, fmt.Errorf("unknown record type %q", s)
}

// numbers parses unsigned fields of the given bit sizes into wire format.
func numbers(a []token, bits ...int) ([]byte, error) {
	var out []byte
	for i, b := range bits {
		v, err := strconv.ParseUint(a[i].s, 10, b)
		if err != nil {
			return nil, fmt.Errorf("bad %d-bit number %q", b, a[i].s)
		}
		if b == 8 {
			out = append(out, byte(v))
		} else {
			out = binary.BigEndian.AppendUint16(out, uint16(v))
		}
	}
	return out, nil
}

// joined glues base64 or hex that a signer split over several tokens.
func joined(a []token) string {
	var b strings.Builder
	for _, t := range a {
		b.WriteString(t.s)
	}
	return b.String()
}

// sigTime reads an RRSIG time: YYYYMMDDHHmmSS in UTC, or seconds since 1970.
// Either way it is stored modulo 2^32 (RFC 4034 3.1.5).
func sigTime(s string) (uint32, error) {
	if len(s) == 14 {
		t, err := time.Parse("20060102150405", s)
		if err != nil {
			return 0, fmt.Errorf("bad RRSIG time %q", s)
		}
		return uint32(t.Unix()), nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad RRSIG time %q", s)
	}
	return uint32(v), nil
}

// typeBitmap encodes the type list of an NSEC or NSEC3 record (RFC 4034 4.1.2).
func typeBitmap(a []token) ([]byte, error) {
	var windows [256][32]byte
	var used [256]int
	for _, t := range a {
		n, err := typeNumber(t.s)
		if err != nil {
			return nil, err
		}
		w, b := n>>8, n&0xFF
		windows[w][b/8] |= 0x80 >> (b % 8)
		used[w] = max(used[w], int(b/8)+1)
	}
	var out []byte
	for w := range windows {
		if used[w] > 0 {
			out = append(out, byte(w), byte(used[w]))
			out = append(out, windows[w][:used[w]]...)
		}
	}
	return out, nil
}

// covered is the type an RRSIG signs.
func covered(sig rr) uint16 { return binary.BigEndian.Uint16(sig.data) }

// sigsFor returns the signatures over name's RRset of type t, renamed to
// owner (which differs for wildcard answers) and with the TTL of the set.
func (z *zone) sigsFor(name string, t uint16, owner string, ttl uint32) []rr {
	ss := z.sigs[name][t]
	if len(ss) == 0 {
		return nil
	}
	out := make([]rr, len(ss))
	for i, s := range ss {
		s.name = owner
		s.ttl = min(s.ttl, ttl)
		out[i] = s
	}
	return out
}

// withSigs appends set and, when do is set, its signatures.
func (z *zone) withSigs(out, set []rr, name, owner string, do bool) []rr {
	for _, r := range set {
		r.name = owner
		out = append(out, r)
	}
	if do && len(set) > 0 {
		out = append(out, z.sigsFor(name, set[0].typ, owner, set[0].ttl)...)
	}
	return out
}

type nsec3Rec struct {
	rr
	hash string // first label of the owner: the base32hex hash, lowercase
	sigs []rr
}

type nsec3Param struct {
	salt []byte
	iter uint16
}

// addSig files an RRSIG under its owner and covered type, unless it is a
// duplicate. Signatures over the same RRset share one TTL.
func (z *zone) addSig(r rr) bool {
	if covered(r) == typeNSEC3 {
		return true // attached to its NSEC3 record in indexDNSSEC
	}
	m := z.sigs[r.name]
	if m == nil {
		m = map[uint16][]rr{}
		z.sigs[r.name] = m
	}
	t := covered(r)
	for _, o := range m[t] {
		if string(o.data) == string(r.data) {
			return false
		}
	}
	if len(m[t]) > 0 {
		r.ttl = m[t][0].ttl
	}
	m[t] = append(m[t], r)
	return true
}

// indexDNSSEC prepares a signed zone for answering: notes that it is signed
// and sorts the NSEC and NSEC3 chains used for denial of existence.
func (z *zone) indexDNSSEC() error {
	// Enforce RFC 9276 at zone load.
	// Never accept a chain whose parameters require attacker-triggered
	// repeated hashing on the synchronous UDP query path.
	for _, p := range z.recs[z.apex][typeNSEC3PARAM] {
		if len(p.data) < 5 || binary.BigEndian.Uint16(p.data[2:4]) != 0 {
			return fmt.Errorf("%s: NSEC3PARAM must use zero extra iterations (RFC 9276)", z.apex)
		}
	}
	for _, n := range z.nsec3 {
		if len(n.data) < 5 || binary.BigEndian.Uint16(n.data[2:4]) != 0 {
			return fmt.Errorf("%s: NSEC3 must use zero extra iterations (RFC 9276)", n.name)
		}
	}
	z.signed = len(z.recs[z.apex][typeDNSKEY]) > 0
	for name, sets := range z.recs {
		if len(sets[typeNSEC]) > 0 {
			z.nsec = append(z.nsec, name)
		}
	}
	sort.Slice(z.nsec, func(i, j int) bool { return canonicalLess(z.nsec[i], z.nsec[j]) })

	if p := z.recs[z.apex][typeNSEC3PARAM]; len(p) > 0 {
		d := p[0].data
		if d[0] == 1 && len(d) >= 5 && len(d) >= 5+int(d[4]) { // SHA-1, the only hash defined
			z.n3 = &nsec3Param{iter: binary.BigEndian.Uint16(d[2:]), salt: d[5 : 5+int(d[4])]}
		}
	}
	if z.n3 == nil && len(z.nsec3) > 0 { // no NSEC3PARAM: take the chain's own parameters
		d := z.nsec3[0].data
		if d[0] == 1 && len(d) >= 5+int(d[4]) {
			z.n3 = &nsec3Param{iter: binary.BigEndian.Uint16(d[2:]), salt: d[5 : 5+int(d[4])]}
		}
	}
	n3sigs := map[string][]rr{}
	for _, s := range z.dnssec {
		if s.typ == typeRRSIG && covered(s) == typeNSEC3 {
			n3sigs[s.name] = append(n3sigs[s.name], s)
		}
	}
	for i := range z.nsec3 {
		n := &z.nsec3[i]
		if n.name == z.apex || parent(n.name) != z.apex {
			return fmt.Errorf("%s: NSEC3 owner must be a hash directly below the apex", n.name)
		}
		n.hash = n.name[:strings.IndexByte(n.name, '.')]
		n.sigs = n3sigs[n.name]
		for j := range n.sigs {
			n.sigs[j].ttl = n.ttl
		}
	}
	sort.Slice(z.nsec3, func(i, j int) bool { return z.nsec3[i].hash < z.nsec3[j].hash })
	return nil
}

// canonicalLess orders names as DNSSEC does (RFC 4034 6.1): label by label
// from the right, each label compared as lowercase bytes.
func canonicalLess(a, b string) bool {
	la, lb := labels(a), labels(b)
	for i := 0; i < len(la) && i < len(lb); i++ {
		x, y := la[len(la)-1-i], lb[len(lb)-1-i]
		if x != y {
			return x < y
		}
	}
	return len(la) < len(lb)
}

func labels(n string) []string {
	if n == "." || n == "" {
		return nil
	}
	return strings.Split(n[:len(n)-1], ".")
}

// ---------------------------------------------------------------- denial

// Authenticated denial of existence (RFC 4035 3.1.3, RFC 5155 7.2): the
// NSEC or NSEC3 records, with their signatures, that let a validator check
// a negative answer. They come from the signer; Ferman only picks the right
// ones. NSEC3 needs the owner names hashed, with SHA-1 as RFC 5155 defines.

type proof struct {
	z    *zone
	out  []rr
	seen map[string]bool
}

func (z *zone) proof() *proof { return &proof{z: z, seen: map[string]bool{}} }

// nsecAt adds the NSEC record owned by name.
func (p *proof) nsecAt(name string) bool {
	set := p.z.recs[name][typeNSEC]
	if len(set) == 0 {
		return false
	}
	if !p.seen[name] {
		p.seen[name] = true
		p.out = p.z.withSigs(p.out, set, name, name, true)
	}
	return true
}

// nsecCover adds the NSEC record whose span covers name: the last owner
// before it in canonical order, wrapping around to the end of the chain.
func (p *proof) nsecCover(name string) {
	ns := p.z.nsec
	if len(ns) == 0 {
		return
	}
	i := sort.Search(len(ns), func(i int) bool { return !canonicalLess(ns[i], name) }) - 1
	if i < 0 {
		i = len(ns) - 1
	}
	p.nsecAt(ns[i])
}

func (z *zone) hash(name string) string {
	h := sha1.New()
	h.Write(wireName(name))
	h.Write(z.n3.salt)
	d := h.Sum(nil)
	for i := 0; i < int(z.n3.iter); i++ {
		h.Reset()
		h.Write(d)
		h.Write(z.n3.salt)
		d = h.Sum(d[:0])
	}
	return strings.ToLower(base32hex.EncodeToString(d))
}

func (p *proof) nsec3Add(n *nsec3Rec) {
	if p.seen[n.name] {
		return
	}
	p.seen[n.name] = true
	p.out = append(p.out, n.rr)
	p.out = append(p.out, n.sigs...)
}

// nsec3Match adds the NSEC3 record for name, if there is one.
func (p *proof) nsec3Match(name string) bool {
	h := p.z.hash(name)
	n3 := p.z.nsec3
	i := sort.Search(len(n3), func(i int) bool { return n3[i].hash >= h })
	if i < len(n3) && n3[i].hash == h {
		p.nsec3Add(&n3[i])
		return true
	}
	return false
}

// nsec3Cover adds the NSEC3 record whose span covers name's hash.
func (p *proof) nsec3Cover(name string) {
	h := p.z.hash(name)
	n3 := p.z.nsec3
	i := sort.Search(len(n3), func(i int) bool { return n3[i].hash >= h }) - 1
	if i < 0 {
		i = len(n3) - 1
	}
	p.nsec3Add(&n3[i])
}

// closestEncloser adds the closest encloser proof for name (RFC 5155
// 7.2.1): the NSEC3 matching the nearest ancestor that has one, and the one
// covering the next name down. Under opt-out, empty non-terminals that lead
// only to unsigned delegations have no NSEC3, so this is the closest
// provable encloser. It returns that encloser.
func (p *proof) closestEncloser(name string) string {
	prev := ""
	for n := name; ; n = parent(n) {
		if p.nsec3Match(n) {
			if prev != "" {
				p.nsec3Cover(prev)
			}
			return n
		}
		if n == p.z.apex {
			return n
		}
		prev = n
	}
}

func wildcardOf(ce string) string {
	if ce == "." {
		return "*."
	}
	return "*." + ce
}

func (z *zone) nsec3ok() bool { return z.n3 != nil && len(z.nsec3) > 0 }

// noDS proves that a delegation has no DS: the child is unsigned.
func (z *zone) noDS(cut string) []rr {
	p := z.proof()
	switch {
	case z.nsec3ok():
		if !p.nsec3Match(cut) {
			p.closestEncloser(cut) // opt-out: covered by an opt-out span
		}
	default:
		p.nsecAt(cut)
	}
	return p.out
}

// nxdomain proves name does not exist and no wildcard could have made it.
// ce is its closest encloser in the zone.
func (z *zone) nxdomain(name, ce string) []rr {
	p := z.proof()
	switch {
	case z.nsec3ok():
		pce := p.closestEncloser(name)
		p.nsec3Cover(wildcardOf(pce))
	default:
		p.nsecCover(name)
		p.nsecCover(wildcardOf(ce))
	}
	return p.out
}

// wildcardAnswer proves the exact name does not exist, for an answer that
// a wildcard at ce produced. The RRSIG label count tells the validator
// which wildcard; the proof shows nothing closer matched.
func (z *zone) wildcardAnswer(name, ce string) []rr {
	p := z.proof()
	switch {
	case z.nsec3ok():
		next := name
		for parent(next) != ce {
			next = parent(next)
		}
		p.nsec3Cover(next)
	default:
		p.nsecCover(name)
	}
	return p.out
}

// nodata proves name has no record of type qtype. owner differs from name
// when the name came from a wildcard.
func (z *zone) nodata(name, owner string, qtype uint16) []rr {
	p := z.proof()
	wild := owner != name
	switch {
	case z.nsec3ok():
		if wild {
			p.closestEncloser(name)
			p.nsec3Match(owner)
		} else if !p.nsec3Match(name) {
			// an empty non-terminal or unsigned delegation left out by opt-out
			p.closestEncloser(name)
		}
	default:
		if wild {
			p.nsecCover(name)
			p.nsecAt(owner)
		} else if !p.nsecAt(name) {
			p.nsecCover(name) // empty non-terminal: no NSEC of its own
		}
	}
	return p.out
}
