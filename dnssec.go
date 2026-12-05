package main

import (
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

// Denial of existence. Filled in by the NSEC and NSEC3 code; a zone with
// neither gets no proofs.

func (z *zone) noDS(cut string) []rr                         { return nil }
func (z *zone) nxdomain(name, ce string) []rr                { return nil }
func (z *zone) wildcardAnswer(name, ce string) []rr          { return nil }
func (z *zone) nodata(name, owner string, qtype uint16) []rr { return nil }
