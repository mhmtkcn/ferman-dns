// Ferman DNS - a small authoritative-only DNS server.
//
// One static binary, no dependencies outside the Go standard library.
// Serves RFC 1035 zone files over UDP and TCP, including externally signed
// DNSSEC zones and zone transfers. No recursion or recursive caching.
// See README.md.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const (
	typeA          = 1
	typeNS         = 2
	typeCNAME      = 5
	typeSOA        = 6
	typePTR        = 12
	typeHINFO      = 13
	typeMX         = 15
	typeTXT        = 16
	typeAAAA       = 28
	typeSRV        = 33
	typeOPT        = 41
	typeDS         = 43
	typeRRSIG      = 46
	typeNSEC       = 47
	typeDNSKEY     = 48
	typeNSEC3      = 50
	typeNSEC3PARAM = 51
	typeCDS        = 59
	typeCDNSKEY    = 60
	typeIXFR       = 251
	typeAXFR       = 252
	typeANY        = 255
	typeCAA        = 257

	rcNoError  = 0
	rcFormErr  = 1
	rcServFail = 2
	rcNXDomain = 3
	rcNotImp   = 4
	rcRefused  = 5
	rcBadVers  = 16

	maxUDPPayload = 1232 // largest UDP answer we send, per DNS Flag Day 2020
	maxCNAMEHops  = 8
)

var typeByName = map[string]uint16{
	"A": typeA, "NS": typeNS, "CNAME": typeCNAME, "SOA": typeSOA, "PTR": typePTR,
	"MX": typeMX, "TXT": typeTXT, "AAAA": typeAAAA, "SRV": typeSRV, "CAA": typeCAA,
	"DS": typeDS, "RRSIG": typeRRSIG, "NSEC": typeNSEC, "DNSKEY": typeDNSKEY,
	"NSEC3": typeNSEC3, "NSEC3PARAM": typeNSEC3PARAM, "CDS": typeCDS, "CDNSKEY": typeCDNSKEY,
}

// rr is one resource record. Names are lowercase, fully qualified, with a
// trailing dot. data is the rdata in uncompressed wire format.
type rr struct {
	name   string
	typ    uint16
	ttl    uint32
	data   []byte
	target string // name inside the rdata (NS, CNAME, PTR, MX, SRV), if any
	class  uint16 // 0 means IN
}

type zone struct {
	apex    string
	soa     rr // SOA with the negative-caching TTL, used in NXDOMAIN/NODATA
	recs    map[string]map[uint16][]rr
	nodes   map[string]bool // every name that exists, including empty non-terminals
	hasCuts bool            // zone contains delegations

	// DNSSEC, for zones signed elsewhere. Signatures are served as they are
	// and never checked or interpreted here, so any signing algorithm works,
	// including post-quantum ones not yet defined.
	signed bool                       // the apex has a DNSKEY
	sigs   map[string]map[uint16][]rr // RRSIGs by owner and covered type
	dnssec []rr                       // RRSIGs and NSEC3 records, for AXFR
	nsec   []string                   // owners of NSEC records, canonical order
	nsec3  []nsec3Rec                 // NSEC3 records, by hashed owner
	n3     *nsec3Param                // hashing parameters, if the zone uses NSEC3
}

type zoneSet map[string]*zone

var current atomic.Pointer[zoneSet]

// ---------------------------------------------------------------- names

// parent returns the name one label up, or "" for the root.
func parent(n string) string {
	if n == "." {
		return ""
	}
	i := strings.IndexByte(n, '.')
	if i == len(n)-1 {
		return "."
	}
	return n[i+1:]
}

func inZone(name, apex string) bool {
	return name == apex || apex == "." || strings.HasSuffix(name, "."+apex)
}

func findZone(zs zoneSet, name string) *zone {
	for n := name; n != ""; n = parent(n) {
		if z, ok := zs[n]; ok {
			return z
		}
	}
	return nil
}

// absName turns a zone-file name into a lowercase FQDN.
func absName(s, origin string) (string, error) {
	if s == "@" {
		if origin == "" {
			return "", errors.New("@ used with no origin")
		}
		return origin, nil
	}
	s = strings.ToLower(s)
	if !strings.HasSuffix(s, ".") {
		if origin == "" {
			return "", fmt.Errorf("relative name %q with no origin", s)
		}
		if origin == "." {
			s += "."
		} else {
			s += "." + origin
		}
	}
	if s == "." {
		return s, nil
	}
	if len(s) > 254 {
		return "", fmt.Errorf("name %q too long", s)
	}
	for _, l := range strings.Split(s[:len(s)-1], ".") {
		if len(l) == 0 || len(l) > 63 {
			return "", fmt.Errorf("bad label length in name %q", s)
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; c < 0x21 || c > 0x7e || c == '\\' {
				return "", fmt.Errorf("unsupported character in name %q (use punycode for IDNs)", s)
			}
		}
	}
	return s, nil
}

func wireName(n string) []byte {
	out := make([]byte, 0, len(n)+1)
	for n != "." && n != "" {
		i := strings.IndexByte(n, '.')
		out = append(out, byte(i))
		out = append(out, n[:i]...)
		n = n[i+1:]
	}
	return append(out, 0)
}

// ---------------------------------------------------------------- zone files

type token struct {
	s      string
	quoted bool
}

type entry struct {
	toks       []token
	blankOwner bool
	line       int
}

// lex splits a zone file into logical entries, handling comments, quoted
// strings and parentheses for multi-line records.
func lex(data string) ([]entry, error) {
	var out []entry
	var cur entry
	line, depth, lineStart := 1, 0, true
	push := func(t token) {
		if len(cur.toks) == 0 {
			cur.line = line
		}
		cur.toks = append(cur.toks, t)
	}
	for i := 0; i < len(data); {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
			if depth == 0 {
				if len(cur.toks) > 0 {
					out = append(out, cur)
				}
				cur = entry{}
				lineStart = true
			}
			continue
		case c == ' ' || c == '\t' || c == '\r':
			if lineStart && depth == 0 {
				cur.blankOwner = true
			}
			i++
		case c == ';':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == '(':
			depth++
			i++
		case c == ')':
			if depth--; depth < 0 {
				return nil, fmt.Errorf("line %d: unbalanced ')'", line)
			}
			i++
		case c == '"':
			var sb []byte
			i++
			for {
				if i >= len(data) || data[i] == '\n' {
					return nil, fmt.Errorf("line %d: unterminated quoted string", line)
				}
				if data[i] == '"' {
					i++
					break
				}
				if data[i] == '\\' && i+1 < len(data) {
					if i+3 < len(data) && isDigit(data[i+1]) && isDigit(data[i+2]) && isDigit(data[i+3]) {
						v, _ := strconv.Atoi(data[i+1 : i+4])
						if v > 255 {
							return nil, fmt.Errorf("line %d: bad \\DDD escape", line)
						}
						sb = append(sb, byte(v))
						i += 4
						continue
					}
					sb = append(sb, data[i+1])
					i += 2
					continue
				}
				sb = append(sb, data[i])
				i++
			}
			push(token{string(sb), true})
		default:
			j := i
			for j < len(data) && !strings.ContainsRune(" \t\r\n;()\"", rune(data[j])) {
				if data[j] == '\\' && j+1 < len(data) {
					j++
				}
				j++
			}
			push(token{data[i:j], false})
			i = j
		}
		lineStart = false
	}
	if depth != 0 {
		return nil, errors.New("unbalanced '(' at end of file")
	}
	if len(cur.toks) > 0 {
		out = append(out, cur)
	}
	return out, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// parseTTL accepts seconds or BIND-style units: 300, 1h, 1h30m, 2d, 1w.
func parseTTL(s string) (uint32, error) {
	if s == "" || !isDigit(s[0]) {
		return 0, fmt.Errorf("bad TTL %q", s)
	}
	var total, n uint64
	have := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isDigit(c) {
			n = n*10 + uint64(c-'0')
			have = true
		} else {
			var m uint64
			switch c | 0x20 {
			case 's':
				m = 1
			case 'm':
				m = 60
			case 'h':
				m = 3600
			case 'd':
				m = 86400
			case 'w':
				m = 604800
			default:
				return 0, fmt.Errorf("bad TTL %q", s)
			}
			if !have {
				return 0, fmt.Errorf("bad TTL %q", s)
			}
			total += n * m
			n, have = 0, false
		}
		if n > 1<<31 || total > 1<<31 {
			return 0, fmt.Errorf("TTL %q too large", s)
		}
	}
	total += n
	if total > 1<<31-1 {
		return 0, fmt.Errorf("TTL %q too large", s)
	}
	return uint32(total), nil
}

func u16arg(s string) ([]byte, error) {
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("bad 16-bit number %q", s)
	}
	return []byte{byte(v >> 8), byte(v)}, nil
}

func makeRR(owner, typ string, ttl uint32, a []token, origin string) (rr, error) {
	r := rr{name: owner, ttl: ttl}
	need := func(n int) error {
		if len(a) != n {
			return fmt.Errorf("%s needs %d field(s), got %d", typ, n, len(a))
		}
		return nil
	}
	var err error
	switch typ {
	case "A", "AAAA":
		if err = need(1); err != nil {
			return r, err
		}
		ip, e := netip.ParseAddr(a[0].s)
		if e != nil || ip.Zone() != "" || (typ == "A") != ip.Is4() || ip.Is4In6() {
			return r, fmt.Errorf("bad %s address %q", typ, a[0].s)
		}
		r.data = ip.AsSlice()
	case "NS", "CNAME", "PTR":
		if err = need(1); err != nil {
			return r, err
		}
		if r.target, err = absName(a[0].s, origin); err != nil {
			return r, err
		}
		r.data = wireName(r.target)
	case "MX":
		if err = need(2); err != nil {
			return r, err
		}
		if r.data, err = u16arg(a[0].s); err != nil {
			return r, err
		}
		if r.target, err = absName(a[1].s, origin); err != nil {
			return r, err
		}
		r.data = append(r.data, wireName(r.target)...)
	case "SRV":
		if err = need(4); err != nil {
			return r, err
		}
		for _, t := range a[:3] {
			b, e := u16arg(t.s)
			if e != nil {
				return r, e
			}
			r.data = append(r.data, b...)
		}
		if r.target, err = absName(a[3].s, origin); err != nil {
			return r, err
		}
		r.data = append(r.data, wireName(r.target)...)
	case "TXT":
		if len(a) == 0 {
			return r, errors.New("TXT needs at least one string")
		}
		for _, t := range a {
			s := t.s
			for { // strings longer than 255 bytes are split automatically
				n := min(len(s), 255)
				r.data = append(r.data, byte(n))
				r.data = append(r.data, s[:n]...)
				if s = s[n:]; s == "" {
					break
				}
			}
		}
		if len(r.data) > 65000 {
			return r, errors.New("TXT record too large")
		}
	case "CAA":
		if err = need(3); err != nil {
			return r, err
		}
		fl, e := strconv.ParseUint(a[0].s, 10, 8)
		if e != nil || len(a[1].s) == 0 || len(a[1].s) > 255 {
			return r, errors.New("bad CAA flags or tag")
		}
		r.data = append([]byte{byte(fl), byte(len(a[1].s))}, strings.ToLower(a[1].s)...)
		r.data = append(r.data, a[2].s...)
	case "SOA":
		if err = need(7); err != nil {
			return r, err
		}
		for _, t := range a[:2] {
			n, e := absName(t.s, origin)
			if e != nil {
				return r, e
			}
			r.data = append(r.data, wireName(n)...)
		}
		serial, e := strconv.ParseUint(a[2].s, 10, 32)
		if e != nil {
			return r, fmt.Errorf("bad SOA serial %q", a[2].s)
		}
		r.data = binary.BigEndian.AppendUint32(r.data, uint32(serial))
		for _, t := range a[3:] {
			v, e := parseTTL(t.s)
			if e != nil {
				return r, e
			}
			r.data = binary.BigEndian.AppendUint32(r.data, v)
		}
	case "DS", "CDS":
		if len(a) < 4 {
			return r, fmt.Errorf("%s needs key tag, algorithm, digest type and digest", typ)
		}
		if r.data, err = numbers(a[:3], 16, 8, 8); err != nil {
			return r, err
		}
		d, e := hex.DecodeString(joined(a[3:]))
		if e != nil {
			return r, fmt.Errorf("bad %s digest", typ)
		}
		r.data = append(r.data, d...)
	case "DNSKEY", "CDNSKEY":
		if len(a) < 4 {
			return r, fmt.Errorf("%s needs flags, protocol, algorithm and key", typ)
		}
		if r.data, err = numbers(a[:3], 16, 8, 8); err != nil {
			return r, err
		}
		k, e := base64.StdEncoding.DecodeString(joined(a[3:]))
		if e != nil {
			return r, fmt.Errorf("bad %s key: %v", typ, e)
		}
		r.data = append(r.data, k...)
	case "RRSIG":
		if len(a) < 9 {
			return r, errors.New("RRSIG needs 9 fields")
		}
		cov, e := typeNumber(a[0].s)
		if e != nil {
			return r, e
		}
		r.data = binary.BigEndian.AppendUint16(nil, cov)
		b, e := numbers(a[1:3], 8, 8)
		if e != nil {
			return r, e
		}
		r.data = append(r.data, b...)
		ottl, e := strconv.ParseUint(a[3].s, 10, 32)
		if e != nil {
			return r, fmt.Errorf("bad RRSIG original TTL %q", a[3].s)
		}
		r.data = binary.BigEndian.AppendUint32(r.data, uint32(ottl))
		for _, t := range a[4:6] {
			v, e := sigTime(t.s)
			if e != nil {
				return r, e
			}
			r.data = binary.BigEndian.AppendUint32(r.data, v)
		}
		if b, e = numbers(a[6:7], 16); e != nil {
			return r, e
		}
		r.data = append(r.data, b...)
		signer, e := absName(a[7].s, origin)
		if e != nil {
			return r, e
		}
		r.data = append(r.data, wireName(signer)...)
		sig, e := base64.StdEncoding.DecodeString(joined(a[8:]))
		if e != nil {
			return r, fmt.Errorf("bad RRSIG signature: %v", e)
		}
		r.data = append(r.data, sig...)
	case "NSEC":
		if len(a) < 1 {
			return r, errors.New("NSEC needs a next name")
		}
		next, e := absName(a[0].s, origin)
		if e != nil {
			return r, e
		}
		bm, e := typeBitmap(a[1:])
		if e != nil {
			return r, e
		}
		r.data = append(wireName(next), bm...)
	case "NSEC3", "NSEC3PARAM":
		n := 4
		if typ == "NSEC3" {
			n = 5
		}
		if len(a) < n {
			return r, fmt.Errorf("%s needs at least %d fields", typ, n)
		}
		if r.data, err = numbers(a[:3], 8, 8, 16); err != nil {
			return r, err
		}
		salt := []byte{}
		if a[3].s != "-" {
			if salt, err = hex.DecodeString(a[3].s); err != nil || len(salt) > 255 {
				return r, fmt.Errorf("bad %s salt", typ)
			}
		}
		r.data = append(append(r.data, byte(len(salt))), salt...)
		if typ == "NSEC3PARAM" {
			if len(a) != 4 {
				return r, errors.New("NSEC3PARAM needs 4 fields")
			}
			break
		}
		h, e := base32hex.DecodeString(strings.ToUpper(a[4].s))
		if e != nil || len(h) == 0 || len(h) > 255 {
			return r, errors.New("bad NSEC3 next hashed owner")
		}
		bm, e := typeBitmap(a[5:])
		if e != nil {
			return r, e
		}
		r.data = append(append(append(r.data, byte(len(h))), h...), bm...)
	default:
		// RFC 3597 generic syntax: TYPE65 \# 4 0a000001
		num, e := strconv.ParseUint(strings.TrimPrefix(typ, "TYPE"), 10, 16)
		if !strings.HasPrefix(typ, "TYPE") || e != nil {
			return r, fmt.Errorf("unsupported record type %s (use TYPEnnn \\# syntax)", typ)
		}
		for _, known := range typeByName {
			if uint16(num) == known {
				return r, fmt.Errorf("use the %s mnemonic instead of the generic form", typ)
			}
		}
		if num == 0 || num == typeOPT || (num >= 249 && num <= 255) {
			return r, fmt.Errorf("type %d cannot be stored in a zone", num)
		}
		if len(a) < 2 || a[0].s != `\#` {
			return r, fmt.Errorf("%s needs \\# <length> <hex>", typ)
		}
		var hx strings.Builder
		for _, t := range a[2:] {
			hx.WriteString(t.s)
		}
		if r.data, e = hex.DecodeString(hx.String()); e != nil {
			return r, fmt.Errorf("bad hex rdata: %v", e)
		}
		if n, e := strconv.Atoi(a[1].s); e != nil || n != len(r.data) {
			return r, errors.New("rdata length does not match")
		}
		r.typ = uint16(num)
		return r, nil
	}
	r.typ = typeByName[typ]
	return r, nil
}

// parseZone parses zone-file text. origin is the initial $ORIGIN.
func parseZone(text, origin string) (*zone, error) {
	entries, err := lex(text)
	if err != nil {
		return nil, err
	}
	var recs []rr
	defTTL := uint32(3600)
	owner := ""
	for _, e := range entries {
		fail := func(err error) error { return fmt.Errorf("line %d: %v", e.line, err) }
		t := e.toks
		if !e.blankOwner && !t[0].quoted && strings.HasPrefix(t[0].s, "$") {
			if len(t) != 2 {
				return nil, fail(fmt.Errorf("%s needs one argument", t[0].s))
			}
			switch strings.ToUpper(t[0].s) {
			case "$ORIGIN":
				if origin, err = absName(t[1].s, origin); err != nil {
					return nil, fail(err)
				}
			case "$TTL":
				if defTTL, err = parseTTL(t[1].s); err != nil {
					return nil, fail(err)
				}
			default:
				return nil, fail(fmt.Errorf("unsupported directive %s", t[0].s))
			}
			continue
		}
		if !e.blankOwner {
			if owner, err = absName(t[0].s, origin); err != nil {
				return nil, fail(err)
			}
			t = t[1:]
		}
		if owner == "" {
			return nil, fail(errors.New("record has no owner name"))
		}
		ttl := defTTL
		for len(t) > 0 {
			u := strings.ToUpper(t[0].s)
			if u == "IN" {
				t = t[1:]
			} else if v, e := parseTTL(u); e == nil {
				ttl = v
				t = t[1:]
			} else {
				break
			}
		}
		if len(t) == 0 {
			return nil, fail(errors.New("missing record type"))
		}
		r, err := makeRR(owner, strings.ToUpper(t[0].s), ttl, t[1:], origin)
		if err != nil {
			return nil, fail(err)
		}
		recs = append(recs, r)
	}
	return buildZone(recs)
}

func buildZone(recs []rr) (*zone, error) {
	z := &zone{recs: map[string]map[uint16][]rr{}, nodes: map[string]bool{}, sigs: map[string]map[uint16][]rr{}}
	for _, r := range recs {
		if r.typ == typeSOA {
			if z.apex != "" {
				return nil, errors.New("more than one SOA record")
			}
			z.apex = r.name
		}
	}
	if z.apex == "" {
		return nil, errors.New("no SOA record")
	}
	for _, r := range recs {
		if !inZone(r.name, z.apex) {
			return nil, fmt.Errorf("%s is outside zone %s", r.name, z.apex)
		}
		// Signatures and NSEC3 records live beside the tree: NSEC3 owner
		// names are hashes and must not become names that exist.
		switch r.typ {
		case typeRRSIG:
			if len(r.data) < 19 {
				return nil, fmt.Errorf("%s: RRSIG too short", r.name)
			}
			if !z.addSig(r) {
				continue
			}
			z.dnssec = append(z.dnssec, r)
			continue
		case typeNSEC3:
			if len(r.data) < 6 {
				return nil, fmt.Errorf("%s: NSEC3 too short", r.name)
			}
			z.nsec3 = append(z.nsec3, nsec3Rec{rr: r})
			z.dnssec = append(z.dnssec, r)
			continue
		}
		sets := z.recs[r.name]
		if sets == nil {
			sets = map[uint16][]rr{}
			z.recs[r.name] = sets
		}
		set := sets[r.typ]
		dup := false
		for _, o := range set {
			dup = dup || bytes.Equal(o.data, r.data)
		}
		if dup {
			continue
		}
		if len(set) > 0 {
			r.ttl = set[0].ttl // one TTL per RRset (RFC 2181)
		}
		sets[r.typ] = append(set, r)
		for n := r.name; ; n = parent(n) {
			z.nodes[n] = true
			if n == z.apex {
				break
			}
		}
	}
	for name, sets := range z.recs {
		others := len(sets)
		if len(sets[typeNSEC]) > 0 {
			others-- // NSEC may sit beside a CNAME (RFC 4035 2.5)
		}
		if cn := sets[typeCNAME]; len(cn) > 0 && (len(cn) > 1 || others > 1) {
			return nil, fmt.Errorf("%s: CNAME cannot coexist with other records", name)
		}
		if name != z.apex && len(sets[typeNS]) > 0 {
			z.hasCuts = true
		}
	}
	if len(z.recs[z.apex][typeNS]) == 0 {
		return nil, errors.New("no NS records at the zone apex")
	}
	z.soa = z.recs[z.apex][typeSOA][0]
	if err := z.indexDNSSEC(); err != nil {
		return nil, err
	}
	if m := binary.BigEndian.Uint32(z.soa.data[len(z.soa.data)-4:]); m < z.soa.ttl {
		z.soa.ttl = m
	}
	return z, nil
}

// loadDir loads every *.zone file in dir. The file name minus ".zone" is the
// initial origin, e.g. example.com.zone.
func loadDir(dir string) (zoneSet, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.zone"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no *.zone files in %s", dir)
	}
	sort.Strings(files)
	zs := zoneSet{}
	var errs []error
	for _, f := range files {
		base := filepath.Base(f)
		origin, err := absName(strings.TrimSuffix(base, ".zone"), ".")
		var z *zone
		if err == nil {
			var data []byte
			if data, err = os.ReadFile(f); err == nil {
				z, err = parseZone(string(data), origin)
			}
		}
		if err == nil && zs[z.apex] != nil {
			err = fmt.Errorf("zone %s is defined twice", z.apex)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", base, err))
			continue
		}
		zs[z.apex] = z
	}
	return zs, errors.Join(errs...)
}

// ---------------------------------------------------------------- lookup

type result struct {
	rcode                         int
	aa                            bool
	answer, authority, additional []rr
}

// findCut returns the highest delegation point at or above name, or "".
func (z *zone) findCut(name string) string {
	if !z.hasCuts {
		return ""
	}
	cut := ""
	for n := name; n != z.apex; n = parent(n) {
		if len(z.recs[n][typeNS]) > 0 {
			cut = n
		}
	}
	return cut
}

func addrs(zs zoneSet, out []rr, name string) []rr {
	if z := findZone(zs, name); z != nil {
		out = append(out, z.recs[name][typeA]...)
		out = append(out, z.recs[name][typeAAAA]...)
	}
	return out
}

var hinfo8482 = []byte("\x07RFC8482\x00")

// serverID names this server in NSID (RFC 5001) and in answers to
// "id.server" and "hostname.bind" in class CHAOS (RFC 4892), so that on an
// anycast address you can tell which node answered. Empty turns both off.
var serverID []byte

const (
	classCH   = 3
	optNSID   = 3
	nsidLimit = 255
)

// chaosID answers CH TXT id.server. and hostname.bind.
func chaosID(qname string, qtype uint16) (result, bool) {
	if len(serverID) == 0 || (qname != "id.server." && qname != "hostname.bind.") {
		return result{}, false
	}
	res := result{aa: true}
	if qtype == typeTXT || qtype == typeANY {
		res.answer = []rr{{name: qname, typ: typeTXT, class: classCH, data: append([]byte{byte(len(serverID))}, serverID...)}}
	}
	return res, true
}

// resolve answers one question. ok is false when we are not authoritative
// for the name at all (REFUSED). With do (the DNSSEC OK bit), answers from
// signed zones carry their signatures and the proofs a validator needs.
func resolve(zs zoneSet, qname string, qtype uint16, do bool) (res result, ok bool) {
	z := findZone(zs, qname)
	if z == nil {
		return res, false
	}
	// DS records belong to the parent side of a zone cut (RFC 4035 3.1.4.1):
	// when both sides are served here, the parent answers.
	if qtype == typeDS && z.apex == qname && qname != "." {
		if pz := findZone(zs, parent(qname)); pz != nil {
			z = pz
		}
	}
	res.aa = true
	name := qname
	for hop := 0; ; hop++ {
		sdo := do && z.signed
		cut := z.findCut(name)
		if cut != "" && !(cut == name && qtype == typeDS) {
			// Referral: we are not authoritative below the cut.
			res.aa = len(res.answer) > 0
			res.authority = append(res.authority, z.recs[cut][typeNS]...)
			if sdo {
				if ds := z.recs[cut][typeDS]; len(ds) > 0 {
					res.authority = z.withSigs(res.authority, ds, cut, cut, true)
				} else {
					res.authority = append(res.authority, z.noDS(cut)...)
				}
			}
			for _, ns := range z.recs[cut][typeNS] {
				res.additional = addrs(zs, res.additional, ns.target)
			}
			return res, true
		}
		sets, owner := z.recs[name], name
		if !z.nodes[name] {
			// Name does not exist: look for a wildcard at the closest encloser.
			ce := parent(name)
			for !z.nodes[ce] {
				ce = parent(ce)
			}
			wc := "*." + ce
			if ce == "." {
				wc = "*."
			}
			if !z.nodes[wc] {
				res.rcode = rcNXDomain
				res.authority = z.negative(res.authority, sdo)
				if sdo {
					res.authority = append(res.authority, z.nxdomain(name, ce)...)
				}
				return res, true
			}
			sets, owner = z.recs[wc], wc
			if sdo {
				// Prove the exact name does not exist, so the wildcard applies.
				res.authority = append(res.authority, z.wildcardAnswer(name, ce)...)
			}
		}
		if cn := sets[typeCNAME]; len(cn) > 0 && qtype != typeCNAME {
			res.answer = z.withSigs(res.answer, cn[:1], owner, name, sdo)
			target := cn[0].target
			nz := findZone(zs, target)
			if nz == nil || hop >= maxCNAMEHops {
				return res, true // target is someone else's; the resolver follows it
			}
			z, name = nz, target
			continue
		}
		set := sets[qtype]
		if qtype == typeRRSIG {
			for _, t := range sortedTypes(z.sigs[owner]) {
				set = append(set, z.sigs[owner][t]...)
			}
		}
		if qtype == typeANY && len(sets) > 0 {
			if sdo {
				// RFC 8482 allows any one RRset; a real one can be validated.
				set = sets[sortedTypes(sets)[0]]
			} else {
				set = []rr{{typ: typeHINFO, ttl: 3600, data: hinfo8482}}
			}
		}
		if len(set) == 0 {
			res.authority = z.negative(res.authority, sdo) // NODATA
			if sdo {
				res.authority = append(res.authority, z.nodata(name, owner, qtype)...)
			}
			return res, true
		}
		res.answer = z.withSigs(res.answer, set, owner, name, sdo && qtype != typeRRSIG)
		for _, r := range set {
			if r.target != "" && r.typ != typePTR {
				res.additional = addrs(zs, res.additional, r.target)
			}
		}
		return res, true
	}
}

// negative adds the SOA for an NXDOMAIN or NODATA answer, signed if asked.
func (z *zone) negative(out []rr, do bool) []rr {
	out = append(out, z.soa)
	if do {
		out = append(out, z.sigsFor(z.apex, typeSOA, z.apex, z.soa.ttl)...)
	}
	return out
}

func sortedTypes[T any](m map[uint16]T) []uint16 {
	out := make([]uint16, 0, len(m))
	for t := range m {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ---------------------------------------------------------------- wire

type packer struct {
	buf  []byte
	comp map[string]int
}

func (p *packer) name(n string) {
	for n != "." && n != "" {
		if off, ok := p.comp[n]; ok {
			p.buf = append(p.buf, 0xC0|byte(off>>8), byte(off))
			return
		}
		if len(p.buf) < 0x4000 {
			p.comp[n] = len(p.buf)
		}
		i := strings.IndexByte(n, '.')
		p.buf = append(p.buf, byte(i))
		p.buf = append(p.buf, n[:i]...)
		n = n[i+1:]
	}
	p.buf = append(p.buf, 0)
}

func (p *packer) rr(r rr) {
	p.name(r.name)
	p.buf = binary.BigEndian.AppendUint16(p.buf, r.typ)
	class := r.class
	if class == 0 {
		class = 1 // IN
	}
	p.buf = binary.BigEndian.AppendUint16(p.buf, class)
	p.buf = binary.BigEndian.AppendUint32(p.buf, r.ttl)
	p.buf = binary.BigEndian.AppendUint16(p.buf, uint16(len(r.data)))
	p.buf = append(p.buf, r.data...)
}

// errReply builds a header-only response for requests we cannot parse.
func errReply(req []byte, rcode int) []byte {
	out := make([]byte, 12)
	copy(out, req[:2])
	flags := binary.BigEndian.Uint16(req[2:])
	binary.BigEndian.PutUint16(out[2:], 0x8000|flags&0x7900|uint16(rcode))
	return out
}

// skipRR advances past one resource record, returning its type, class, ttl
// and the new offset, or ok=false if the message is malformed.
func skipRR(msg []byte, off int) (typ, class uint16, ttl uint32, end int, ok bool) {
	for {
		if off >= len(msg) {
			return
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 {
			off += 2
			break
		}
		if l > 63 {
			return
		}
		off += 1 + l
	}
	if off+10 > len(msg) {
		return
	}
	typ = binary.BigEndian.Uint16(msg[off:])
	class = binary.BigEndian.Uint16(msg[off+2:])
	ttl = binary.BigEndian.Uint32(msg[off+4:])
	end = off + 10 + int(binary.BigEndian.Uint16(msg[off+8:]))
	return typ, class, ttl, end, end <= len(msg)
}

// handle turns one request into one response. A nil return means drop.
func handle(zs zoneSet, req []byte, udp bool) (resp []byte) {
	if len(req) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(req[2:])
	if flags&0x8000 != 0 {
		return nil // never answer a response
	}
	defer func() {
		if e := recover(); e != nil {
			log.Printf("panic handling query: %v", e)
			resp = errReply(req, rcServFail)
		}
	}()
	if flags>>11&0xF != 0 {
		return errReply(req, rcNotImp) // only QUERY is supported
	}
	if binary.BigEndian.Uint16(req[4:]) != 1 {
		return errReply(req, rcFormErr)
	}

	// Question name. Lookups use a lowercase copy; the original bytes are
	// echoed back so 0x20 case randomisation keeps working.
	var key []byte
	var labelOffs []int
	off := 12
	for {
		if off >= len(req) {
			return errReply(req, rcFormErr)
		}
		l := int(req[off])
		if l == 0 {
			off++
			break
		}
		if l > 63 || off+1+l > len(req) || len(key)+l+1 > 254 {
			return errReply(req, rcFormErr)
		}
		labelOffs = append(labelOffs, off)
		for _, c := range req[off+1 : off+1+l] {
			if c >= 'A' && c <= 'Z' {
				c += 0x20
			} else if c == '.' {
				c = 0 // a dot inside a label can never match a zone name
			}
			key = append(key, c)
		}
		key = append(key, '.')
		off += 1 + l
	}
	if off+4 > len(req) {
		return errReply(req, rcFormErr)
	}
	qname := "."
	if len(key) > 0 {
		qname = string(key)
	}
	qtype := binary.BigEndian.Uint16(req[off:])
	qclass := binary.BigEndian.Uint16(req[off+2:])
	qend := off + 4

	// EDNS0: find an OPT record in the additional section.
	edns, limit, rcode, wantNSID, do := false, 512, rcNoError, false, false
	nAnNs := int(binary.BigEndian.Uint16(req[6:])) + int(binary.BigEndian.Uint16(req[8:]))
	nAr := int(binary.BigEndian.Uint16(req[10:]))
	off = qend
	for i := 0; i < nAnNs+nAr; i++ {
		typ, class, ttl, end, ok := skipRR(req, off)
		if !ok {
			return errReply(req, rcFormErr)
		}
		if typ == typeOPT && i >= nAnNs {
			if edns {
				return errReply(req, rcFormErr)
			}
			edns = true
			limit = min(max(int(class), 512), maxUDPPayload)
			if ttl>>16&0xFF != 0 {
				rcode = rcBadVers
			}
			do = ttl&0x8000 != 0 // DNSSEC OK (RFC 3225)
			// Options: an empty NSID option asks who we are.
			if req[off] == 0 {
				for o := req[off+11 : end]; len(o) >= 4; {
					code, ln := binary.BigEndian.Uint16(o), int(binary.BigEndian.Uint16(o[2:]))
					if len(o) < 4+ln {
						return errReply(req, rcFormErr)
					}
					if code == optNSID {
						wantNSID = true
					}
					o = o[4+ln:]
				}
			}
		}
		off = end
	}
	if !udp {
		limit = 65535
	}

	var res result
	switch {
	case rcode != rcNoError:
		res.rcode = rcode
	case qclass == classCH:
		var ok bool
		if res, ok = chaosID(qname, qtype); !ok {
			res = result{rcode: rcRefused}
		}
	case qclass != 1 || qtype == typeAXFR || qtype == typeIXFR || qtype == typeOPT:
		res.rcode = rcRefused
	default:
		var ok bool
		if res, ok = resolve(zs, qname, qtype, do); !ok {
			res = result{rcode: rcRefused}
		} else {
			stats.zone(findZone(zs, qname).apex)
		}
	}

	var doFlag byte
	if do {
		doFlag = 0x80 // echoed back (RFC 3225)
	}
	build := func(an, ns, ar []rr, tc bool) []byte {
		p := packer{buf: make([]byte, 12, 512), comp: make(map[string]int, 8)}
		copy(p.buf, req[:2])
		p.buf = append(p.buf, req[12:qend]...)
		pos := 0
		for _, o := range labelOffs {
			p.comp[qname[pos:]] = o
			pos += int(req[o]) + 1
		}
		for _, sec := range [][]rr{an, ns, ar} {
			for _, r := range sec {
				p.rr(r)
			}
		}
		nar := len(ar)
		if edns {
			p.buf = append(p.buf, 0, 0, typeOPT, maxUDPPayload>>8, maxUDPPayload&0xFF,
				byte(res.rcode>>4), 0, doFlag, 0)
			if wantNSID && len(serverID) > 0 {
				p.buf = binary.BigEndian.AppendUint16(p.buf, uint16(4+len(serverID)))
				p.buf = binary.BigEndian.AppendUint16(p.buf, optNSID)
				p.buf = binary.BigEndian.AppendUint16(p.buf, uint16(len(serverID)))
				p.buf = append(p.buf, serverID...)
			} else {
				p.buf = append(p.buf, 0, 0)
			}
			nar++
		}
		f := 0x8000 | flags&0x0100 | uint16(res.rcode&0xF)
		if res.aa {
			f |= 0x0400
		}
		if tc {
			f |= 0x0200
		}
		binary.BigEndian.PutUint16(p.buf[2:], f)
		binary.BigEndian.PutUint16(p.buf[4:], 1)
		binary.BigEndian.PutUint16(p.buf[6:], uint16(len(an)))
		binary.BigEndian.PutUint16(p.buf[8:], uint16(len(ns)))
		binary.BigEndian.PutUint16(p.buf[10:], uint16(nar))
		return p.buf
	}

	resp = build(res.answer, res.authority, res.additional, false)
	if len(resp) > limit && len(res.additional) > 0 {
		resp = build(res.answer, res.authority, nil, false) // glue is optional
	}
	if len(resp) > limit {
		resp = build(nil, nil, nil, true) // tell the client to retry over TCP
	}
	return resp
}

// ---------------------------------------------------------------- server

func serveUDP(c *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if addr.Port() == 0 {
			continue
		}
		if resp := handle(*current.Load(), buf[:n], true); resp != nil {
			if resp = limiter.check(addr.Addr(), resp); resp == nil {
				continue
			}
			stats.count(resp, true)
			c.WriteToUDPAddrPort(resp, addr)
		}
	}
}

const (
	tcpMaxConns  = 512 // concurrent TCP connections
	tcpMaxPerNet = 32  // of those, from one client network
	tcpReserved  = 32  // of those, kept for -allow-transfer clients
)

// tcpPool counts open TCP connections, so that one client network cannot
// take them all and secondaries still get in when the rest are in use.
type tcpPool struct {
	mu    sync.Mutex
	total int
	nets  map[netip.Prefix]int
}

var tcpConns = &tcpPool{nets: map[netip.Prefix]int{}}

func (p *tcpPool) acquire(client netip.Addr) bool {
	limit := tcpMaxConns
	if !xfr.allowed(client) {
		limit -= tcpReserved
	}
	n := clientNet(client)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.total >= limit || p.nets[n] >= tcpMaxPerNet {
		return false
	}
	p.total++
	p.nets[n]++
	return true
}

func (p *tcpPool) release(client netip.Addr) {
	n := clientNet(client)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total--
	if p.nets[n]--; p.nets[n] == 0 {
		delete(p.nets, n)
	}
}

// clientNet is the network a client's limits are counted for.
func clientNet(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 56
	if a.Is4() {
		bits = 24
	}
	n, _ := a.Prefix(bits)
	return n
}

func serveTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		client := remote.Addr()
		if !tcpConns.acquire(client) {
			c.Close()
			continue
		}
		go func() {
			defer func() { c.Close(); tcpConns.release(client) }()
			tcpConn(c, client)
		}()
	}
}

func tcpConn(c net.Conn, client netip.Addr) {
	var lb [2]byte
	for i := 0; i < 100; i++ {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		if len(xfr.allow) > 0 {
			if msgs := axfr(*current.Load(), msg, client); msgs != nil {
				for _, m := range msgs {
					c.SetDeadline(time.Now().Add(30 * time.Second))
					out := binary.BigEndian.AppendUint16(make([]byte, 0, len(m)+2), uint16(len(m)))
					if _, err := c.Write(append(out, m...)); err != nil {
						return
					}
				}
				continue
			}
		}
		resp := handle(*current.Load(), msg, false)
		if resp == nil {
			return
		}
		stats.count(resp, false)
		out := binary.BigEndian.AppendUint16(make([]byte, 0, len(resp)+2), uint16(len(resp)))
		if _, err := c.Write(append(out, resp...)); err != nil {
			return
		}
	}
}

// ---------------------------------------------------------------- counters

type counters struct {
	start    time.Time
	udp, tcp atomic.Uint64
	rcode    [16]atomic.Uint64
	tc       atomic.Uint64
	zones    sync.Map // apex -> *atomic.Uint64
}

var stats = &counters{start: time.Now()}

func (c *counters) count(resp []byte, udp bool) {
	if udp {
		c.udp.Add(1)
	} else {
		c.tcp.Add(1)
	}
	c.rcode[resp[3]&0xF].Add(1)
	if resp[2]&0x02 != 0 {
		c.tc.Add(1)
	}
}

func (c *counters) zone(apex string) {
	v, ok := c.zones.Load(apex)
	if !ok {
		v, _ = c.zones.LoadOrStore(apex, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

var rcodeNames = [16]string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}

// report logs the counters (SIGUSR1).
func (c *counters) report() {
	u, t := c.udp.Load(), c.tcp.Load()
	line := fmt.Sprintf("up %v: %d queries (%d udp, %d tcp)", time.Since(c.start).Round(time.Second), u+t, u, t)
	for i := range c.rcode {
		if n := c.rcode[i].Load(); n > 0 {
			name := rcodeNames[i]
			if name == "" {
				name = fmt.Sprintf("rcode%d", i)
			}
			line += fmt.Sprintf(", %s %d", name, n)
		}
	}
	line += fmt.Sprintf(", truncated %d", c.tc.Load())
	if limiter.rate > 0 {
		line += fmt.Sprintf(", rate-limited %d (%d sent truncated)", limiter.limited.Load(), limiter.slipped.Load())
	}
	log.Print(line)
	var zs []string
	c.zones.Range(func(k, _ any) bool { zs = append(zs, k.(string)); return true })
	sort.Strings(zs)
	for _, z := range zs {
		v, _ := c.zones.Load(z)
		log.Printf("zone %s: %d queries", z, v.(*atomic.Uint64).Load())
	}
}

// ---------------------------------------------------------------- rate limiting

// rrl is response rate limiting for UDP, in the spirit of BIND and NSD: an
// authoritative server must not become an amplifier for spoofed queries.
// Responses are counted per client network (/24 or /56) and per kind of
// answer (see answerKind), so a flood cannot get a new budget by varying the
// query, and all kinds together are held to rrlTotal times the rate. Over
// the limit, every slip-th response goes out empty with TC set, so a real
// resolver retries over TCP, which cannot be spoofed; the rest are dropped.
// TCP is never limited.
type rrl struct {
	rate             float64 // responses per second per bucket; 0 is off
	slip             int
	shards           [64]rrlShard
	limited, slipped atomic.Uint64
}

type rrlShard struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
	over   int
}

const (
	rrlMaxBuckets = 4096 // per shard
	rrlTotal      = 50   // all answers to one client network, as a multiple of the rate
)

var limiter = &rrl{}

func (l *rrl) check(client netip.Addr, resp []byte) []byte {
	if l.rate <= 0 || len(resp) < 12 {
		return resp
	}
	kind, ok := rrlKind(resp)
	if !ok {
		return resp
	}
	cnet := clientNet(client).String()
	allow, over := l.take(cnet+"|"+kind, l.rate)
	if allow {
		allow, over = l.take(cnet, l.rate*rrlTotal)
	}
	if allow {
		return resp
	}
	l.limited.Add(1)
	if l.slip > 0 && over%l.slip == 0 {
		l.slipped.Add(1)
		return truncatedOnly(resp)
	}
	return nil
}

// take spends one token from the bucket for key, which refills at rate. It
// also returns how many responses the bucket has refused.
func (l *rrl) take(key string, rate float64) (bool, int) {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h = (h ^ uint32(key[i])) * 16777619
	}
	sh := &l.shards[h%uint32(len(l.shards))]
	now := time.Now()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.m == nil {
		sh.m = make(map[string]*bucket, 64)
	}
	b := sh.m[key]
	if b == nil {
		if len(sh.m) >= rrlMaxBuckets {
			for k := range sh.m { // map order is random: drop any one
				delete(sh.m, k)
				break
			}
		}
		b = &bucket{tokens: rate, last: now}
		sh.m[key] = b
	}
	b.tokens = min(rate, b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, b.over
	}
	b.over++
	return false, b.over
}

// rrlKind describes what kind of answer a response is.
func rrlKind(resp []byte) (string, bool) {
	if binary.BigEndian.Uint16(resp[4:]) != 1 {
		return "", false
	}
	off, name := 12, make([]byte, 0, 64)
	for off < len(resp) && resp[off] != 0 {
		l := int(resp[off])
		if l&0xC0 != 0 || off+1+l > len(resp) {
			return "", false
		}
		// A dot inside a label becomes 0, as in handle, so both see the same name.
		label := bytes.ReplaceAll(resp[off+1:off+1+l], []byte{'.'}, []byte{0})
		name = append(append(name, bytes.ToLower(label)...), '.')
		off += 1 + l
	}
	if off+5 > len(resp) {
		return "", false
	}
	qname := string(name)
	if qname == "" {
		qname = "."
	}
	z := findZone(*current.Load(), qname)
	switch rc := resp[3] & 0xF; {
	case rc != rcNoError && rc != rcNXDomain:
		return "err", true
	case z == nil || binary.BigEndian.Uint16(resp[off+3:]) == classCH:
		return "other", true
	case rc == rcNXDomain:
		return "nx|" + z.apex, true
	}
	return z.answerKind(qname, binary.BigEndian.Uint16(resp[off+1:])), true
}

// answerKind groups the NOERROR answers of a zone for rate limiting. The
// client picks the name and type, so they only count where the zone has such
// a record: names below a delegation or a wildcard count as that delegation
// or wildcard, every type at a CNAME counts as the CNAME, and all NODATA
// answers of a zone count as one.
func (z *zone) answerKind(name string, qtype uint16) string {
	if cut := z.findCut(name); cut != "" && !(cut == name && qtype == typeDS) {
		return "ref|" + cut
	}
	if !z.nodes[name] {
		ce := parent(name)
		for !z.nodes[ce] {
			ce = parent(ce)
		}
		if name = "*." + ce; ce == "." {
			name = "*."
		}
	}
	sets := z.recs[name]
	switch {
	case len(sets[typeCNAME]) > 0:
		return "cname|" + name
	case len(sets[qtype]) > 0, qtype == typeANY && len(sets) > 0, qtype == typeRRSIG && len(z.sigs[name]) > 0:
		return fmt.Sprintf("%s|%d", name, qtype)
	}
	return "nodata|" + z.apex
}

// truncatedOnly keeps the header and question of a response, sets TC and
// drops every record: the client learns nothing but "ask over TCP".
func truncatedOnly(resp []byte) []byte {
	off := 12
	for off < len(resp) && resp[off] != 0 {
		off += 1 + int(resp[off])
	}
	off += 5
	if off > len(resp) {
		return nil
	}
	out := append([]byte(nil), resp[:off]...)
	out[2] |= 0x02
	for i := 6; i < 12; i++ {
		out[i] = 0
	}
	return out
}

// ---------------------------------------------------------------- listeners

type binding struct {
	pc       net.PacketConn
	l        net.Listener
	wildcard bool
}

// listeners keeps one UDP and one TCP socket per local address. Addresses
// from a wildcard spec (":53") are rechecked every few seconds, so an
// anycast address added to lo after startup is served without a restart,
// and one that is removed is let go.
type listeners struct {
	specs  []string
	bound  map[string]*binding
	failed map[string]bool // logged once, retried quietly
}

func (ls *listeners) bind(a string, wildcard bool) error {
	pc, err := net.ListenPacket("udp", a)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", a)
	if err != nil {
		pc.Close()
		return err
	}
	for i := 0; i < runtime.NumCPU(); i++ {
		go serveUDP(pc.(*net.UDPConn))
	}
	go serveTCP(l)
	ls.bound[a] = &binding{pc: pc, l: l, wildcard: wildcard}
	log.Printf("listening on %s (udp+tcp)", a)
	return nil
}

// sync binds what is new and releases wildcard addresses that are gone.
// At startup (first is true), a fixed address that cannot be bound is fatal.
func (ls *listeners) sync(first bool) error {
	seen := map[string]bool{}
	for _, spec := range ls.specs {
		addrs, wildcard, err := expand(spec)
		if err != nil {
			if first {
				return fmt.Errorf("listen %s: %v", spec, err)
			}
			continue
		}
		for _, a := range addrs {
			seen[a] = true
			if ls.bound[a] != nil {
				continue
			}
			if err := ls.bind(a, wildcard); err != nil {
				if !wildcard && first {
					return fmt.Errorf("listen %s: %v", a, err)
				}
				if !ls.failed[a] {
					log.Printf("cannot listen on %s yet: %v (will retry)", a, err)
					ls.failed[a] = true
				}
				continue
			}
			delete(ls.failed, a)
		}
	}
	for a, b := range ls.bound {
		if b.wildcard && !seen[a] {
			b.pc.Close()
			b.l.Close()
			delete(ls.bound, a)
			log.Printf("stopped listening on %s: the address is gone", a)
		}
	}
	for a := range ls.failed {
		if !seen[a] {
			delete(ls.failed, a)
		}
	}
	return nil
}

// expand turns a wildcard listen address into one address per local IP, so
// UDP replies always leave from the address the query was sent to. This
// matters on multi-homed and anycast hosts.
func expand(addr string) (addrs []string, wildcard bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, false, err
	}
	want4, want6 := true, true
	if host != "" {
		ip, e := netip.ParseAddr(host)
		if e != nil || !ip.IsUnspecified() {
			return []string{addr}, false, nil
		}
		want4, want6 = ip.Is4(), ip.Is6()
	}
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, true, err
	}
	for _, a := range ifaddrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if (ip.Is4() && want4) || (ip.Is6() && want6) {
			addrs = append(addrs, net.JoinHostPort(ip.String(), port))
		}
	}
	return addrs, true, nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	var listen listFlag
	flag.Var(&listen, "listen", "address to listen on, UDP and TCP; repeatable (default \":53\", meaning every local address)")
	dir := flag.String("zones", "/etc/ferman/zones", "directory of *.zone files")
	check := flag.Bool("check", false, "parse the zones, report errors, and exit")
	var allowXfr, notify listFlag
	flag.Var(&allowXfr, "allow-transfer", "network allowed to fetch zones with AXFR over TCP, as a CIDR; repeatable (default: nobody)")
	flag.Var(&notify, "notify", "secondary server to send NOTIFY to when a zone changes, ADDR or ADDR:PORT; repeatable")
	tsigFile := flag.String("tsig-file", "", "private TSIG key file containing [ALGORITHM:]NAME:BASE64SECRET (preferred)")
	tsig := flag.String("tsig", "", "[ALGORITHM:]NAME:BASE64SECRET: sign NOTIFY and require signed AXFR requests; hmac-sha256 (default) or hmac-sha512")
	rate := flag.Float64("rrl", 20, "UDP responses per second per client network and answer (response rate limiting); 0 turns it off")
	slip := flag.Int("rrl-slip", 2, "over the limit, send every Nth response truncated (so real clients retry over TCP) and drop the rest; 0 drops all")
	rescan := flag.Duration("rescan", 5*time.Second, "how often to look for new or removed local addresses when listening on a wildcard address")
	host, _ := os.Hostname()
	nsid := flag.String("nsid", host, "name this server gives in NSID and CH TXT id.server answers (default: the host name; \"\" turns it off)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("ferman", version)
		return
	}
	log.SetFlags(0)
	if len(*nsid) > nsidLimit {
		log.Fatalf("-nsid is longer than %d bytes", nsidLimit)
	}
	serverID = []byte(*nsid)
	if *rate < 0 || *slip < 0 {
		log.Fatal("-rrl and -rrl-slip cannot be negative")
	}
	limiter.rate, limiter.slip = *rate, *slip
	for _, a := range allowXfr {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ip, e := netip.ParseAddr(a)
			if e != nil {
				log.Fatalf("-allow-transfer %s: use a CIDR such as 192.0.2.0/24 or an address", a)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		xfr.allow = append(xfr.allow, p.Masked())
	}
	for _, n := range notify {
		if _, _, err := net.SplitHostPort(n); err != nil {
			n = net.JoinHostPort(strings.Trim(n, "[]"), "53")
		}
		if _, err := netip.ParseAddrPort(n); err != nil {
			log.Fatalf("-notify %s: use an IP address, optionally with a port", n)
		}
		xfr.notify = append(xfr.notify, n)
	}
	if *tsig != "" && *tsigFile != "" {
		log.Fatal("use either -tsig-file or -tsig, not both")
	}
	if *tsig != "" || *tsigFile != "" {
		var k *tsigKey
		var err error
		if *tsigFile != "" {
			k, err = readTSIGFile(*tsigFile)
		} else {
			log.Print("warning: -tsig exposes the key in process arguments; use -tsig-file instead")
			k, err = parseTSIG(*tsig)
		}
		if err != nil {
			log.Fatal("TSIG configuration invalid: ", err)
		}
		xfr.key = k
	}

	zs, err := loadDir(*dir)
	if *check {
		if err != nil {
			log.Fatalf("%v", err)
		}
		for name, z := range zs {
			log.Printf("zone %s ok, %d names, serial %d", name, len(z.recs),
				binary.BigEndian.Uint32(z.soa.data[len(z.soa.data)-20:]))
		}
		return
	}
	if err != nil {
		log.Fatalf("cannot load zones:\n%v", err)
	}
	current.Store(&zs)
	log.Printf("loaded %d zone(s) from %s", len(zs), *dir)

	if len(listen) == 0 {
		listen = listFlag{":53"}
	}
	ls := &listeners{specs: listen, bound: map[string]*binding{}, failed: map[string]bool{}}
	if err := ls.sync(true); err != nil {
		log.Fatal(err)
	}
	if len(ls.bound) == 0 {
		log.Fatal("could not listen on any address")
	}
	if len(xfr.notify) > 0 {
		notifyAll(changedZones(nil, zs))
	}
	go func() {
		for range time.Tick(*rescan) {
			ls.sync(false)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGINT, syscall.SIGTERM)
	for s := range sig {
		if s == syscall.SIGUSR1 {
			stats.report()
			continue
		}
		if s != syscall.SIGHUP {
			log.Printf("%v, exiting", s)
			return
		}
		zs, err := loadDir(*dir)
		if err != nil {
			log.Printf("reload failed, still serving the previous zones:\n%v", err)
			continue
		}
		old := *current.Load()
		current.Store(&zs)
		log.Printf("reloaded %d zone(s)", len(zs))
		if len(xfr.notify) > 0 {
			notifyAll(changedZones(old, zs))
		}
	}
}
