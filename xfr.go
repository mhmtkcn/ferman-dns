package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
)

// ---------------------------------------------------------------- zone transfers

// Ferman can be a hidden primary: secondaries on the allow-list may fetch a
// whole zone with AXFR over TCP (RFC 5936), and every zone whose serial
// changes is announced to the -notify targets with NOTIFY (RFC 1996). With
// -tsig, both are signed with HMAC-SHA256 or HMAC-SHA512 (RFC 8945), and
// transfers without a valid signature are refused.

const (
	typeTSIG     = 250
	classANY     = 255
	opNotify     = 4
	rcNotAuth    = 9
	tsigFudge    = 300
	xfrMsgTarget = 16000 // bytes per AXFR message before starting the next
)

// TSIG algorithms. HMAC needs only a hash that resists preimages, so it is
// not weakened by quantum computers beyond Grover's square root: a 256-bit
// key keeps 128 bits of security, which is the post-quantum target.
// hmac-sha512 is there for policies that ask for a bigger margin.
var tsigAlgs = map[string]func() hash.Hash{
	"hmac-sha256": sha256.New,
	"hmac-sha512": sha512.New,
}

type tsigKey struct {
	name   string // lowercase, fully qualified
	secret []byte
	alg    []byte // wire-format algorithm name
	algTxt string
	hash   func() hash.Hash
}

// readTSIGFile reads a private regular file without following a final symlink.
func readTSIGFile(path string) (*tsigKey, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("TSIG key file must be a private regular file (0600 or 0400)")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if len(b) > 4096 {
		return nil, errors.New("TSIG key file too large")
	}
	return parseTSIG(strings.TrimSpace(string(b)))
}

// parseTSIG reads [ALGORITHM:]NAME:BASE64SECRET. The algorithm defaults to
// hmac-sha256.
func parseTSIG(s string) (*tsigKey, error) {
	algTxt := "hmac-sha256"
	if a, rest, ok := strings.Cut(s, ":"); ok && strings.HasPrefix(strings.ToLower(a), "hmac-") {
		algTxt, s = strings.ToLower(a), rest
	}
	h, ok := tsigAlgs[algTxt]
	if !ok {
		return nil, fmt.Errorf("unknown algorithm %s (use hmac-sha256 or hmac-sha512)", algTxt)
	}
	name, sec, ok := strings.Cut(s, ":")
	if !ok || name == "" {
		return nil, errors.New("use [ALGORITHM:]NAME:BASE64SECRET")
	}
	b, err := base64.StdEncoding.DecodeString(sec)
	if err != nil || len(b) < 16 {
		return nil, errors.New("the secret must be base64, at least 16 bytes (try: openssl rand -base64 32)")
	}
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	if len(b) < h().Size()/2 {
		return nil, fmt.Errorf("the secret is too short for %s: give at least %d bytes", algTxt, h().Size()/2)
	}
	return &tsigKey{name: name, secret: b, alg: wireName(algTxt + "."), algTxt: algTxt, hash: h}, nil
}

type xfrConfig struct {
	allow  []netip.Prefix
	notify []string
	key    *tsigKey
}

var xfr = &xfrConfig{}

func (x *xfrConfig) allowed(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range x.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// tsigRR is a parsed TSIG record.
type tsigRR struct {
	keyName      string
	alg          []byte // wire form, lowercase
	timeSigned   uint64
	fudge        uint16
	mac          []byte
	origID       uint16
	err          uint16
	other        []byte
	start        int // offset of the TSIG record in the message
	withoutCount []byte
}

// readName reads an uncompressed name (TSIG names are never compressed).
func readName(msg []byte, off int) (string, []byte, int, bool) {
	var sb strings.Builder
	st := off
	for {
		if off >= len(msg) {
			return "", nil, 0, false
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l > 63 || off+1+l > len(msg) || off+1+l-st > 254 { // 255 with the root label
			return "", nil, 0, false
		}
		sb.Write(bytes.ToLower(msg[off+1 : off+1+l]))
		sb.WriteByte('.')
		off += 1 + l
	}
	n := sb.String()
	if n == "" {
		n = "."
	}
	return n, bytes.ToLower(msg[st:off]), off, true
}

// printable makes a name from the network safe to log: anything but plain
// visible ASCII becomes \DDD, as in a zone file (RFC 1035 5.1).
func printable(name string) string {
	var sb strings.Builder
	for i := 0; i < len(name); i++ {
		if c := name[i]; c <= ' ' || c > '~' || c == '\\' {
			fmt.Fprintf(&sb, "\\%03d", c)
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// findTSIG returns the TSIG record if it is the last record of the message.
func findTSIG(msg []byte) (*tsigRR, bool) {
	if len(msg) < 12 {
		return nil, false
	}
	counts := 0
	for i := 6; i < 12; i += 2 {
		counts += int(binary.BigEndian.Uint16(msg[i:]))
	}
	off := 12
	for q := binary.BigEndian.Uint16(msg[4:]); q > 0; q-- {
		_, _, end, ok := readName(msg, off)
		if !ok || end+4 > len(msg) {
			return nil, false
		}
		off = end + 4
	}
	start := -1
	for i := 0; i < counts; i++ {
		typ, _, _, end, ok := skipRR(msg, off)
		if !ok {
			return nil, false
		}
		if typ == typeTSIG {
			if i != counts-1 || binary.BigEndian.Uint16(msg[10:]) == 0 {
				return nil, false // must be the last additional record
			}
			start = off
		}
		off = end
	}
	if start < 0 || off != len(msg) {
		return nil, false
	}
	t := &tsigRR{start: start}
	var ok bool
	var p int
	if t.keyName, _, p, ok = readName(msg, start); !ok {
		return nil, false
	}
	p += 10 // type, class, ttl, rdlength
	if _, t.alg, p, ok = readName(msg, p); !ok || p+10 > len(msg) {
		return nil, false
	}
	t.timeSigned = uint64(binary.BigEndian.Uint16(msg[p:]))<<32 | uint64(binary.BigEndian.Uint32(msg[p+2:]))
	t.fudge = binary.BigEndian.Uint16(msg[p+6:])
	ml := int(binary.BigEndian.Uint16(msg[p+8:]))
	p += 10
	if p+ml+6 > len(msg) {
		return nil, false
	}
	t.mac = msg[p : p+ml]
	p += ml
	t.origID = binary.BigEndian.Uint16(msg[p:])
	t.err = binary.BigEndian.Uint16(msg[p+2:])
	ol := int(binary.BigEndian.Uint16(msg[p+4:]))
	if p+6+ol != len(msg) {
		return nil, false
	}
	t.other = msg[p+6 : p+6+ol]
	// The message as it was before signing: no TSIG, one fewer additional
	// record, and the original ID.
	t.withoutCount = append([]byte(nil), msg[:start]...)
	binary.BigEndian.PutUint16(t.withoutCount[10:], binary.BigEndian.Uint16(msg[10:])-1)
	binary.BigEndian.PutUint16(t.withoutCount[0:], t.origID)
	return t, true
}

// tsigVars are the TSIG fields covered by the MAC (RFC 8945 4.3.3).
func tsigVars(keyName string, alg []byte, timeSigned uint64, fudge, errCode uint16, other []byte) []byte {
	b := wireName(keyName)
	b = binary.BigEndian.AppendUint16(b, classANY)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = append(b, alg...)
	b = append(b, byte(timeSigned>>40), byte(timeSigned>>32))
	b = binary.BigEndian.AppendUint32(b, uint32(timeSigned))
	b = binary.BigEndian.AppendUint16(b, fudge)
	b = binary.BigEndian.AppendUint16(b, errCode)
	b = binary.BigEndian.AppendUint16(b, uint16(len(other)))
	return append(b, other...)
}

func (k *tsigKey) mac(parts ...[]byte) []byte {
	h := hmac.New(k.hash, k.secret)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// verify checks a signed request against the key. It returns the request
// MAC, which the first signed response covers.
func (k *tsigKey) verify(msg []byte, now time.Time) ([]byte, error) {
	t, ok := findTSIG(msg)
	switch {
	case !ok:
		return nil, errors.New("not signed")
	case t.keyName != k.name:
		return nil, fmt.Errorf("unknown key %s", printable(t.keyName))
	case !bytes.EqualFold(t.alg, k.alg):
		return nil, fmt.Errorf("algorithm is not %s", k.algTxt)
	}
	want := k.mac(t.withoutCount, tsigVars(t.keyName, k.alg, t.timeSigned, t.fudge, t.err, t.other))
	if len(t.mac) > len(want) || len(t.mac) < max(16, len(want)/2) || !hmac.Equal(t.mac, want[:len(t.mac)]) {
		return nil, errors.New("bad signature")
	}
	if d := now.Unix() - int64(t.timeSigned); d > int64(t.fudge) || -d > int64(t.fudge) {
		return nil, fmt.Errorf("clock skew of %ds", d)
	}
	return t.mac, nil
}

// sign appends a TSIG record to msg. prior is the MAC of the request (for
// the first message) or of the previous message in a transfer; timersOnly
// marks the later messages of a transfer, whose MAC covers fewer fields.
func (k *tsigKey) sign(msg, prior []byte, timersOnly bool, now time.Time) ([]byte, []byte) {
	ts := uint64(now.Unix())
	var data [][]byte
	if prior != nil {
		data = append(data, binary.BigEndian.AppendUint16(nil, uint16(len(prior))), prior)
	}
	data = append(data, msg)
	if timersOnly {
		t := []byte{byte(ts >> 40), byte(ts >> 32), 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(t[2:], uint32(ts))
		binary.BigEndian.PutUint16(t[6:], tsigFudge)
		data = append(data, t)
	} else {
		data = append(data, tsigVars(k.name, k.alg, ts, tsigFudge, 0, nil))
	}
	mac := k.mac(data...)
	rd := append([]byte(nil), k.alg...)
	rd = append(rd, byte(ts>>40), byte(ts>>32))
	rd = binary.BigEndian.AppendUint32(rd, uint32(ts))
	rd = binary.BigEndian.AppendUint16(rd, tsigFudge)
	rd = binary.BigEndian.AppendUint16(rd, uint16(len(mac)))
	rd = append(rd, mac...)
	rd = append(rd, msg[0], msg[1], 0, 0, 0, 0) // original ID, no error, no other data
	out := append(append([]byte(nil), msg...), wireName(k.name)...)
	out = binary.BigEndian.AppendUint16(out, typeTSIG)
	out = binary.BigEndian.AppendUint16(out, classANY)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
	out = append(out, rd...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out, mac
}

// axfr answers a zone transfer request over TCP. It returns nil when msg
// is not an AXFR request, so the normal handler answers it.
func axfr(zs zoneSet, msg []byte, client netip.Addr) [][]byte {
	if len(msg) < 12 || msg[2]&0x80 != 0 || msg[2]>>3&0xF != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return nil
	}
	qname, _, off, ok := readName(msg, 12)
	if !ok || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off:]) != typeAXFR {
		return nil
	}
	qend := off + 4
	refuse := func(rcode int, why string) [][]byte {
		log.Printf("AXFR of %s refused for %s: %s", printable(qname), client, why)
		out := append([]byte(nil), msg[:qend]...)
		binary.BigEndian.PutUint16(out[2:], 0x8000|uint16(rcode))
		for i := 6; i < 12; i++ {
			out[i] = 0
		}
		return [][]byte{out}
	}
	z := zs[qname]
	switch {
	case !xfr.allowed(client):
		return refuse(rcRefused, "not in -allow-transfer")
	case z == nil || binary.BigEndian.Uint16(msg[off+2:]) != 1:
		return refuse(rcNotAuth, "not a zone served here")
	}
	var reqMAC []byte
	if xfr.key != nil {
		var err error
		if reqMAC, err = xfr.key.verify(msg, time.Now()); err != nil {
			return refuse(rcNotAuth, "TSIG: "+err.Error())
		}
	}

	// SOA, every other record, SOA again (RFC 5936).
	soa := z.recs[z.apex][typeSOA][0]
	soa.name = z.apex
	recs := []rr{soa}
	names := make([]string, 0, len(z.recs))
	for n := range z.recs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		types := make([]int, 0, len(z.recs[n]))
		for t := range z.recs[n] {
			types = append(types, int(t))
		}
		sort.Ints(types)
		for _, t := range types {
			if uint16(t) == typeSOA {
				continue
			}
			for _, r := range z.recs[n][uint16(t)] {
				r.name = n
				recs = append(recs, r)
			}
		}
	}
	recs = append(recs, z.dnssec...) // signatures and NSEC3 records
	recs = append(recs, soa)

	var out [][]byte
	prior := reqMAC
	for i := 0; i < len(recs); {
		p := packer{buf: make([]byte, 12, xfrMsgTarget+1024), comp: map[string]int{}}
		copy(p.buf, msg[:2])
		binary.BigEndian.PutUint16(p.buf[2:], 0x8400) // QR, AA
		if len(out) == 0 {
			binary.BigEndian.PutUint16(p.buf[4:], 1)
			p.buf = append(p.buf, msg[12:qend]...)
		}
		n := 0
		for ; i < len(recs) && (n == 0 || len(p.buf) < xfrMsgTarget); i++ {
			p.rr(recs[i])
			n++
		}
		binary.BigEndian.PutUint16(p.buf[6:], uint16(n))
		m := p.buf
		if xfr.key != nil {
			m, prior = xfr.key.sign(m, prior, len(out) > 0, time.Now())
		}
		out = append(out, m)
	}
	log.Printf("AXFR of %s to %s: %d records in %d messages", qname, client, len(recs), len(out))
	return out
}

// notifyAll sends NOTIFY for each zone to every -notify target, retrying
// a few times until the target answers.
func notifyAll(zones []string) {
	for _, z := range zones {
		for _, target := range xfr.notify {
			go notifyOne(z, target)
		}
	}
}

func notifyOne(zone, target string) {
	q := make([]byte, 12)
	id := uint16(time.Now().UnixNano())
	binary.BigEndian.PutUint16(q, id)
	binary.BigEndian.PutUint16(q[2:], opNotify<<11|0x0400) // NOTIFY, AA
	binary.BigEndian.PutUint16(q[4:], 1)
	q = append(q, wireName(zone)...)
	q = append(q, 0, typeSOA, 0, 1)
	if xfr.key != nil {
		q, _ = xfr.key.sign(q, nil, false, time.Now())
	}
	for try := 0; try < 5; try++ {
		c, err := net.Dial("udp", target)
		if err != nil {
			log.Printf("NOTIFY %s to %s: %v", zone, target, err)
			return
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write(q)
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		c.Close()
		if err == nil && n >= 12 && binary.BigEndian.Uint16(buf) == id && buf[2]&0x80 != 0 && buf[2]>>3&0xF == opNotify {
			if rc := buf[3] & 0xF; rc != rcNoError {
				log.Printf("NOTIFY %s to %s: answered with rcode %d", zone, target, rc)
			} else {
				log.Printf("NOTIFY %s sent to %s", zone, target)
			}
			return
		}
	}
	log.Printf("NOTIFY %s to %s: no answer after 5 tries", zone, target)
}

func serial(z *zone) uint32 {
	return binary.BigEndian.Uint32(z.soa.data[len(z.soa.data)-20:])
}

// changedZones lists zones that are new or whose serial changed.
func changedZones(old, cur zoneSet) []string {
	var out []string
	for name, z := range cur {
		if o := old[name]; o == nil || serial(o) != serial(z) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}
