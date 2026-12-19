package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const limitsZone = `$TTL 1h
@ SOA ns1 hostmaster 1 1h 15m 1w 5m
@ NS ns1
@ A 192.0.2.1
ns1 A 192.0.2.53
www CNAME @
*.apps A 192.0.2.80
*.alias CNAME @
lab NS ns.lab
ns.lab A 203.0.113.1
`

// serveZone makes text the only zone for the length of a test.
func serveZone(t *testing.T, text string) {
	t.Helper()
	z, err := parseZone(text, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	old := current.Load()
	current.Store(&zoneSet{z.apex: z})
	t.Cleanup(func() { current.Store(old) })
}

func question(name []byte, qtype uint16) []byte {
	q := make([]byte, 12)
	q[5] = 1
	q = append(q, name...)
	q = binary.BigEndian.AppendUint16(q, qtype)
	return append(q, 0, 1)
}

var testClient = netip.MustParseAddr("198.51.100.1")

// allowed counts the queries of a burst that get a full answer.
func allowed(l *rrl, n int, query func(i int) (string, uint16)) int {
	got := 0
	for i := 0; i < n; i++ {
		name, qtype := query(i)
		if l.check(testClient, handle(*current.Load(), question(wireName(name), qtype), true)) != nil {
			got++
		}
	}
	return got
}

func TestRateLimitCannotBeVariedAway(t *testing.T) {
	serveZone(t, limitsZone)
	for _, c := range []struct {
		what  string
		query func(i int) (string, uint16)
	}{
		{"NODATA by type", func(i int) (string, uint16) { return "example.com.", uint16(1000 + i) }},
		{"NODATA by name and type", func(i int) (string, uint16) {
			return []string{"example.com.", "ns1.example.com."}[i%2], uint16(1000 + i)
		}},
		{"wildcard by name", func(i int) (string, uint16) { return fmt.Sprintf("x%d.apps.example.com.", i), typeA }},
		{"wildcard NODATA", func(i int) (string, uint16) { return fmt.Sprintf("x%d.apps.example.com.", i), uint16(1000 + i) }},
		{"wildcard CNAME", func(i int) (string, uint16) { return fmt.Sprintf("x%d.alias.example.com.", i), uint16(1000 + i) }},
		{"CNAME by type", func(i int) (string, uint16) { return "www.example.com.", uint16(1000 + i) }},
		{"referral by name", func(i int) (string, uint16) { return fmt.Sprintf("x%d.lab.example.com.", i), typeA }},
	} {
		if got := allowed(&rrl{rate: 10}, 100, c.query); got < 10 || got > 12 {
			t.Errorf("%s: %d of 100 answered, want about 10", c.what, got)
		}
	}
}

func TestRateLimitKeepsAnswersApart(t *testing.T) {
	serveZone(t, limitsZone)
	l := &rrl{rate: 10}
	allowed(l, 100, func(i int) (string, uint16) { return "example.com.", uint16(1000 + i) })
	for _, q := range []struct {
		name string
		typ  uint16
	}{{"example.com.", typeA}, {"ns1.example.com.", typeA}, {"www.example.com.", typeA}, {"x.apps.example.com.", typeA}} {
		if got := allowed(l, 5, func(int) (string, uint16) { return q.name, q.typ }); got != 5 {
			t.Errorf("%s type %d after a NODATA flood: %d of 5 answered", q.name, q.typ, got)
		}
	}
}

func TestRateLimitTotalPerNetwork(t *testing.T) {
	var b strings.Builder
	b.WriteString(limitsZone)
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "h%d A 192.0.2.7\n", i)
	}
	serveZone(t, b.String())
	l := &rrl{rate: 1}
	got := allowed(l, 1000, func(i int) (string, uint16) { return fmt.Sprintf("h%d.example.com.", i), typeA })
	if got < 50 || got > 60 {
		t.Fatalf("%d of 1000 different names answered, want about 50 at -rrl 1", got)
	}
}

// startTCP serves TCP on a loopback port.
func startTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serveTCP(l)
	return l.Addr().String()
}

// open makes a connection and reports whether the server answers on it.
func open(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	q := question(wireName("example.com."), typeA)
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	_, err = io.ReadFull(c, make([]byte, 2))
	return err == nil
}

func TestOneClientCannotTakeEveryTCPSlot(t *testing.T) {
	serveZone(t, limitsZone)
	addr := startTCP(t)
	answered := 0
	for i := 0; i < 100; i++ {
		if open(t, addr) {
			answered++
		}
	}
	if answered != 32 {
		t.Fatalf("one address holds %d connections, want 32", answered)
	}
}

func TestTCPSlotsReservedForSecondaries(t *testing.T) {
	old := *xfr
	xfr.allow = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	defer func() { *xfr = old }()
	p := &tcpPool{nets: map[netip.Prefix]int{}}
	secondary := netip.MustParseAddr("192.0.2.1")
	var clients []netip.Addr
	for i := 0; ; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i / 250), byte(i % 250), 1})
		if !p.acquire(a) {
			break
		}
		clients = append(clients, a)
	}
	if len(clients) != tcpMaxConns-tcpReserved {
		t.Fatalf("%d connections from other clients, want %d", len(clients), tcpMaxConns-tcpReserved)
	}
	if !p.acquire(secondary) {
		t.Fatal("no slot left for a secondary")
	}
	p.release(secondary)
	for _, a := range clients {
		p.release(a)
	}
	if p.total != 0 || len(p.nets) != 0 {
		t.Fatalf("after closing everything: %d connections, %d networks", p.total, len(p.nets))
	}
}

func TestRateLimitBucketsStayBounded(t *testing.T) {
	l := &rrl{rate: 1}
	for i := 0; i < 400_000; i++ {
		l.take(fmt.Sprint(i), 1)
	}
	for i := range l.shards {
		if n := len(l.shards[i].m); n > rrlMaxBuckets {
			t.Fatalf("shard %d has %d buckets", i, n)
		}
	}
}

func TestLogNamesAreEscaped(t *testing.T) {
	serveZone(t, limitsZone)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	old := *xfr
	xfr.allow = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	defer func() { log.SetOutput(os.Stderr); *xfr = old }()

	if axfr(*current.Load(), question([]byte("\x08a\nb\x1b[1m\\\x00"), typeAXFR), testClient) == nil {
		t.Fatal("request not handled")
	}
	if got := buf.String(); strings.Count(got, "\n") != 1 || strings.Contains(got, "\x1b") || !strings.Contains(got, `a\010b\027[1m\092.`) {
		t.Fatalf("logged %q", got)
	}
	buf.Reset()
	long := append(bytes.Repeat(append([]byte{63}, bytes.Repeat([]byte{'a'}, 63)...), 5), 0)
	axfr(*current.Load(), question(long, typeAXFR), testClient)
	if buf.Len() > 0 {
		t.Fatalf("a %d-byte name was logged", len(long))
	}
}
