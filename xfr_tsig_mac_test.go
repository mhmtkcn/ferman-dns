package main

import (
	"encoding/binary"
	"testing"
	"time"
)

// A request whose TSIG MAC is longer than the HMAC output must be refused,
// not crash the server.
func TestTSIGOversizedMAC(t *testing.T) {
	k, err := parseTSIG("hmac-sha256:xfr-key.:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0")
	if err != nil {
		t.Fatal(err)
	}
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:], 1)
	binary.BigEndian.PutUint16(msg[10:], 1)
	msg = append(msg, wireName("example.")...)
	msg = binary.BigEndian.AppendUint16(msg, typeAXFR)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	ts := uint64(time.Now().Unix())
	rd := append([]byte(nil), k.alg...)
	rd = append(rd, byte(ts>>40), byte(ts>>32))
	rd = binary.BigEndian.AppendUint32(rd, uint32(ts))
	rd = binary.BigEndian.AppendUint16(rd, 300)
	rd = binary.BigEndian.AppendUint16(rd, 100)
	rd = append(rd, make([]byte, 100)...)
	rd = append(rd, 0, 0, 0, 0, 0, 0)
	msg = append(msg, wireName(k.name)...)
	msg = binary.BigEndian.AppendUint16(msg, typeTSIG)
	msg = binary.BigEndian.AppendUint16(msg, classANY)
	msg = binary.BigEndian.AppendUint32(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rd)))
	msg = append(msg, rd...)
	if _, err := k.verify(msg, time.Now()); err == nil {
		t.Fatal("oversized MAC accepted")
	}
}
