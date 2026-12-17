package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestTSIGFilePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if e := os.WriteFile(p, []byte("test:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := readTSIGFile(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := readTSIGFile(p); e == nil {
		t.Fatal("accepted readable secret")
	}
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	link := p + ".link"
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readTSIGFile(link); e == nil {
		t.Fatal("accepted symlink")
	}
}
