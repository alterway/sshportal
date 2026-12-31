package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSQLitePath(t *testing.T) {
	for in, want := range map[string]string{
		"./sshportal.db?_fk=1":       "./sshportal.db",
		"file:/var/lib/s.db?_fk=1":   "/var/lib/s.db",
		"/var/lib/sshportal/s.db":    "/var/lib/sshportal/s.db",
		":memory:":                   "",
		"file::memory:?cache=shared": "",
	} {
		if got := sqlitePath(in); got != want {
			t.Errorf("sqlitePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadAESKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aes")
	if err := os.WriteFile(path, []byte("0123456789abcdef\n"), 0o600); err != nil {
		t.Fatalf("%v", err)
	}
	key, err := readAESKeyFile(path)
	if err != nil || key != "0123456789abcdef" {
		t.Errorf("readAESKeyFile: %q, %v", key, err)
	}
	if _, err := readAESKeyFile(path + ".missing"); err == nil {
		t.Errorf("missing file accepted")
	}
}
