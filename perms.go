package main

import (
	"fmt"
	"log"
	"os"
	"strings"
)

// readAESKeyFile reads the AES key from a file (--aes-key-file), without its
// trailing newline, and warns when the file is readable by other users.
func readAESKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 - path given by the administrator
	if err != nil {
		return "", fmt.Errorf("--aes-key-file: %w", err)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		log.Printf("warning: the AES key file %s is accessible by other users (mode %04o): restrict it, for example with chmod 600", path, info.Mode().Perm())
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// warnOpenPermissions warns when a file or directory holding sensitive data is
// accessible by every user of the system.
func warnOpenPermissions(path, description string) {
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if info.Mode().Perm()&0o007 != 0 {
		log.Printf("warning: the %s %s is accessible by every user (mode %04o): restrict it, for example with chmod o-rwx", description, path, info.Mode().Perm())
	}
}

// sqlitePath returns the file of a SQLite connection string ("./sshportal.db?_fk=1",
// "file:sshportal.db?..."), or "" for an in-memory database.
func sqlitePath(dbURL string) string {
	path := strings.TrimPrefix(dbURL, "file:")
	if i := strings.Index(path, "?"); i >= 0 {
		path = path[:i]
	}
	if path == "" || path == ":memory:" {
		return ""
	}
	return path
}
