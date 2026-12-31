//go:build !windows

package main

import "syscall"

// restrictUmask keeps the files created by sshportal (SQLite database, session
// recordings) out of reach of the other users.
func restrictUmask() {
	old := syscall.Umask(0o027)
	syscall.Umask(old | 0o027)
}
