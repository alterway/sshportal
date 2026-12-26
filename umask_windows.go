//go:build windows

package main

// restrictUmask has no equivalent on Windows.
func restrictUmask() {}
