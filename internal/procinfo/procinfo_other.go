//go:build !windows

// Package procinfo maps a local TCP endpoint to the owning process.
package procinfo

import "net"

// Lookup is not implemented off Windows; it returns no attribution.
// Linux support (via /proc/net/tcp inode -> fd -> pid) is a later milestone.
func Lookup(addr net.Addr) (int, string) { return 0, "" }

// NameOf returns the image name for a process id, or "" if unavailable.
func NameOf(pid int) string { return "" }
