//go:build windows

// Package procinfo maps a local TCP endpoint to the owning process.
package procinfo

import (
	"net"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	iphlpapi                       = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable        = iphlpapi.NewProc("GetExtendedTcpTable")
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
)

const (
	afInet                         = 2
	tcpTableOwnerPidAll            = 5
	errorInsufficientBuffer        = 122
	processQueryLimitedInformation = 0x1000
)

type mibTcpRowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

// Lookup returns the PID and image name owning the given local TCP address.
// addr is normally the remote endpoint of an accepted proxy connection, which
// is the client's own local endpoint.
func Lookup(addr net.Addr) (int, string) {
	ta, ok := addr.(*net.TCPAddr)
	if !ok {
		return 0, ""
	}
	ip4 := ta.IP.To4()
	if ip4 == nil {
		return 0, ""
	}
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPidAll, 0)
	if size == 0 {
		return 0, ""
	}
	buf := make([]byte, size)
	r, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0, afInet, tcpTableOwnerPidAll, 0,
	)
	if r != 0 {
		return 0, ""
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if count == 0 {
		return 0, ""
	}
	rows := unsafe.Slice((*mibTcpRowOwnerPid)(unsafe.Pointer(&buf[4])), int(count))

	wantAddr := uint32(ip4[0]) | uint32(ip4[1])<<8 | uint32(ip4[2])<<16 | uint32(ip4[3])<<24
	wantPort := uint32(ta.Port)
	for i := range rows {
		row := &rows[i]
		if row.LocalAddr == wantAddr && uint32(ntohs(uint16(row.LocalPort))) == wantPort {
			pid := int(row.OwningPid)
			return pid, processName(pid)
		}
	}
	return 0, ""
}

func ntohs(v uint16) uint16 { return v<<8 | v>>8 }

// NameOf returns the image name for a process id, or "" if unavailable.
func NameOf(pid int) string { return processName(pid) }

func processName(pid int) string {
	if pid <= 0 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, syscall.MAX_LONG_PATH)
	size := uint32(len(buf))
	r, _, _ := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	full := syscall.UTF16ToString(buf[:size])
	return filepath.Base(full)
}
