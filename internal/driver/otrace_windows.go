//go:build windows

// Package driver talks to the OpenTrace capture driver (otrace.sys) through its
// control device \\.\OTrace. It mirrors the layout in drivers/otrace/otrace.h.
package driver

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// DevicePath is the Win32 name of the driver's control device.
const DevicePath = `\\.\OTrace`

// ServiceName is the kernel service created by drivers/otrace/install.ps1.
const ServiceName = "otracedrv"

// Capture modes (must match OTRACE_MODE_* in otrace.h).
const (
	ModeObserve  = 0
	ModeRedirect = 1
)

const (
	fileDeviceUnknown = 0x00000022
	methodBuffered    = 0
	fileReadData      = 0x0001
	fileWriteData     = 0x0002
)

func ctlCode(deviceType, function, method, access uint32) uint32 {
	return (deviceType << 16) | (access << 14) | (function << 2) | method
}

var (
	IoctlGetInfo        = ctlCode(fileDeviceUnknown, 0x801, methodBuffered, fileReadData)
	IoctlGetFlow        = ctlCode(fileDeviceUnknown, 0x802, methodBuffered, fileReadData)
	IoctlSetMode        = ctlCode(fileDeviceUnknown, 0x803, methodBuffered, fileWriteData)
	IoctlSetRedirect    = ctlCode(fileDeviceUnknown, 0x804, methodBuffered, fileWriteData)
	IoctlGetOriginalDst = ctlCode(fileDeviceUnknown, 0x805, methodBuffered, fileReadData|fileWriteData)
)

// MaxRedirectPorts mirrors OTRACE_MAX_REDIRECT_PORTS.
const MaxRedirectPorts = 8

const (
	redirectConfigSize = 2 + 2 + 4 + 4 + 2 + MaxRedirectPorts*2 // 30
	dstQuerySize       = 2 + 2 + 16 + 1 + 3 + 2 + 16            // 42
)

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procCreateFileW     = kernel32.NewProc("CreateFileW")
	procDeviceIoControl = kernel32.NewProc("DeviceIoControl")
	procCloseHandle     = kernel32.NewProc("CloseHandle")
)

const (
	genericRead   = 0x80000000
	openExisting  = 3
	invalidHandle = ^uintptr(0)
)

// Info mirrors OTRACE_INFO.
type Info struct {
	DriverVersion      uint32
	Mode               uint32
	FlowCount          uint32
	QueueDrops         uint32
	RedirectPorts      uint32
	RedirectOps        uint32
	RedirectApplied    uint32
	RedirectFailed     uint32
	RedirectLastStatus uint32
	RedirectFailStage  uint32
}

// Flow mirrors OTRACE_FLOW.
type Flow struct {
	ID         uint64
	Timestamp  uint64
	ProcessID  uint32
	Family     uint16
	Protocol   uint8
	Direction  uint8
	LocalPort  uint16
	RemotePort uint16
	LocalAddr  [16]byte
	RemoteAddr [16]byte
}

const flowSize = 8 + 8 + 4 + 2 + 1 + 1 + 2 + 2 + 16 + 16

// LocalIP returns the local address as a net.IP.
func (f Flow) LocalIP() net.IP { return ipOf(f.Family, f.LocalAddr) }

// RemoteIP returns the remote address as a net.IP.
func (f Flow) RemoteIP() net.IP { return ipOf(f.Family, f.RemoteAddr) }

// ProtocolName returns "tcp" or "udp".
func (f Flow) ProtocolName() string {
	switch f.Protocol {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return fmt.Sprintf("ip/%d", f.Protocol)
}

func ipOf(family uint16, b [16]byte) net.IP {
	if family == 2 {
		return net.IPv4(b[0], b[1], b[2], b[3])
	}
	return net.IP(b[:])
}

func decodeFlow(b []byte) Flow {
	var f Flow
	f.ID = binary.LittleEndian.Uint64(b[0:])
	f.Timestamp = binary.LittleEndian.Uint64(b[8:])
	f.ProcessID = binary.LittleEndian.Uint32(b[16:])
	f.Family = binary.LittleEndian.Uint16(b[20:])
	f.Protocol = b[22]
	f.Direction = b[23]
	f.LocalPort = binary.LittleEndian.Uint16(b[24:])
	f.RemotePort = binary.LittleEndian.Uint16(b[26:])
	copy(f.LocalAddr[:], b[28:44])
	copy(f.RemoteAddr[:], b[44:60])
	return f
}

// Device is an open handle to the driver.
type Device struct {
	h syscall.Handle
}

// Open opens the control device. It fails with a clear message when the driver
// is not installed or not signed/loaded.
func Open() (*Device, error) {
	path, err := syscall.UTF16PtrFromString(DevicePath)
	if err != nil {
		return nil, err
	}
	h, _, errno := procCreateFileW.Call(
		uintptr(unsafe.Pointer(path)),
		genericRead|fileWriteData,
		0, 0, openExisting, 0, 0,
	)
	if h == invalidHandle {
		return nil, fmt.Errorf("open %s: %w (is the %q driver installed and signed?)",
			DevicePath, errno, ServiceName)
	}
	return &Device{h: syscall.Handle(h)}, nil
}

// Close releases the handle.
func (d *Device) Close() error {
	if d.h == 0 {
		return nil
	}
	procCloseHandle.Call(uintptr(d.h))
	d.h = 0
	return nil
}

func (d *Device) ioctl(code uint32, in, out []byte) (uint32, error) {
	var inPtr, outPtr uintptr
	if len(in) > 0 {
		inPtr = uintptr(unsafe.Pointer(&in[0]))
	}
	if len(out) > 0 {
		outPtr = uintptr(unsafe.Pointer(&out[0]))
	}
	var ret uint32
	r, _, errno := procDeviceIoControl.Call(
		uintptr(d.h), uintptr(code),
		inPtr, uintptr(len(in)),
		outPtr, uintptr(len(out)),
		uintptr(unsafe.Pointer(&ret)), 0,
	)
	if r == 0 {
		return 0, errno
	}
	return ret, nil
}

// Info returns driver status.
func (d *Device) Info() (Info, error) {
	out := make([]byte, 40)
	if _, err := d.ioctl(IoctlGetInfo, nil, out); err != nil {
		return Info{}, err
	}
	return Info{
		DriverVersion:      binary.LittleEndian.Uint32(out[0:]),
		Mode:               binary.LittleEndian.Uint32(out[4:]),
		FlowCount:          binary.LittleEndian.Uint32(out[8:]),
		QueueDrops:         binary.LittleEndian.Uint32(out[12:]),
		RedirectPorts:      binary.LittleEndian.Uint32(out[16:]),
		RedirectOps:        binary.LittleEndian.Uint32(out[20:]),
		RedirectApplied:    binary.LittleEndian.Uint32(out[24:]),
		RedirectFailed:     binary.LittleEndian.Uint32(out[28:]),
		RedirectLastStatus: binary.LittleEndian.Uint32(out[32:]),
		RedirectFailStage:  binary.LittleEndian.Uint32(out[36:]),
	}, nil
}

// ReadFlows dequeues up to max observed flows (possibly zero).
func (d *Device) ReadFlows(max int) ([]Flow, error) {
	if max <= 0 {
		max = 256
	}
	buf := make([]byte, max*flowSize)
	n, err := d.ioctl(IoctlGetFlow, nil, buf)
	if err != nil {
		return nil, err
	}
	count := int(n) / flowSize
	flows := make([]Flow, 0, count)
	for i := 0; i < count; i++ {
		flows = append(flows, decodeFlow(buf[i*flowSize:]))
	}
	return flows, nil
}

// SetMode switches the driver between observe and redirect.
func (d *Device) SetMode(mode uint32) error {
	in := make([]byte, 4)
	binary.LittleEndian.PutUint32(in, mode)
	_, err := d.ioctl(IoctlSetMode, in, nil)
	return err
}

// RedirectConfig mirrors OTRACE_REDIRECT_CONFIG.
type RedirectConfig struct {
	Enabled   bool
	TargetPID uint32
	FilterPID uint32 // 0 = every process
	LocalPort uint16 // engine loopback listener
	Ports     []uint16
}

// SetRedirect configures which TCP destination ports are handed to TargetPID.
// Passing Enabled=false disables redirection.
func (d *Device) SetRedirect(cfg RedirectConfig) error {
	buf := make([]byte, redirectConfigSize)
	if cfg.Enabled {
		buf[0] = 1
	}
	ports := cfg.Ports
	if len(ports) > MaxRedirectPorts {
		ports = ports[:MaxRedirectPorts]
	}
	binary.LittleEndian.PutUint16(buf[2:], uint16(len(ports)))
	binary.LittleEndian.PutUint32(buf[4:], cfg.TargetPID)
	binary.LittleEndian.PutUint32(buf[8:], cfg.FilterPID)
	binary.LittleEndian.PutUint16(buf[12:], cfg.LocalPort)
	for i, p := range ports {
		binary.LittleEndian.PutUint16(buf[14+i*2:], p)
	}
	_, err := d.ioctl(IoctlSetRedirect, buf, nil)
	return err
}

// DstQuery mirrors OTRACE_DST_QUERY.
type DstQuery struct {
	Family     uint16
	ClientPort uint16
	ClientAddr [16]byte
	Found      bool
	OrigPort   uint16
	OrigAddr   [16]byte
}

// OriginalDst asks the driver where the client behind (ClientAddr, ClientPort,
// Family) was really going before the connection was redirected.
func (d *Device) OriginalDst(q *DstQuery) error {
	buf := make([]byte, dstQuerySize)
	binary.LittleEndian.PutUint16(buf[0:], q.Family)
	binary.LittleEndian.PutUint16(buf[2:], q.ClientPort)
	copy(buf[4:20], q.ClientAddr[:])
	if _, err := d.ioctl(IoctlGetOriginalDst, buf, buf); err != nil {
		return err
	}
	q.Found = buf[20] != 0
	q.OrigPort = binary.LittleEndian.Uint16(buf[24:])
	copy(q.OrigAddr[:], buf[26:42])
	return nil
}
