//go:build !windows

// Package driver talks to the OpenTrace capture driver. The driver is a
// Windows WFP component; other platforms are unsupported in M1.
package driver

import (
	"errors"
	"net"
)

// ErrUnsupported is returned on non-Windows platforms.
var ErrUnsupported = errors.New("the OpenTrace capture driver is Windows-only (M1)")

// ServiceName is the kernel service name used on Windows.
const ServiceName = "otracedrv"

// DevicePath is the Win32 device name used on Windows.
const DevicePath = `\\.\OTrace`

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

// LocalIP returns the local address as a net.IP.
func (f Flow) LocalIP() net.IP { return net.IP(f.LocalAddr[:]) }

// RemoteIP returns the remote address as a net.IP.
func (f Flow) RemoteIP() net.IP { return net.IP(f.RemoteAddr[:]) }

// ProtocolName returns the transport protocol name.
func (f Flow) ProtocolName() string {
	switch f.Protocol {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return "ip"
}

// Device is unavailable off Windows.
type Device struct{}

// Open always fails off Windows.
func Open() (*Device, error) { return nil, ErrUnsupported }

// Close is a no-op.
func (d *Device) Close() error { return nil }

// Info always fails off Windows.
func (d *Device) Info() (Info, error) { return Info{}, ErrUnsupported }

// ReadFlows always fails off Windows.
func (d *Device) ReadFlows(int) ([]Flow, error) { return nil, ErrUnsupported }

// SetMode always fails off Windows.
func (d *Device) SetMode(uint32) error { return ErrUnsupported }

// MaxRedirectPorts mirrors OTRACE_MAX_REDIRECT_PORTS.
const MaxRedirectPorts = 8

// RedirectConfig mirrors OTRACE_REDIRECT_CONFIG.
type RedirectConfig struct {
	Enabled   bool
	TargetPID uint32
	FilterPID uint32
	LocalPort uint16
	Ports     []uint16
}

// SetRedirect always fails off Windows.
func (d *Device) SetRedirect(RedirectConfig) error { return ErrUnsupported }

// DstQuery mirrors OTRACE_DST_QUERY.
type DstQuery struct {
	Family     uint16
	ClientPort uint16
	ClientAddr [16]byte
	Found      bool
	OrigPort   uint16
	OrigAddr   [16]byte
}

// OriginalDst always fails off Windows.
func (d *Device) OriginalDst(*DstQuery) error { return ErrUnsupported }

// Capture modes, mirrored for API compatibility.
const (
	ModeObserve  = 0
	ModeRedirect = 1
)
