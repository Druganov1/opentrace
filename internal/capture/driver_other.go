//go:build !windows

package capture

import (
	"errors"

	"otrace/internal/engine"
)

// Driver is a placeholder so the shared command line compiles on non-Windows
// platforms; the WFP driver itself is Windows-only in M1.
type Driver struct{}

// NewDriver returns a backend that refuses to start off Windows.
func NewDriver(*engine.Engine, bool, []uint16, uint32, uint16) *Driver { return &Driver{} }

// Description implements Backend.
func (d *Driver) Description() string { return "driver (unsupported on this platform)" }

// Start always fails off Windows.
func (d *Driver) Start() error {
	return errors.New("the OpenTrace capture driver is Windows-only (M1); use -backend proxy")
}

// Stop is a no-op.
func (d *Driver) Stop() error { return nil }
