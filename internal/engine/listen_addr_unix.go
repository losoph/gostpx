//go:build !windows

package engine

import (
	"errors"
	"syscall"
)

// IsAddressInUse reports whether err is an address-in-use bind error.
func IsAddressInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
