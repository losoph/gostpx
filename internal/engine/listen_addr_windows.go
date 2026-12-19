//go:build windows

package engine

import (
	"errors"
	"syscall"
)

// wsaAddrInUse is WinSock's WSAEADDRINUSE. Go does not map WinSock bind errors
// onto syscall.EADDRINUSE, and on Windows that constant is an invented value
// (APPLICATION_ERROR + 2), so errors.Is(err, syscall.EADDRINUSE) is false here.
const wsaAddrInUse = syscall.Errno(10048)

// IsAddressInUse reports whether err is an address-in-use bind error.
func IsAddressInUse(err error) bool {
	return errors.Is(err, wsaAddrInUse) || errors.Is(err, syscall.EADDRINUSE)
}
