//go:build darwin

package netwatch

import (
	"errors"

	"golang.org/x/sys/unix"
)

type darwinRouteSource struct {
	fd int
}

func newRouteSource() (routeSource, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	// 1s receive timeout lets routeLoop notice Close without a second wakeup fd.
	tv := unix.Timeval{Sec: 1}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &darwinRouteSource{fd: fd}, nil
}

func (s *darwinRouteSource) Read(buf []byte) (int, error) {
	return unix.Read(s.fd, buf)
}

func (s *darwinRouteSource) Close() error {
	return unix.Close(s.fd)
}

func (s *darwinRouteSource) TimedOut(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK)
}

func (s *darwinRouteSource) Interrupted(err error) bool {
	return errors.Is(err, unix.EINTR)
}
