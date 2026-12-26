//go:build !darwin

package netwatch

func newRouteSource() (routeSource, error) {
	return nil, nil
}
