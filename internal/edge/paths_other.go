//go:build !linux

package edge

import (
	"errors"
	"net"
)

var errIdentityAbsent = errors.New("edge identity absent")

func readIdentityFile(string) ([]byte, error) {
	return nil, errors.New("edge requires Linux private volumes")
}
func siblingListener(net.Listener, string) (net.Listener, error) {
	return nil, errors.New("edge requires Linux private volumes")
}
func privateListener(string, socketPolicy) (net.Listener, error) {
	return nil, errors.New("edge requires Linux private volumes")
}
