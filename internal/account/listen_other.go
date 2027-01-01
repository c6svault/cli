//go:build !windows

package account

import "net"

func listenLoopback(network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}
