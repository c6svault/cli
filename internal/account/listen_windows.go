//go:build windows

package account

import (
	"context"
	"golang.org/x/sys/windows"
	"net"
	"syscall"
)

func listenLoopback(network, address string) (net.Listener, error) {
	config := net.ListenConfig{Control: func(_, _ string, connection syscall.RawConn) error {
		var socketErr error
		if err := connection.Control(func(socket uintptr) {
			socketErr = windows.SetsockoptInt(windows.Handle(socket), windows.SOL_SOCKET, ^windows.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return socketErr
	}}
	return config.Listen(context.Background(), network, address)
}
