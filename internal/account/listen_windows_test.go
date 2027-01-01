//go:build windows

package account

import (
	"context"
	"golang.org/x/sys/windows"
	"net"
	"syscall"
	"testing"
)

func TestWindowsLoopbackCannotBeReboundWithReuseAddr(t *testing.T) {
	listener, err := listenLoopback("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	reuse := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var inner error
		err := c.Control(func(socket uintptr) {
			inner = windows.SetsockoptInt(windows.Handle(socket), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		})
		if err != nil {
			return err
		}
		return inner
	}}
	rebound, err := reuse.Listen(context.Background(), "tcp4", listener.Addr().String())
	if err == nil {
		rebound.Close()
		t.Fatal("callback port permitted a second reusable listener")
	}
}
