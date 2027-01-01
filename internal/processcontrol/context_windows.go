//go:build windows

package processcontrol

import (
	"context"
	"os"
	"os/signal"
	"strconv"

	"golang.org/x/sys/windows"
)

const cancelEnvironment = "C6S_INTERNAL_CANCEL_PIPE"

func NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt)
	value := os.Getenv(cancelEnvironment)
	_ = os.Unsetenv(cancelEnvironment) // Never propagate the capability to approved children.
	h, err := strconv.ParseUint(value, 10, 64)
	if err != nil || h == 0 {
		return ctx, stop
	}
	handle := windows.Handle(h)
	typ, err := windows.GetFileType(handle)
	if err != nil || typ != windows.FILE_TYPE_PIPE {
		return ctx, stop
	}
	if windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, 0) != nil {
		stop()
		return ctx, stop
	}
	f := os.NewFile(uintptr(handle), "c6s-cancellation")
	go func() { defer f.Close(); var marker [1]byte; _, _ = f.Read(marker[:]); stop() }()
	return ctx, stop
}
