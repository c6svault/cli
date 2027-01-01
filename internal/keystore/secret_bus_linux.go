//go:build linux

package keystore

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

type localSecretBus struct {
	conn  *dbus.Conn
	owner string
}

func (b *localSecretBus) Close() error { return b.conn.Close() }
func (b *localSecretBus) Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	return b.conn.Object(b.owner, path).CallWithContext(ctx, method, dbus.FlagNoAutoStart, args...)
}

func localBusSocket(address string) (string, error) {
	if !strings.HasPrefix(address, "unix:") || strings.Contains(address, ";") {
		return "", linuxFailure("connect", "no_session")
	}
	values := map[string]string{}
	for _, field := range strings.Split(strings.TrimPrefix(address, "unix:"), ",") {
		key, encoded, ok := strings.Cut(field, "=")
		if !ok || (key != "path" && key != "abstract" && key != "guid") {
			return "", linuxFailure("connect", "no_session")
		}
		if _, exists := values[key]; exists {
			return "", linuxFailure("connect", "no_session")
		}
		value, err := dbus.UnescapeBusAddressValue(encoded)
		if err != nil || value == "" || strings.ContainsRune(value, 0) {
			return "", linuxFailure("connect", "no_session")
		}
		values[key] = value
	}
	path, abstract := values["path"], values["abstract"]
	if path != "" && abstract == "" && strings.HasPrefix(path, "/") {
		return path, nil
	}
	if abstract != "" && path == "" && !strings.HasPrefix(abstract, "@") {
		return "\x00" + abstract, nil
	}
	return "", linuxFailure("connect", "no_session")
}

func connectSecretService(ctx context.Context) (secretConnection, error) {
	// An absent address never causes discovery, autolaunch or a different session.
	path, err := localBusSocket(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if err != nil {
		return nil, err
	}
	socket, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, linuxFailure("connect", "no_session")
	}
	closeOnFailure := true
	defer func() {
		if closeOnFailure {
			socket.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if socket.SetDeadline(deadline) != nil {
			return nil, linuxFailure("connect", "no_session")
		}
	}
	unixSocket, ok := socket.(*net.UnixConn)
	if !ok {
		return nil, linuxFailure("connect", "no_session")
	}
	raw, err := unixSocket.SyscallConn()
	if err != nil {
		return nil, linuxFailure("connect", "no_session")
	}
	var peer *unix.Ucred
	var peerError error
	if err := raw.Control(func(fd uintptr) {
		peer, peerError = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || peerError != nil || peer == nil || peer.Uid != uint32(os.Geteuid()) {
		return nil, linuxFailure("connect", "access_denied")
	}
	conn, err := dbus.NewConn(socket, dbus.WithContext(ctx))
	if err != nil {
		return nil, linuxFailure("connect", "no_session")
	}
	if conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}) != nil || conn.Hello() != nil {
		conn.Close()
		return nil, linuxFailure("connect", "no_session")
	}
	var owner string
	err = conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", dbus.FlagNoAutoStart, secretServiceName).Store(&owner)
	if err != nil || !strings.HasPrefix(owner, ":") {
		conn.Close()
		return nil, linuxFailure("connect", "unavailable")
	}
	closeOnFailure = false
	return &localSecretBus{conn: conn, owner: owner}, nil
}
