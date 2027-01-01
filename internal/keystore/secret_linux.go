//go:build linux

package keystore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/godbus/dbus/v5"
)

const (
	secretServiceName = "org.freedesktop.secrets"
	secretServicePath = dbus.ObjectPath("/org/freedesktop/secrets")
	secretServiceIF   = "org.freedesktop.Secret.Service"
	secretCollection  = "org.freedesktop.Secret.Collection"
	secretItem        = "org.freedesktop.Secret.Item"
	secretSession     = "org.freedesktop.Secret.Session"
	secretTimeout     = 5 * time.Second
	maximumLinuxBlob  = 64 << 10
)

// Secret Service's standard plain session is confined to the UID-checked local
// Unix bus. It is not encrypted transport or an application isolation guarantee.
type linuxSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type secretConnection interface {
	Call(context.Context, dbus.ObjectPath, string, ...any) *dbus.Call
	Close() error
}

type platformStore struct {
	service string
	connect func(context.Context) (secretConnection, error)
	lockDir string // Tests may select a private disposable directory.
}

func linuxFailure(operation, code string) *AccessError {
	return &AccessError{Operation: operation, Code: "secret_service_" + code}
}

// Never include the bus address, account, service identifier or raw D-Bus body.
func linuxCallFailure(operation string, err error) error {
	var access *AccessError
	if errors.As(err, &access) {
		return &AccessError{Operation: operation, Code: access.Code}
	}
	code := "unavailable"
	var remote dbus.Error
	var remotePointer *dbus.Error
	if errors.As(err, &remotePointer) && remotePointer != nil {
		remote = *remotePointer
	} else {
		_ = errors.As(err, &remote)
	}
	switch remote.Name {
	case "org.freedesktop.Secret.Error.IsLocked":
		code = "locked"
	case "org.freedesktop.DBus.Error.AccessDenied", "org.freedesktop.DBus.Error.AuthFailed":
		code = "access_denied"
	case "org.freedesktop.Secret.Error.NoSession", "org.freedesktop.Secret.Error.NoSuchObject",
		"org.freedesktop.DBus.Error.UnknownObject", "org.freedesktop.DBus.Error.InvalidArgs":
		code = "invalid"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		code = "timeout"
	} else if errors.Is(err, os.ErrPermission) {
		code = "access_denied"
	}
	return linuxFailure(operation, code)
}

func secretReply(ctx context.Context, operation string, call *dbus.Call, outputs ...any) error {
	if ctx.Err() != nil {
		return linuxFailure(operation, "timeout")
	}
	if call == nil {
		return linuxFailure(operation, "invalid")
	}
	if call.Err != nil {
		return linuxCallFailure(operation, call.Err)
	}
	if err := call.Store(outputs...); err != nil {
		return linuxFailure(operation, "invalid")
	}
	return nil
}

func secretLocked(ctx context.Context, c secretConnection, path dbus.ObjectPath, iface, operation string) (bool, error) {
	var value dbus.Variant
	if err := secretReply(ctx, operation, c.Call(ctx, path, "org.freedesktop.DBus.Properties.Get", iface, "Locked"), &value); err != nil {
		return false, err
	}
	locked, ok := value.Value().(bool)
	if !ok {
		return false, linuxFailure(operation, "invalid")
	}
	return locked, nil
}

func defaultSecretCollection(ctx context.Context, c secretConnection, operation string) (dbus.ObjectPath, bool, error) {
	var path dbus.ObjectPath
	if err := secretReply(ctx, operation, c.Call(ctx, secretServicePath, secretServiceIF+".ReadAlias", "default"), &path); err != nil {
		return "", false, err
	}
	if path == "/" {
		return "", false, linuxFailure(operation, "missing_collection")
	}
	if !path.IsValid() || !strings.HasPrefix(string(path), string(secretServicePath)+"/collection/") ||
		path == "/org/freedesktop/secrets/collection/session" {
		return "", false, linuxFailure(operation, "invalid")
	}
	locked, err := secretLocked(ctx, c, path, secretCollection, operation)
	return path, locked, err
}

func (s platformStore) attributes(account string) map[string]string {
	digest := sha256.Sum256([]byte(s.service + "\x00" + account))
	return map[string]string{"application": "c6s-cli", "target-sha256": hex.EncodeToString(digest[:])}
}

func (s platformStore) connection(ctx context.Context) (secretConnection, error) {
	if s.connect != nil {
		return s.connect(ctx)
	}
	return connectSecretService(ctx)
}

func (s platformStore) Get(account string) ([]byte, error) { return s.access("read", account, nil) }
func (s platformStore) Set(account string, value []byte) error {
	_, err := s.access("write", account, value)
	return err
}
func (s platformStore) Delete(account string) error {
	_, err := s.access("delete", account, nil)
	return err
}

func (platformStore) Protection() string { return "linux-secret-service" }

func (s platformStore) access(operation, account string, value []byte) ([]byte, error) {
	if s.service == "" || account == "" || len(s.service) > 4096 || len(account) > 4096 ||
		strings.ContainsRune(s.service, 0) || strings.ContainsRune(account, 0) ||
		(operation == "write" && (len(value) == 0 || len(value) > maximumLinuxBlob)) {
		return nil, linuxFailure(operation, "invalid")
	}
	ctx, cancel := context.WithTimeout(context.Background(), secretTimeout)
	defer cancel()
	unlock, err := s.lock(ctx, "credentials")
	if err != nil {
		return nil, linuxCallFailure(operation, err)
	}
	defer unlock()
	c, err := s.connection(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, linuxFailure(operation, "timeout")
		}
		return nil, linuxCallFailure(operation, err)
	}
	defer c.Close()
	collection, locked, err := defaultSecretCollection(ctx, c, operation)
	if err != nil {
		return nil, err
	}
	if locked {
		return nil, linuxFailure(operation, "locked")
	}
	attrs := s.attributes(account)
	var items []dbus.ObjectPath
	if err := secretReply(ctx, operation, c.Call(ctx, collection, secretCollection+".SearchItems", attrs), &items); err != nil {
		return nil, err
	}
	if len(items) > 1 || (len(items) == 1 && (!items[0].IsValid() || !strings.HasPrefix(string(items[0]), string(collection)+"/"))) {
		return nil, linuxFailure(operation, "invalid")
	}
	if len(items) == 0 && operation != "write" {
		return nil, deviceidentity.ErrNotFound
	}
	if len(items) == 1 {
		locked, err := secretLocked(ctx, c, items[0], secretItem, operation)
		if err != nil {
			return nil, err
		}
		if locked {
			return nil, linuxFailure(operation, "locked")
		}
	}
	if operation == "delete" {
		var prompt dbus.ObjectPath
		if err := secretReply(ctx, operation, c.Call(ctx, items[0], secretItem+".Delete"), &prompt); err != nil {
			return nil, err
		}
		return nil, rejectSecretPrompt(ctx, c, prompt, operation)
	}

	var output dbus.Variant
	var session dbus.ObjectPath
	if err := secretReply(ctx, operation, c.Call(ctx, secretServicePath, secretServiceIF+".OpenSession", "plain", dbus.MakeVariant("")), &output, &session); err != nil {
		return nil, err
	}
	if output.Value() != "" || !session.IsValid() || !strings.HasPrefix(string(session), string(secretServicePath)+"/session/") {
		return nil, linuxFailure(operation, "invalid")
	}
	defer c.Call(ctx, session, secretSession+".Close")
	if operation == "read" {
		var secret linuxSecret
		call := c.Call(ctx, items[0], secretItem+".GetSecret", session)
		if err := secretReply(ctx, operation, call, &secret); err != nil {
			clear(secret.Value)
			return nil, err
		}
		defer clear(secret.Value)
		// GNOME Keyring may return text/plain even for an octet-stream secret.
		// The API value is always opaque bytes; never decode it from this hint.
		if secret.Session != session || len(secret.Parameters) != 0 ||
			len(secret.Value) == 0 || len(secret.Value) > maximumLinuxBlob {
			return nil, linuxFailure(operation, "invalid")
		}
		return append([]byte(nil), secret.Value...), nil
	}
	secret := linuxSecret{session, []byte{}, append([]byte(nil), value...), "application/octet-stream"}
	defer clear(secret.Value)
	if len(items) == 1 {
		return nil, secretReply(ctx, operation, c.Call(ctx, items[0], secretItem+".SetSecret", secret))
	}
	properties := map[string]dbus.Variant{
		secretItem + ".Label":      dbus.MakeVariant("c6s CLI credential"),
		secretItem + ".Attributes": dbus.MakeVariant(attrs),
	}
	var item, prompt dbus.ObjectPath
	if err := secretReply(ctx, operation, c.Call(ctx, collection, secretCollection+".CreateItem", properties, secret, false), &item, &prompt); err != nil {
		return nil, err
	}
	if err := rejectSecretPrompt(ctx, c, prompt, operation); err != nil {
		return nil, err
	}
	if !item.IsValid() || !strings.HasPrefix(string(item), string(collection)+"/") {
		return nil, linuxFailure(operation, "invalid")
	}
	return nil, nil
}

func rejectSecretPrompt(ctx context.Context, c secretConnection, prompt dbus.ObjectPath, operation string) error {
	if prompt == "/" {
		return nil
	}
	if !prompt.IsValid() || !strings.HasPrefix(string(prompt), string(secretServicePath)+"/prompt/") {
		return linuxFailure(operation, "invalid")
	}
	// Dismiss, never Prompt or Unlock. Closing our private bus also abandons it.
	c.Call(ctx, prompt, "org.freedesktop.Secret.Prompt.Dismiss")
	return linuxFailure(operation, "interaction_required")
}

func Diagnose() Diagnostic { return diagnoseSecretService(connectSecretService) }

func diagnoseSecretService(connect func(context.Context) (secretConnection, error)) Diagnostic {
	d := Diagnostic{Backend: "linux_secret_service", State: "unavailable"}
	ctx, cancel := context.WithTimeout(context.Background(), secretTimeout)
	defer cancel()
	c, err := connect(ctx)
	if err != nil {
		return d
	}
	defer c.Close()
	d.SessionKnown = true
	_, locked, err := defaultSecretCollection(ctx, c, "diagnose")
	if err != nil {
		var access *AccessError
		if errors.As(err, &access) && access.Code == "secret_service_missing_collection" {
			d.State = "missing"
		}
		return d
	}
	d.State = "unlocked"
	if locked {
		d.State = "locked"
	}
	return d
}

var _ deviceidentity.Store = platformStore{}
