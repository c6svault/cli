//go:build linux

package keystore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/releasechannel"
	"github.com/godbus/dbus/v5"
)

const fixtureCollection = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
const fixtureSession = dbus.ObjectPath("/org/freedesktop/secrets/session/test")

type fixtureSecretItem struct {
	attrs map[string]string
	value []byte
}

type fixtureSecretService struct {
	mu                           sync.Mutex
	items                        map[dbus.ObjectPath]fixtureSecretItem
	calls                        []string
	collection                   dbus.ObjectPath
	collectionLocked, itemLocked bool
	forcedItems                  []dbus.ObjectPath
	failureMethod                string
	failure                      error
	promptMethod                 string
	malformed                    func(*linuxSecret)
	closed                       int
}

func secretFixture(t *testing.T) (platformStore, *fixtureSecretService) {
	t.Helper()
	f := &fixtureSecretService{items: map[dbus.ObjectPath]fixtureSecretItem{}, collection: fixtureCollection}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s := platformStore{service: "synthetic.stable", lockDir: filepath.Join(dir, "locks"), connect: func(context.Context) (secretConnection, error) { return f, nil }}
	return s, f
}

func (f *fixtureSecretService) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return nil
}

func (f *fixtureSecretService) Call(_ context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method)
	if method == f.failureMethod {
		return &dbus.Call{Err: f.failure}
	}
	body := []any{}
	switch method {
	case secretServiceIF + ".ReadAlias":
		body = []any{f.collection}
	case "org.freedesktop.DBus.Properties.Get":
		body = []any{dbus.MakeVariant(f.collectionLocked)}
		if args[0] == secretItem {
			body = []any{dbus.MakeVariant(f.itemLocked)}
		}
	case secretCollection + ".SearchItems":
		paths := []dbus.ObjectPath{}
		for p, item := range f.items {
			if reflect.DeepEqual(item.attrs, args[0]) {
				paths = append(paths, p)
			}
		}
		if f.forcedItems != nil {
			paths = f.forcedItems
		}
		body = []any{paths}
	case secretServiceIF + ".OpenSession":
		if args[0] != "plain" {
			return &dbus.Call{Err: errors.New("unexpected algorithm")}
		}
		body = []any{dbus.MakeVariant(""), fixtureSession}
	case secretItem + ".GetSecret":
		secret := linuxSecret{fixtureSession, []byte{}, append([]byte(nil), f.items[path].value...), "application/octet-stream"}
		if f.malformed != nil {
			f.malformed(&secret)
		}
		body = []any{secret}
	case secretCollection + ".CreateItem":
		if method == f.promptMethod {
			return &dbus.Call{Body: []any{dbus.ObjectPath("/"), dbus.ObjectPath("/org/freedesktop/secrets/prompt/test")}}
		}
		properties := args[0].(map[string]dbus.Variant)
		attrs := properties[secretItem+".Attributes"].Value().(map[string]string)
		p := dbus.ObjectPath(string(f.collection) + "/" + attrs["target-sha256"])
		secret := args[1].(linuxSecret)
		if args[2] != false {
			return &dbus.Call{Err: errors.New("unexpected replace")}
		}
		f.items[p] = fixtureSecretItem{attrs, append([]byte(nil), secret.Value...)}
		body = []any{p, dbus.ObjectPath("/")}
	case secretItem + ".SetSecret":
		item := f.items[path]
		item.value = append([]byte(nil), args[0].(linuxSecret).Value...)
		f.items[path] = item
	case secretItem + ".Delete":
		if method == f.promptMethod {
			return &dbus.Call{Body: []any{dbus.ObjectPath("/org/freedesktop/secrets/prompt/test")}}
		}
		delete(f.items, path)
		body = []any{dbus.ObjectPath("/")}
	case secretSession + ".Close", "org.freedesktop.Secret.Prompt.Dismiss":
	default:
		return &dbus.Call{Err: errors.New("unexpected method")}
	}
	return &dbus.Call{Body: body}
}

func secretErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	var typed *AccessError
	if !errors.As(err, &typed) || typed.Code != "secret_service_"+code {
		t.Fatalf("expected %s credential failure, got %v", code, err)
	}
}

func TestLinuxSecretRoundTripIsolationAndLimits(t *testing.T) {
	s, f := secretFixture(t)
	other := s
	other.service = "synthetic.beta"
	if _, err := s.Get("synthetic-account"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("missing item was not missing")
	}
	value := []byte{0, 1, 2, 0xff, 0, '\n'}
	if err := s.Set("synthetic-account", value); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(value, []byte{0, 1, 2, 0xff, 0, '\n'}) {
		t.Fatal("input buffer modified")
	}
	if _, err := other.Get("synthetic-account"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("channel isolation failed")
	}
	if err := other.Set("synthetic-account", []byte("independent synthetic")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("synthetic-account")
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("binary round trip failed", err)
	}
	clear(got)
	for _, invalid := range [][]byte{nil, {}, make([]byte, maximumLinuxBlob+1)} {
		calls := len(f.calls)
		secretErrorCode(t, s.Set("synthetic-account", invalid), "invalid")
		if calls != len(f.calls) {
			t.Fatal("invalid input reached the service")
		}
	}
	got, err = s.Get("synthetic-account")
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("invalid update changed the previous value")
	}
	clear(got)
	if err := s.Set("synthetic-account", []byte("updated synthetic")); err != nil {
		t.Fatal(err)
	}
	got, err = other.Get("synthetic-account")
	if err != nil || string(got) != "independent synthetic" {
		t.Fatal("update crossed service namespace")
	}
	clear(got)
	if err := s.Delete("synthetic-account"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("synthetic-account"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("delete failed")
	}
	if err := s.Delete("synthetic-account"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("missing delete was not missing")
	}
	if s.Protection() != "linux-secret-service" {
		t.Fatal("wrong protection model")
	}
}

func TestLinuxSecretUnavailableOrAmbiguousIdentityNeverReplaced(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		setup      func(*fixtureSecretService)
	}{
		{"locked collection", "locked", func(f *fixtureSecretService) { f.collectionLocked = true }},
		{"missing collection", "missing_collection", func(f *fixtureSecretService) { f.collection = "/" }},
		{"ephemeral collection", "invalid", func(f *fixtureSecretService) { f.collection = "/org/freedesktop/secrets/collection/session" }},
		{"duplicate", "invalid", func(f *fixtureSecretService) {
			f.forcedItems = []dbus.ObjectPath{fixtureCollection + "/1", fixtureCollection + "/2"}
		}},
		{"outside collection", "invalid", func(f *fixtureSecretService) {
			f.forcedItems = []dbus.ObjectPath{"/org/freedesktop/secrets/collection/other/1"}
		}},
		{"locked item", "locked", func(f *fixtureSecretService) {
			f.forcedItems = []dbus.ObjectPath{fixtureCollection + "/1"}
			f.itemLocked = true
		}},
		{"denied", "access_denied", func(f *fixtureSecretService) {
			f.failureMethod = secretCollection + ".SearchItems"
			f.failure = dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []any{"synthetic-private-error-body"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := secretFixture(t)
			tc.setup(f)
			_, err := deviceidentity.NewService(s).Setup()
			secretErrorCode(t, err, tc.code)
			for _, method := range f.calls {
				if strings.Contains(method, "Create") || strings.Contains(method, "SetSecret") || strings.Contains(method, "GetSecret") || strings.Contains(method, "Unlock") {
					t.Fatal("failed store touched a protected value")
				}
			}
			if strings.Contains(err.Error(), "synthetic-private") {
				t.Fatal("raw error body escaped")
			}
		})
	}
}

func TestLinuxSecretMalformedReadAndPromptFailClosed(t *testing.T) {
	for _, mutate := range []func(*linuxSecret){
		func(s *linuxSecret) { s.Session = "/org/freedesktop/secrets/session/other" },
		func(s *linuxSecret) { s.Parameters = []byte{1} },
		func(s *linuxSecret) { s.Value = nil },
		func(s *linuxSecret) { s.Value = make([]byte, maximumLinuxBlob+1) },
	} {
		s, f := secretFixture(t)
		if err := s.Set("synthetic", []byte("synthetic value")); err != nil {
			t.Fatal(err)
		}
		f.malformed = mutate
		got, err := s.Get("synthetic")
		secretErrorCode(t, err, "invalid")
		if len(got) != 0 {
			t.Fatal("malformed credential returned bytes")
		}
	}
	for _, operation := range []string{"write", "delete"} {
		s, f := secretFixture(t)
		if operation == "delete" {
			if err := s.Set("synthetic", []byte("synthetic")); err != nil {
				t.Fatal(err)
			}
			f.promptMethod = secretItem + ".Delete"
		} else {
			f.promptMethod = secretCollection + ".CreateItem"
		}
		_, err := s.access(operation, "synthetic", []byte("synthetic"))
		secretErrorCode(t, err, "interaction_required")
		dismissed := false
		for _, method := range f.calls {
			if method == "org.freedesktop.Secret.Prompt.Dismiss" {
				dismissed = true
			}
			if method == "org.freedesktop.Secret.Prompt.Prompt" || strings.Contains(method, "Unlock") {
				t.Fatal("opened owner UI")
			}
		}
		if !dismissed {
			t.Fatal("prompt retained")
		}
	}
}

func TestLinuxSecretTreatsContentTypeAsAdvisory(t *testing.T) {
	s, f := secretFixture(t)
	value := []byte{0xff, 0, '\n', 1}
	if err := s.Set("synthetic", value); err != nil {
		t.Fatal(err)
	}
	f.malformed = func(s *linuxSecret) { s.ContentType = "text/plain" }
	got, err := s.Get("synthetic")
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("MIME hint changed binary credential", err)
	}
	clear(got)
}

func TestLinuxDiagnosticReadsOnlyCollectionMetadata(t *testing.T) {
	for _, locked := range []bool{false, true} {
		s, f := secretFixture(t)
		f.collectionLocked = locked
		d := diagnoseSecretService(s.connect)
		want := "unlocked"
		if locked {
			want = "locked"
		}
		if d.Backend != "linux_secret_service" || !d.SessionKnown || d.State != want || len(f.calls) != 2 || f.closed != 1 {
			t.Fatal("incorrect metadata diagnostic")
		}
		for _, method := range f.calls {
			if method != secretServiceIF+".ReadAlias" && method != "org.freedesktop.DBus.Properties.Get" {
				t.Fatal("diagnostic accessed credential state")
			}
		}
	}
	s, f := secretFixture(t)
	f.collection = "/"
	if d := diagnoseSecretService(s.connect); d.State != "missing" {
		t.Fatal("missing collection misclassified")
	}
}

func TestLinuxSecretNamespacesAndTransportErrorsAreValueFree(t *testing.T) {
	s, _ := secretFixture(t)
	seen := map[string]bool{}
	for _, channel := range []releasechannel.Channel{releasechannel.Stable, releasechannel.Beta, releasechannel.Dev} {
		s.service = channel.KeychainService(sessionService)
		for _, account := range []string{"synthetic-private-a", "synthetic-private-b"} {
			a := s.attributes(account)
			target := a["target-sha256"]
			if seen[target] || len(target) != 64 || strings.Contains(target, account) || a["application"] != "c6s-cli" {
				t.Fatal("namespace collision or disclosure")
			}
			seen[target] = true
		}
	}
	for _, err := range []error{context.DeadlineExceeded, dbus.NewError("org.freedesktop.Secret.Error.IsLocked", []any{"synthetic-private"}), dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied", Body: []any{"synthetic-private"}}} {
		if strings.Contains(linuxCallFailure("read", err).Error(), "synthetic-private") {
			t.Fatal("raw error body escaped")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	secretErrorCode(t, secretReply(ctx, "read", &dbus.Call{}), "timeout")
}

func TestLinuxLocalBusRejectsRemoteOrAmbiguousAddresses(t *testing.T) {
	for _, address := range []string{"", "autolaunch:", "tcp:host=localhost,port=123", "unix:path=relative", "unix:path=/tmp/a;unix:path=/tmp/b", "unix:path=/tmp/a,path=/tmp/b", "unix:path=/tmp/a,abstract=b", "unix:dir=/tmp", "unix:path=/tmp/%00", "unix:path=/tmp/%zz"} {
		if _, err := localBusSocket(address); err == nil {
			t.Fatal("accepted unsafe bus address")
		}
	}
	for address, expected := range map[string]string{"unix:path=/run/user/1000/bus,guid=abc": "/run/user/1000/bus", "unix:path=/tmp/a%2Cb": "/tmp/a,b", "unix:abstract=synthetic": "\x00synthetic"} {
		got, err := localBusSocket(address)
		if err != nil || got != expected {
			t.Fatal("valid local bus rejected", err)
		}
	}
}

func TestLinuxPrivateLocksExcludeOtherProcessesAndRejectUnsafeFiles(t *testing.T) {
	s, _ := secretFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	unlock, err := s.lock(ctx, "identity")
	if err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(context.Background(), 30*time.Millisecond)
	_, err = s.lock(short, "identity")
	stop()
	secretErrorCode(t, err, "timeout")
	otherUnlock, err := s.lock(ctx, "credentials")
	if err != nil {
		t.Fatal("credential operation deadlocked inside setup")
	}
	otherUnlock()
	unlock()
	unlock, err = s.lock(ctx, "identity")
	if err != nil {
		t.Fatal("released lock unavailable")
	}
	unlock()
	digest := sha256.Sum256([]byte(s.service + "\x00identity"))
	path := filepath.Join(s.lockDir, hex.EncodeToString(digest[:])+".lock")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "unrelated")
	if err := os.WriteFile(target, []byte("unchanged synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.lock(ctx, "identity"); err == nil {
		t.Fatal("followed symlink lock")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.lock(ctx, "identity"); err == nil {
		t.Fatal("accepted multiply linked lock")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "unchanged synthetic" {
		t.Fatal("unsafe lock changed other file")
	}
}

func TestLinuxLocksRejectWritableParentsBeforeCreatingState(t *testing.T) {
	s, _ := secretFixture(t)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0770); err != nil {
		t.Fatal(err)
	}
	s.lockDir = filepath.Join(parent, "missing", "locks")
	if _, err := s.LockIdentity(); err == nil {
		t.Fatal("accepted writable lock parent")
	}
	if _, err := os.Lstat(filepath.Join(parent, "missing")); !os.IsNotExist(err) {
		t.Fatal("created state under unsafe parent")
	}
	if err := os.Chmod(parent, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(t.TempDir(), alias); err != nil {
		t.Fatal(err)
	}
	s.lockDir = filepath.Join(alias, "locks")
	if _, err := s.LockIdentity(); err == nil {
		t.Fatal("followed symlink lock ancestor")
	}
}
