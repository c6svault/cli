//go:build linux

package keystore

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
)

// Explicit opt-in; normal Linux CI never reads a real store. Every native test
// uses a unique synthetic namespace and deletes only its own exact entries.
func nativeSecretFixture(t *testing.T) platformStore {
	t.Helper()
	if os.Getenv("C6S_TEST_SECRET_SERVICE") != "1" {
		t.Skip("set C6S_TEST_SECRET_SERVICE=1 to test disposable entries in the current user's existing Secret Service")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return platformStore{service: "c6s.disposable-linux-test:" + dir, lockDir: filepath.Join(dir, "locks")}
}

func deleteNativeSynthetic(t *testing.T, s platformStore, accounts ...string) {
	t.Helper()
	for _, account := range accounts {
		if err := s.Delete(account); err != nil && !errors.Is(err, deviceidentity.ErrNotFound) {
			t.Error("disposable-entry cleanup failed", err)
		}
	}
}

func TestLinuxNativeSecretRoundTrip(t *testing.T) {
	s := nativeSecretFixture(t)
	other := nativeSecretFixture(t)
	defer deleteNativeSynthetic(t, s, "synthetic")
	defer deleteNativeSynthetic(t, other, "synthetic")
	if _, err := s.Get("synthetic"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("disposable namespace not empty", err)
	}
	value := []byte{0, 1, '\n', 0xff, 0}
	if err := s.Set("synthetic", value); err != nil {
		t.Fatal("native write failed", err)
	}
	got, err := s.Get("synthetic")
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("native binary read failed", err)
	}
	clear(got)
	if _, err := other.Get("synthetic"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("namespace isolation failed", err)
	}
	if err := s.Set("synthetic", make([]byte, maximumLinuxBlob+1)); err == nil {
		t.Fatal("accepted oversized replacement")
	}
	got, err = s.Get("synthetic")
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("invalid update changed stored bytes", err)
	}
	clear(got)
	if err := s.Set("synthetic", []byte("replacement synthetic")); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get("synthetic")
	if err != nil || string(got) != "replacement synthetic" {
		t.Fatal("native replacement failed", err)
	}
	clear(got)
	if err := s.Delete("synthetic"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("synthetic"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("native deletion failed", err)
	}
}

func TestLinuxNativeSoftwareIdentityRestoreAndSign(t *testing.T) {
	s := nativeSecretFixture(t)
	defer deleteNativeSynthetic(t, s, "device-encryption-v1", "device-signing-v1")
	service := deviceidentity.NewService(s)
	first, err := service.Setup()
	if err != nil || !first.Created {
		t.Fatal("native identity setup failed", err)
	}
	second, err := deviceidentity.NewService(s).Setup()
	if err != nil || second.Created || second.Identity != first.Identity || second.Identity.Protection != "linux-secret-service" {
		t.Fatal("native identity changed on reopen", err)
	}
	pub, err := service.PublicIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ecdh.P256().NewPublicKey(pub.EncryptionPublicKey); err != nil {
		t.Fatal("invalid agreement public key")
	}
	message := []byte("public synthetic Linux transcript")
	signature, err := service.Sign(message)
	if err != nil || len(signature) != 64 {
		t.Fatal("native signing failed", err)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), pub.SigningPublicKey)
	digest := sha256.Sum256(message)
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("independent signature verification failed")
	}
	if err := s.Delete("device-signing-v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Setup(); err == nil {
		t.Fatal("partial native identity replaced")
	}
	if _, err := s.Get("device-signing-v1"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("partial native key regenerated")
	}
}

func TestLinuxNativeCredentialProcessFixture(t *testing.T) {
	service := os.Getenv("C6S_DISPOSABLE_LINUX_SERVICE")
	if service == "" {
		return
	}
	if os.Getenv("C6S_TEST_SECRET_SERVICE") != "1" || !strings.HasPrefix(service, "c6s.disposable-linux-test:") {
		os.Exit(2)
	}
	s := platformStore{service: service, lockDir: os.Getenv("C6S_DISPOSABLE_LINUX_LOCKS")}
	result, err := deviceidentity.NewService(s).Setup()
	if err != nil {
		os.Exit(3)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(4)
	}
	os.Exit(0)
}

func TestLinuxNativeConcurrentProcessesRestoreOneIdentity(t *testing.T) {
	s := nativeSecretFixture(t)
	defer deleteNativeSynthetic(t, s, "device-encryption-v1", "device-signing-v1")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	commands := make([]*exec.Cmd, 3)
	outputs := make([]bytes.Buffer, len(commands))
	started := 0
	defer func() {
		for _, command := range commands[:started] {
			if command.ProcessState == nil {
				_ = command.Process.Kill()
				_ = command.Wait()
			}
		}
	}()
	for i := range commands {
		commands[i] = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLinuxNativeCredentialProcessFixture$")
		commands[i].Env = append(os.Environ(), "C6S_DISPOSABLE_LINUX_SERVICE="+s.service, "C6S_DISPOSABLE_LINUX_LOCKS="+s.lockDir)
		commands[i].Stdout = &outputs[i]
		if err := commands[i].Start(); err != nil {
			t.Fatal(err)
		}
		started++
	}
	var waitFailure error
	for _, command := range commands {
		waitFailure = errors.Join(waitFailure, command.Wait())
	}
	if waitFailure != nil {
		t.Fatal("native identity process failed", waitFailure)
	}
	created := 0
	var first deviceidentity.Identity
	for i := range commands {
		var result deviceidentity.SetupResult
		if json.Unmarshal(outputs[i].Bytes(), &result) != nil {
			t.Fatal("invalid synthetic process result")
		}
		if i == 0 {
			first = result.Identity
		} else if result.Identity != first {
			t.Fatal("concurrent processes observed different keys")
		}
		if result.Created {
			created++
		}
	}
	if created != 1 {
		t.Fatal("identity was generated more than once")
	}
}
