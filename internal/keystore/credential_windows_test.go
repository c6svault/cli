//go:build windows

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
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"golang.org/x/sys/windows"
)

func disposableStore(t *testing.T) platformStore {
	t.Helper()
	return platformStore{service: "c6s.disposable-windows-test:" + t.TempDir()}
}

func TestWindowsCredentialRoundTripAtomicLimitAndIsolation(t *testing.T) {
	s := disposableStore(t)
	other := disposableStore(t)
	defer s.Delete("synthetic")
	defer other.Delete("synthetic")
	if _, err := s.Get("synthetic"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("unexpected disposable credential")
	}
	if err := s.Set("synthetic", []byte("synthetic-original")); err != nil {
		t.Fatal(err)
	}
	if err := other.Set("synthetic", []byte("independent")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get("synthetic")
	if err != nil || !bytes.Equal(got, []byte("synthetic-original")) {
		t.Fatal("round trip failed", err)
	}
	clear(got)
	if err = s.Set("synthetic", make([]byte, maximumCredentialBlob+1)); err == nil {
		t.Fatal("accepted oversized credential")
	}
	got, err = s.Get("synthetic")
	if err != nil || !bytes.Equal(got, []byte("synthetic-original")) {
		t.Fatal("failed update changed credential")
	}
	clear(got)
	if err = s.Set("synthetic", []byte("synthetic-replacement")); err != nil {
		t.Fatal(err)
	}
	got, err = other.Get("synthetic")
	if err != nil || !bytes.Equal(got, []byte("independent")) {
		t.Fatal("namespace crossed")
	}
	clear(got)
	if err = s.Delete("synthetic"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Get("synthetic"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("delete failed")
	}
}

func TestWindowsSoftwareIdentityRestoreAndSign(t *testing.T) {
	s := disposableStore(t)
	defer s.Delete("device-encryption-v1")
	defer s.Delete("device-signing-v1")
	first, err := deviceidentity.NewService(s).Setup()
	if err != nil || !first.Created {
		t.Fatal("setup", err)
	}
	second, err := deviceidentity.NewService(s).Setup()
	if err != nil || second.Created || second.Identity != first.Identity || second.Identity.Protection != "windows-credential-manager" {
		t.Fatal("identity changed on reopen", err)
	}
	service := deviceidentity.NewService(s)
	pub, err := service.PublicIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ecdh.P256().NewPublicKey(pub.EncryptionPublicKey); err != nil {
		t.Fatal("agreement public key")
	}
	signature, err := service.Sign([]byte("disposable canonical transcript"))
	if err != nil || len(signature) != 64 {
		t.Fatal("sign", err)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), pub.SigningPublicKey)
	digest := sha256.Sum256([]byte("disposable canonical transcript"))
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Fatal("signature verification")
	}
	if err = s.Delete("device-signing-v1"); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Setup(); err == nil {
		t.Fatal("partial identity replaced")
	}
	if _, err = s.Get("device-signing-v1"); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("partial key created")
	}
}

func TestWindowsCredentialNamespaceAndDiagnosticAreValueFree(t *testing.T) {
	s := disposableStore(t)
	if bytes.Contains([]byte(windows.UTF16PtrToString(s.target("private-account-label"))), []byte("private-account-label")) {
		t.Fatal("target disclosed account")
	}
	for _, code := range []error{windows.ERROR_ACCESS_DENIED, windows.ERROR_NO_SUCH_LOGON_SESSION, windows.ERROR_INVALID_DATA} {
		err := credentialFailure("read", code)
		var typed *AccessError
		if !errors.As(err, &typed) || typed.Code == "" || typed.OSStatus == 0 {
			t.Fatal("untyped Windows error")
		}
	}
	if d := Diagnose(); d.Backend != "windows_credential_manager" || !d.SessionKnown {
		t.Fatal("session metadata unavailable")
	}
}

func TestWindowsCredentialProcessFixture(t *testing.T) {
	service := os.Getenv("C6S_DISPOSABLE_CREDENTIAL_SERVICE")
	if service == "" {
		return
	}
	result, err := deviceidentity.NewService(platformStore{service: service}).Setup()
	if err != nil {
		os.Exit(2)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

func TestWindowsConcurrentProcessesRestoreOneIdentity(t *testing.T) {
	s := disposableStore(t)
	defer s.Delete("device-encryption-v1")
	defer s.Delete("device-signing-v1")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	commands := make([]*exec.Cmd, 2)
	outputs := make([]bytes.Buffer, 2)
	for i := range commands {
		commands[i] = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsCredentialProcessFixture$")
		commands[i].Env = append(os.Environ(), "C6S_DISPOSABLE_CREDENTIAL_SERVICE="+s.service)
		commands[i].Stdout = &outputs[i]
		if err := commands[i].Start(); err != nil {
			t.Fatal(err)
		}
	}
	var first deviceidentity.SetupResult
	created := 0
	for i, command := range commands {
		if err := command.Wait(); err != nil {
			t.Fatal(err)
		}
		var result deviceidentity.SetupResult
		if json.Unmarshal(outputs[i].Bytes(), &result) != nil || !result.Configured {
			t.Fatal("invalid public fixture metadata")
		}
		if result.Created {
			created++
		}
		if i == 0 {
			first = result
		} else if result.Identity != first.Identity {
			t.Fatal("concurrent setup split identity keys")
		}
	}
	if created != 1 {
		t.Fatal("identity must be created exactly once")
	}
	restored, err := deviceidentity.NewService(s).Setup()
	if err != nil || restored.Created || restored.Identity != first.Identity {
		t.Fatal("process restart changed identity", err)
	}
}
