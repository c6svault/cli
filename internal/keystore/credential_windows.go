//go:build windows

package keystore

import (
	"crypto/sha256"
	"encoding/hex"
	"runtime"
	"unsafe"

	"github.com/c6svault/cli/internal/deviceidentity"
	"golang.org/x/sys/windows"
)

const maximumCredentialBlob = 2560

var (
	credentialDLL = windows.NewLazySystemDLL("advapi32.dll")
	credRead      = credentialDLL.NewProc("CredReadW")
	credWrite     = credentialDLL.NewProc("CredWriteW")
	credDelete    = credentialDLL.NewProc("CredDeleteW")
	credFree      = credentialDLL.NewProc("CredFree")
)

// Layout follows CREDENTIALW, including native pointer alignment on amd64/arm64.
type credential struct {
	Flags, Type             uint32
	TargetName, Comment     *uint16
	LastWritten             windows.Filetime
	BlobSize                uint32
	Blob                    *byte
	Persist, AttributeCount uint32
	Attributes              unsafe.Pointer
	TargetAlias, UserName   *uint16
}

type platformStore struct{ service string }

func (s platformStore) target(account string) *uint16 {
	digest := sha256.Sum256([]byte(s.service + "\x00" + account))
	return windows.StringToUTF16Ptr("c6s.cli.v1:" + hex.EncodeToString(digest[:]))
}

func credentialFailure(operation string, err error) error {
	code := "credential_store_unavailable"
	switch err {
	case windows.ERROR_ACCESS_DENIED:
		code = "credential_store_access_denied"
	case windows.ERROR_NO_SUCH_LOGON_SESSION:
		code = "credential_store_session_unavailable"
	case windows.ERROR_INVALID_DATA, windows.ERROR_INVALID_PARAMETER:
		code = "credential_store_invalid"
	}
	status, _ := err.(windows.Errno)
	return &AccessError{Operation: operation, Code: code, OSStatus: int32(status)}
}

func (s platformStore) Get(account string) ([]byte, error) {
	var entry *credential
	ok, _, err := credRead.Call(uintptr(unsafe.Pointer(s.target(account))), 1, 0, uintptr(unsafe.Pointer(&entry)))
	if ok == 0 {
		if err == windows.ERROR_NOT_FOUND {
			return nil, deviceidentity.ErrNotFound
		}
		return nil, credentialFailure("read", err)
	}
	if entry == nil {
		return nil, credentialFailure("read", windows.ERROR_INVALID_DATA)
	}
	defer credFree.Call(uintptr(unsafe.Pointer(entry)))
	if entry.Type != 1 || entry.BlobSize > maximumCredentialBlob || (entry.BlobSize > 0 && entry.Blob == nil) {
		return nil, credentialFailure("read", windows.ERROR_INVALID_DATA)
	}
	blob := unsafe.Slice(entry.Blob, int(entry.BlobSize))
	defer clear(blob)
	return append([]byte(nil), blob...), nil
}

func (s platformStore) Set(account string, value []byte) error {
	if len(value) > maximumCredentialBlob {
		return credentialFailure("write", windows.ERROR_INVALID_DATA)
	}
	entry := credential{Type: 1, TargetName: s.target(account), Persist: 2, BlobSize: uint32(len(value))}
	if len(value) > 0 {
		entry.Blob = &value[0]
	}
	ok, _, err := credWrite.Call(uintptr(unsafe.Pointer(&entry)), 0)
	runtime.KeepAlive(value)
	if ok == 0 {
		return credentialFailure("write", err)
	}
	return nil
}

func (s platformStore) Delete(account string) error {
	ok, _, err := credDelete.Call(uintptr(unsafe.Pointer(s.target(account))), 1, 0)
	if ok == 0 {
		if err == windows.ERROR_NOT_FOUND {
			return deviceidentity.ErrNotFound
		}
		return credentialFailure("delete", err)
	}
	return nil
}

func (platformStore) Protection() string { return "windows-credential-manager" }

// A Windows mutex is owned by an OS thread. Keep setup on that thread through
// release, so concurrent CLI starts cannot generate and interleave key pairs.
func (s platformStore) LockIdentity() (func(), error) {
	runtime.LockOSThread()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, credentialFailure("lock", err)
	}
	sid := u.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + sid + ")(A;;GA;;;SY)")
	if err != nil {
		runtime.UnlockOSThread()
		return nil, credentialFailure("lock", err)
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	digest := sha256.Sum256([]byte(s.service + "\x00" + sid))
	// Credential persistence crosses logon sessions; so does the user/channel lock.
	h, err := windows.CreateMutex(&sa, false, windows.StringToUTF16Ptr("Global\\c6s.identity."+hex.EncodeToString(digest[:])))
	// x/sys returns ERROR_ALREADY_EXISTS alongside the valid opened handle.
	if h == 0 || (err != nil && err != windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		runtime.UnlockOSThread()
		return nil, credentialFailure("lock", err)
	}
	result, err := windows.WaitForSingleObject(h, windows.INFINITE)
	if err != nil || (result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED) {
		windows.CloseHandle(h)
		runtime.UnlockOSThread()
		return nil, credentialFailure("lock", windows.ERROR_ACCESS_DENIED)
	}
	return func() { _ = windows.ReleaseMutex(h); _ = windows.CloseHandle(h); runtime.UnlockOSThread() }, nil
}

func Diagnose() Diagnostic {
	d := Diagnostic{Backend: "windows_credential_manager", State: "unknown"}
	token := windows.GetCurrentProcessToken()
	if _, err := token.GetTokenUser(); err == nil {
		d.SessionKnown = true
		d.State = "available"
	}
	return d
}

var _ deviceidentity.Store = platformStore{}
