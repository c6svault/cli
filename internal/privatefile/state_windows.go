//go:build windows

package privatefile

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func privateInfo(os.FileInfo) bool { return true } // Windows modes are not DACLs.

func userSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, ErrUnsafe
	}
	return u.User.Sid, nil
}

func privateSecurity() (*windows.SecurityAttributes, error) {
	sid, err := userSID()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;OICI;FA;;;" + sid.String() + ")(A;OICI;FA;;;SY)")
	if err != nil {
		return nil, ErrUnsafe
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// Administrators/SYSTEM are outside the isolation boundary. Reject every other
// allowed principal and null/unknown ACL forms rather than trusting chmod bits.
func privateHandle(h windows.Handle) bool {
	sid, err := userSID()
	if err != nil {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || (!owner.Equals(sid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		return false
	}
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, uint32(i), &ace) != nil || ace == nil {
			return false
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		principal := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !principal.Equals(sid) && !principal.IsWellKnown(windows.WinLocalSystemSid) && !principal.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
			return false
		}
	}
	return true
}

func localPath(path string) (string, error) {
	if strings.IndexByte(path, 0) >= 0 || strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, "//") {
		return "", ErrUnsafe
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", ErrUnsafe
	}
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' || strings.Contains(path[2:], ":") {
		return "", ErrUnsafe
	}
	return filepath.Clean(path), nil
}

func directoryHandle(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, ErrUnsafe
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return 0, ErrUnsafe
	}
	return h, nil
}

// Omit FILE_SHARE_DELETE on each ancestor, fencing rename/reparse replacement
// for the lifetime of a sensitive read or publication.
func HoldParents(path string) (func(), error) {
	abs, err := localPath(path)
	if err != nil {
		return nil, err
	}
	var handles []windows.Handle
	closeAll := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}
	var paths []string
	for p := filepath.Dir(abs); ; p = filepath.Dir(p) {
		paths = append(paths, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for i := len(paths) - 1; i >= 0; i-- {
		h, err := directoryHandle(paths[i])
		if err != nil {
			closeAll()
			return nil, ErrUnsafe
		}
		handles = append(handles, h)
	}
	return closeAll, nil
}

func validateOpened(f *os.File, private bool) error {
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(h, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 || (private && !privateHandle(h)) {
		return ErrUnsafe
	}
	return nil
}

func openRegular(path string) (*os.File, error) {
	abs, err := localPath(path)
	if err != nil {
		return nil, err
	}
	p, _ := windows.UTF16PtrFromString(abs)
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), abs)
	if validateOpened(f, false) != nil {
		f.Close()
		return nil, ErrUnsafe
	}
	return f, nil
}

func DirectorySafe(path string, private bool) bool {
	abs, err := localPath(path)
	if err != nil {
		return false
	}
	parents, err := HoldParents(abs)
	if err != nil {
		return false
	}
	defer parents()
	h, err := directoryHandle(abs)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	return !private || privateHandle(h)
}

func MkdirAll(path string) error {
	abs, err := localPath(path)
	if err != nil {
		return err
	}
	if h, err := directoryHandle(abs); err == nil {
		defer windows.CloseHandle(h)
		parents, err := HoldParents(abs)
		if err != nil {
			return err
		}
		defer parents()
		if !privateHandle(h) {
			return ErrUnsafe
		}
		return nil
	}
	parent := filepath.Dir(abs)
	if _, err := os.Lstat(parent); os.IsNotExist(err) {
		if err = MkdirAll(parent); err != nil {
			return err
		}
	}
	parents, err := HoldParents(abs)
	if err != nil {
		return err
	}
	defer parents()
	sa, err := privateSecurity()
	if err != nil {
		return err
	}
	p, _ := windows.UTF16PtrFromString(abs)
	if err = windows.CreateDirectory(p, sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return err
	}
	if !DirectorySafe(abs, true) {
		return ErrUnsafe
	}
	return nil
}

func OpenPrivate(path string, flags int) (*os.File, error) {
	abs, err := localPath(path)
	if err != nil {
		return nil, err
	}
	parents, err := HoldParents(abs)
	if err != nil {
		return nil, err
	}
	defer parents()
	sa, err := privateSecurity()
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ | windows.READ_CONTROL)
	if flags&(os.O_WRONLY|os.O_RDWR) != 0 {
		access |= windows.GENERIC_WRITE
	}
	disposition := uint32(windows.OPEN_EXISTING)
	if flags&os.O_CREATE != 0 {
		disposition = windows.OPEN_ALWAYS
	}
	if flags&os.O_EXCL != 0 {
		disposition = windows.CREATE_NEW
	}
	if flags&os.O_TRUNC != 0 {
		return nil, ErrUnsafe
	}
	p, _ := windows.UTF16PtrFromString(abs)
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, sa, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), abs)
	if validateOpened(f, true) != nil {
		f.Close()
		return nil, ErrUnsafe
	}
	return f, nil
}

func randomName(pattern string) (string, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	return strings.ReplaceAll(pattern, "*", "") + hex.EncodeToString(entropy[:]), nil
}

func CreateTemp(dir, pattern string) (*os.File, error) {
	name, err := randomName(pattern)
	if err != nil {
		return nil, err
	}
	return OpenPrivate(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_RDWR)
}

func TempDir(pattern string) (string, error) {
	name, err := randomName(pattern)
	if err != nil {
		return "", err
	}
	path := filepath.Join(os.TempDir(), name)
	if err = MkdirAll(path); err != nil {
		return "", err
	}
	return path, nil
}

func move(source, target string, replace bool) error {
	parents, err := HoldParents(target)
	if err != nil {
		return err
	}
	defer parents()
	source, err = localPath(source)
	if err != nil {
		return err
	}
	target, err = localPath(target)
	if err != nil {
		return err
	}
	if !strings.EqualFold(filepath.Dir(source), filepath.Dir(target)) {
		return ErrUnsafe
	}
	if f, err := openRegular(source); err == nil {
		valid := validateOpened(f, true)
		f.Close()
		if valid != nil {
			return valid
		}
	} else {
		return err
	}
	if replace {
		if f, err := openRegular(target); err == nil {
			valid := validateOpened(f, true)
			f.Close()
			if valid != nil {
				return valid
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	from, _ := windows.UTF16PtrFromString(source)
	to, _ := windows.UTF16PtrFromString(target)
	return windows.MoveFileEx(from, to, flags)
}

func Replace(source, target string) error    { return move(source, target, true) }
func publishNew(source, target string) error { return move(source, target, false) }
