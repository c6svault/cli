//go:build windows

package privatefile

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func makePublicFixture(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// A directory junction needs no symlink privilege, so test real reparse rejection
// even on hosts without Developer Mode or administrator symlink creation.
func junctionFixture(t *testing.T, path, target string) {
	t.Helper()
	if os.Mkdir(path, 0700) != nil {
		t.Fatal("junction fixture")
	}
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	sub := windows.StringToUTF16(`\??\` + target)
	print := windows.StringToUTF16(target)
	data := make([]byte, 16+2*(len(sub)+len(print)))
	binary.LittleEndian.PutUint32(data, windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(data[4:], uint16(len(data)-8))
	binary.LittleEndian.PutUint16(data[10:], uint16((len(sub)-1)*2))
	binary.LittleEndian.PutUint16(data[12:], uint16(len(sub)*2))
	binary.LittleEndian.PutUint16(data[14:], uint16((len(print)-1)*2))
	for i, c := range append(sub, print...) {
		binary.LittleEndian.PutUint16(data[16+i*2:], c)
	}
	var returned uint32
	if err = windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &data[0], uint32(len(data)), nil, 0, &returned, nil); err != nil {
		t.Fatal("set junction", err)
	}
}

func TestWindowsPrivateACLPublicationReparseAndStreams(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := MkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "journal")
	original := []byte("synthetic ciphertext")
	if err := WriteNew(path, original); err != nil {
		t.Fatal(err)
	}
	if !IsPrivate(path) || !DirectorySafe(dir, true) {
		t.Fatal("new private ACL not applied")
	}
	if err := WriteNew(path, []byte("replacement")); err == nil {
		t.Fatal("clobbered journal")
	}
	data, err := Read(path, 100, true)
	if err != nil || !bytes.Equal(data, original) {
		t.Fatal("ciphertext publication")
	}
	if _, err = Read(path+":alternate", 100, false); err == nil {
		t.Fatal("accepted alternate stream")
	}
	makePublicFixture(t, path)
	if IsPrivate(path) {
		t.Fatal("accepted broad ACL")
	}
	if _, err = Read(path, 100, true); err == nil {
		t.Fatal("read broad private file")
	}
	if Replace(path, path+".new") == nil {
		t.Fatal("published public replacement")
	}
	alias := filepath.Join(t.TempDir(), "junction")
	junctionFixture(t, alias, dir)
	if DirectorySafe(alias, false) {
		t.Fatal("accepted reparse directory")
	}
	if _, err = Read(filepath.Join(alias, "journal"), 100, false); err == nil {
		t.Fatal("followed reparse ancestor")
	}
	if WriteNew(filepath.Join(alias, "new"), original) == nil {
		t.Fatal("published through reparse ancestor")
	}
	if MkdirAll(filepath.Join(alias, "subdir")) == nil {
		t.Fatal("created through reparse ancestor")
	}
}

func TestWindowsParentFenceAndFailurePreserveOldFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if MkdirAll(dir) != nil {
		t.Fatal("private fixture")
	}
	path := filepath.Join(dir, "state")
	if WriteNew(path, []byte("old")) != nil {
		t.Fatal("state fixture")
	}
	fence, err := HoldParents(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(dir, dir+".moved"); err == nil {
		fence()
		t.Fatal("held parent replaced")
	}
	fence()
	tmp, err := CreateTemp(dir, "update-")
	if err != nil {
		t.Fatal(err)
	}
	tmp.Write([]byte("new"))
	tmp.Sync()
	tmp.Close()
	defer os.Remove(tmp.Name())
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if Replace(tmp.Name(), path) == nil {
		windows.CloseHandle(h)
		t.Fatal("replaced locked state")
	}
	windows.CloseHandle(h)
	data, err := Read(path, 100, true)
	if err != nil || string(data) != "old" {
		t.Fatal("failed replacement changed old file")
	}
	if Replace(tmp.Name(), path) != nil {
		t.Fatal("unlocked replacement failed")
	}
	// Check the descriptor, not a synthesized Windows chmod permission.
	f, err := openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("DACL inheritance not protected")
	}
}
