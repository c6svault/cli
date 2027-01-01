// Package privatefile provides bounded regular-file reads and no-clobber private
// publication. Callers must encrypt protected content before calling WriteNew.
package privatefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

var ErrUnsafe = errors.New("file could not be accessed safely")

// IsPrivate checks the OS permission boundary without reading content.
func IsPrivate(path string) bool {
	parents, err := HoldParents(path)
	if err != nil {
		return false
	}
	defer parents()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !privateInfo(info) {
		return false
	}
	f, err := openRegular(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return validateOpened(f, true) == nil
}

func Read(path string, maximum int64, private bool) ([]byte, error) {
	return readWithOpen(path, maximum, private, openRegular)
}

func readWithOpen(path string, maximum int64, private bool, open func(string) (*os.File, error)) ([]byte, error) {
	parents, err := HoldParents(path)
	if err != nil {
		return nil, ErrUnsafe
	}
	defer parents()
	before, err := os.Lstat(path)
	if maximum < 0 || err != nil || !before.Mode().IsRegular() || before.Size() > maximum || (private && !privateInfo(before)) {
		return nil, ErrUnsafe
	}
	f, err := open(path)
	if err != nil {
		return nil, ErrUnsafe
	}
	defer f.Close()
	if validateOpened(f, private) != nil {
		return nil, ErrUnsafe
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() != before.Size() || !opened.ModTime().Equal(before.ModTime()) {
		return nil, ErrUnsafe
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	after, statErr := f.Stat()
	current, pathErr := os.Lstat(path)
	if err != nil || statErr != nil || pathErr != nil || int64(len(data)) > maximum || int64(len(data)) != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() || !os.SameFile(before, current) || !current.Mode().IsRegular() {
		clear(data)
		return nil, ErrUnsafe
	}
	return data, nil
}

func WriteNew(path string, ciphertext []byte) error {
	if path == "" || path == "-" {
		return ErrUnsafe
	}
	parents, err := HoldParents(path)
	if err != nil {
		return ErrUnsafe
	}
	defer parents()
	f, err := CreateTemp(filepath.Dir(path), ".c6s-ciphertext-*")
	if err != nil {
		return ErrUnsafe
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if f.Chmod(0600) != nil {
		return ErrUnsafe
	}
	if _, err = f.Write(ciphertext); err != nil {
		return ErrUnsafe
	}
	if f.Sync() != nil || f.Close() != nil {
		return ErrUnsafe
	}
	if publishNew(f.Name(), path) != nil {
		return ErrUnsafe
	}
	return nil
}
