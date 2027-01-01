//go:build linux

package rootlessresult

import (
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

// linuxPairStore is an unlinked candidate for a separately qualified Linux
// agent principal. It accepts an already opened, dedicated private directory;
// it neither discovers owner storage nor establishes principal isolation.
// Storage rollback or a compromised same-principal process is out of scope.
type linuxPairStore struct {
	dir                       int
	uid                       uint32
	mu                        sync.Mutex
	locked, pending, readback bool
}

const (
	pairLockFile  = "pair.lock"
	pairLatchFile = "pair.uncertain"
	pairDataFile  = "pair.record"
	pairTempFile  = "pair.pending"
)

func newLinuxPairStore(dir *os.File) (*linuxPairStore, error) {
	if dir == nil {
		return nil, errDenied
	}
	fd, err := unix.FcntlInt(dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, errDenied
	}
	s := &linuxPairStore{dir: fd, uid: uint32(os.Geteuid())}
	if !s.privateDirectory() {
		_ = unix.Close(fd)
		return nil, errDenied
	}
	return s, nil
}

func (s *linuxPairStore) privateDirectory() bool {
	var st unix.Stat_t
	return s.dir >= 0 && unix.Fstat(s.dir, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&07777 == 0700 && st.Uid == s.uid
}

func (s *linuxPairStore) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir < 0 {
		return errDenied
	}
	fd := s.dir
	s.dir = -1
	if unix.Close(fd) != nil {
		return errDenied
	}
	return nil
}

func (s *linuxPairStore) open(name string, flags int) (int, error) {
	fd, err := unix.Openat(s.dir, name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != s.uid || st.Nlink != 1 {
		_ = unix.Close(fd)
		return -1, errDenied
	}
	return fd, nil
}

func (s *linuxPairStore) lockPairing() (func(), error) {
	s.mu.Lock()
	if !s.privateDirectory() {
		s.mu.Unlock()
		return nil, errDenied
	}
	fd, err := s.open(pairLockFile, unix.O_RDWR|unix.O_CREAT)
	if err != nil {
		s.mu.Unlock()
		return nil, errDenied
	}
	if unix.Flock(fd, unix.LOCK_EX) != nil {
		_ = unix.Close(fd)
		s.mu.Unlock()
		return nil, errDenied
	}
	s.locked = true
	s.pending = false
	s.readback = false
	var once sync.Once
	return func() {
		once.Do(func() {
			s.locked = false
			s.pending = false
			s.readback = false
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			s.mu.Unlock()
		})
	}, nil
}

// Absent is returned only on exact ENOENT under the verified directory.
func (s *linuxPairStore) exists(name string) (bool, error) {
	fd, err := s.open(name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err == unix.ENOENT {
		return false, nil
	}
	if err != nil {
		return false, errDenied
	}
	if unix.Close(fd) != nil {
		return false, errDenied
	}
	return true, nil
}

func (s *linuxPairStore) loadPairing() ([]byte, bool, error) {
	if !s.locked {
		return nil, false, errDenied
	}
	latch, err := s.exists(pairLatchFile)
	if err != nil || latch != s.pending {
		return nil, false, errDenied
	}
	fd, err := s.open(pairDataFile, unix.O_RDONLY|unix.O_NONBLOCK)
	if err == unix.ENOENT && !s.pending {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, errDenied
	}
	f := os.NewFile(uintptr(fd), pairDataFile)
	raw, readErr := io.ReadAll(io.LimitReader(f, pairRecordMax+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) == 0 || len(raw) > pairRecordMax {
		clear(raw)
		return nil, false, errDenied
	}
	s.readback = s.pending
	return raw, true, nil
}

func (s *linuxPairStore) latch() error {
	fd, err := s.open(pairLatchFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return errDenied
	}
	syncErr := unix.Fsync(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil || closeErr != nil || unix.Fsync(s.dir) != nil {
		return errDenied
	}
	return nil
}

func (s *linuxPairStore) savePairing(raw []byte) error {
	if !s.locked || s.pending || len(raw) == 0 || len(raw) > pairRecordMax || s.latch() != nil {
		return errDenied
	}
	// The latch is durable before any record mutation. Failure leaves it
	// present, and subsequent locks cannot read or repair uncertain state.
	fd, err := s.open(pairTempFile, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return errDenied
	}
	f := os.NewFile(uintptr(fd), pairTempFile)
	n, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil {
		return errDenied
	}
	if unix.Renameat(s.dir, pairTempFile, s.dir, pairDataFile) != nil || unix.Fsync(s.dir) != nil {
		return errDenied
	}
	s.pending = true
	s.readback = false
	return nil
}

func (s *linuxPairStore) acknowledgePairing() error {
	if !s.locked || !s.pending || !s.readback {
		return errDenied
	}
	// pairCustody has compared exact bytes before this call. An omitted
	// acknowledgement leaves a durable denial across lock/restart.
	if unix.Unlinkat(s.dir, pairLatchFile, 0) != nil {
		return errDenied
	}
	s.pending = false
	s.readback = false
	if unix.Fsync(s.dir) != nil {
		_ = s.quarantinePairing()
		return errDenied
	}
	return nil
}

func (s *linuxPairStore) quarantinePairing() error {
	if !s.locked {
		return errDenied
	}
	s.pending = false
	s.readback = false
	exists, err := s.exists(pairLatchFile)
	if err != nil {
		return errDenied
	}
	if !exists {
		return s.latch()
	}
	// Existing latch is denial-only; keep it and sync the directory.
	if unix.Fsync(s.dir) != nil {
		return errDenied
	}
	return nil
}
