package command

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func waitApprovedProcessExit(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func approvedProcessGroupAlive(pgid int) (bool, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		group, err := unix.Getpgid(pid)
		if errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return false, err
		}
		if group != pgid {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return false, err
		}
		// comm is parenthesized and can itself contain spaces or parentheses.
		tail := strings.LastIndexByte(string(data), ')')
		if tail < 0 {
			return false, errors.New("invalid process status")
		}
		fields := strings.Fields(string(data[tail+1:]))
		if len(fields) < 3 {
			return false, errors.New("invalid process status")
		}
		group, err = strconv.Atoi(fields[2])
		if err != nil {
			return false, errors.New("invalid process group")
		}
		if group == pgid && fields[0] != "Z" && fields[0] != "X" {
			return true, nil
		}
	}
	return false, nil
}

// These failures reject the observation without reaping the child. ECHILD is
// deliberately excluded: it no longer establishes ownership of the numeric PID.
func approvedProcessObservationRetainsChild(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOSYS)
}
