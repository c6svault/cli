package command

import (
	"time"

	"golang.org/x/sys/unix"
)

// Darwin waitid can report stopped processes even with WEXITED. Observe the
// unreaped child instead; neither stopped nor running processes are completion.
func waitApprovedProcessExit(pid int) error {
	for {
		info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil {
			return err
		}
		if info.Proc.P_stat == 5 {
			return nil
		} // SZOMB, from sys/proc.h.
		time.Sleep(approvedProcessPollInterval)
	}
}

func approvedProcessGroupAlive(pgid int) (bool, error) {
	members, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
	if err != nil {
		return false, err
	}
	for _, member := range members {
		if member.Proc.P_stat != 5 {
			return true, nil
		} // SZOMB.
	}
	return false, nil
}

// A failed process-info query (including an empty result/EIO) does not establish
// whether the original child still owns the numeric PID.
func approvedProcessObservationRetainsChild(error) bool { return false }
