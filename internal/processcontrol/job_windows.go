//go:build windows

// Package processcontrol owns Windows child lifetime without a post-start
// assignment race. Job handles never reach children and breakaway is disabled.
package processcontrol

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const jobListAttribute = 0x0002000d // PROC_THREAD_ATTRIBUTE_JOB_LIST (Windows 10).

type childIO struct {
	handles []windows.Handle
	files   []*os.File
	readers []*os.File
	writers []io.Writer
}

func (p *childIO) duplicate(file *os.File) (windows.Handle, error) {
	var h windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(file.Fd()), windows.CurrentProcess(), &h, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return 0, err
	}
	p.handles = append(p.handles, h)
	return h, nil
}

func (p *childIO) output(destination io.Writer) (windows.Handle, error) {
	if f, ok := destination.(*os.File); ok {
		return p.duplicate(f)
	}
	if destination == nil {
		f, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return 0, err
		}
		p.files = append(p.files, f)
		return p.duplicate(f)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	p.readers = append(p.readers, r)
	p.writers = append(p.writers, destination)
	p.files = append(p.files, w)
	return p.duplicate(w)
}

func (p *childIO) input(source io.Reader) (windows.Handle, error) {
	if f, ok := source.(*os.File); ok {
		return p.duplicate(f)
	}
	// CLI wrappers and approved execution have no streaming stdin contract.
	if source != nil {
		return 0, errors.New("streamed Windows child input is unsupported")
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		return 0, err
	}
	p.files = append(p.files, f)
	return p.duplicate(f)
}

func (p *childIO) closeChild() {
	for _, h := range p.handles {
		_ = windows.CloseHandle(h)
	}
	p.handles = nil
	for _, f := range p.files {
		_ = f.Close()
	}
	p.files = nil
}
func (p *childIO) close() {
	p.closeChild()
	for _, f := range p.readers {
		_ = f.Close()
	}
}
func (p *childIO) copy() <-chan error {
	done := make(chan error, 1)
	results := make(chan error, len(p.readers))
	for i, r := range p.readers {
		destination := p.writers[i]
		go func() { defer r.Close(); _, err := io.Copy(destination, r); results <- err }()
	}
	go func() {
		var err error
		for range p.readers {
			err = errors.Join(err, <-results)
		}
		done <- err
	}()
	return done
}

func environmentBlock(entries []string) ([]uint16, error) {
	values := make(map[string]string, len(entries))
	for _, entry := range entries {
		if strings.IndexByte(entry, 0) >= 0 {
			return nil, errors.New("invalid child environment")
		}
		index := strings.IndexByte(entry, '=')
		if index == 0 {
			index = strings.IndexByte(entry[1:], '=') + 1
		}
		if index < 1 {
			return nil, errors.New("invalid child environment")
		}
		values[strings.ToUpper(entry[:index])] = entry
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var block []uint16
	for _, key := range keys {
		value, err := windows.UTF16FromString(values[key])
		if err != nil {
			return nil, errors.New("invalid child environment")
		}
		block = append(block, value...)
	}
	block = append(block, 0)
	if len(block) == 1 {
		block = append(block, 0)
	}
	return block, nil
}

// RunJob creates the process atomically in its job. cooperative is reserved for
// the pinned c6s wrapper, which understands the inherited cancellation pipe.
func RunJob(ctx context.Context, command *exec.Cmd, grace time.Duration, cooperative bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return errors.New("create child lifetime job")
	}
	defer windows.CloseHandle(job)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return errors.New("configure child lifetime job")
	}
	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return errors.New("prepare child lifetime attributes")
	}
	defer attrs.Delete()
	if err = attrs.Update(jobListAttribute, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return errors.New("enroll child lifetime job")
	}
	streams := &childIO{}
	defer streams.close()
	input, err := streams.input(command.Stdin)
	if err != nil {
		return err
	}
	output, err := streams.output(command.Stdout)
	if err != nil {
		return err
	}
	stderr := output
	if command.Stdout == nil || reflect.TypeOf(command.Stdout) != reflect.TypeOf(command.Stderr) || !reflect.TypeOf(command.Stdout).Comparable() || command.Stdout != command.Stderr {
		stderr, err = streams.output(command.Stderr)
		if err != nil {
			return err
		}
	}
	var cancellation windows.Handle
	entries := command.Environ()
	if cooperative {
		var read windows.Handle
		sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), InheritHandle: 1}
		if err = windows.CreatePipe(&read, &cancellation, &sa, 0); err != nil {
			return errors.New("prepare child cancellation")
		}
		defer windows.CloseHandle(cancellation)
		streams.handles = append(streams.handles, read)
		if windows.SetHandleInformation(cancellation, windows.HANDLE_FLAG_INHERIT, 0) != nil {
			return errors.New("protect child cancellation")
		}
		filtered := make([]string, 0, len(entries)+1)
		for _, entry := range entries {
			name, _, _ := strings.Cut(entry, "=")
			if !strings.EqualFold(name, cancelEnvironment) {
				filtered = append(filtered, entry)
			}
		}
		entries = append(filtered, cancelEnvironment+"="+strconv.FormatUint(uint64(read), 10))
	}
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&streams.handles[0]), uintptr(len(streams.handles))*unsafe.Sizeof(streams.handles[0])); err != nil {
		return errors.New("protect inherited child handles")
	}
	args := command.Args
	if len(args) == 0 {
		args = []string{command.Path}
	}
	line := windows.ComposeCommandLine(args)
	lineUTF16, err := windows.UTF16FromString(line)
	if err != nil || len(lineUTF16) > 32767 {
		return errors.New("child command exceeds Windows limit")
	}
	application, err := windows.UTF16PtrFromString(command.Path)
	if err != nil {
		return errors.New("invalid child executable")
	}
	cmdline := &lineUTF16[0]
	var directory *uint16
	if command.Dir != "" {
		directory, err = windows.UTF16PtrFromString(command.Dir)
		if err != nil {
			return errors.New("invalid child directory")
		}
	}
	env, err := environmentBlock(entries)
	if err != nil {
		return err
	}
	defer clear(env)
	startup := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	startup.StdInput = input
	startup.StdOutput = output
	startup.StdErr = stderr
	startup.ShowWindow = windows.SW_HIDE
	var info windows.ProcessInformation
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = windows.CreateProcess(application, cmdline, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW, &env[0], directory, &startup.StartupInfo, &info); err != nil {
		return errors.New("start child in lifetime job")
	}
	runtime.KeepAlive(streams.handles)
	runtime.KeepAlive(startup)
	runtime.KeepAlive(env)
	_ = windows.CloseHandle(info.Thread)
	process, err := os.FindProcess(int(info.ProcessId))
	_ = windows.CloseHandle(info.Process)
	if err != nil {
		_ = windows.TerminateJobObject(job, 1)
		return &StartedError{Err: errors.New("observe child lifetime")}
	}
	command.Process = process
	streams.closeChild()
	copyDone := streams.copy()
	done := make(chan error, 1)
	go func() {
		state, err := process.Wait()
		command.ProcessState = state
		if err == nil && !state.Success() {
			err = &exec.ExitError{ProcessState: state}
		}
		done <- err
	}()
	var result error
	select {
	case result = <-done:
	case <-ctx.Done():
		if cooperative && cancellation != 0 {
			var count uint32
			_ = windows.WriteFile(cancellation, []byte{1}, &count, nil)
		}
		if !cooperative {
			grace = 0
		}
		timer := time.NewTimer(grace)
		select {
		case <-done:
		case <-timer.C:
			if windows.TerminateJobObject(job, 1) != nil {
				result = errors.New("child job termination failed")
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				result = errors.Join(result, errors.New("child termination could not be confirmed"))
			}
		}
		timer.Stop()
		result = errors.Join(ctx.Err(), result)
	}
	// End every descendant even if the leader exited normally or before cancel.
	if err = windows.TerminateJobObject(job, 1); err != nil {
		result = errors.Join(result, errors.New("descendant termination failed"))
	}
	result = errors.Join(result, waitEmptyJob(job))
	select {
	case copyErr := <-copyDone:
		if result == nil {
			result = copyErr
		}
	case <-time.After(time.Second):
		streams.close()
		select {
		case copyErr := <-copyDone:
			result = errors.Join(result, copyErr, errors.New("child output exceeded cleanup deadline"))
		case <-time.After(time.Second):
			result = errors.Join(result, errors.New("child output cleanup could not be confirmed"))
		}
	}
	return result
}

// Confirm all descendants released their handles before attachment removal.
// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION has four LARGE_INTEGERs and four DWORDs.
func waitEmptyJob(job windows.Handle) error {
	var info struct {
		Times                                                            [4]int64
		PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses uint32
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil) != nil {
			return errors.New("descendant termination could not be observed")
		}
		if info.ActiveProcesses == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("descendant termination could not be confirmed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
