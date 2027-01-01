//go:build darwin || linux

package command

import (
	"io"
	"os"
	"os/exec"
	"reflect"
	"time"
)

type approvedProcessOutput struct {
	readers      []*os.File
	writers      []*os.File
	destinations []io.Writer
	done         chan struct{}
	err          error
}

// Own the copy pipes so Cmd.Wait cannot reap the leader while descendants still
// hold stdout/stderr open. Cancellation can close reads without an unbounded EOF
// wait. As with os/exec, callers must not supply indefinitely blocking Writers.
func prepareApprovedProcessOutput(command *exec.Cmd) (*approvedProcessOutput, error) {
	output := &approvedProcessOutput{done: make(chan struct{})}
	stdout, stderr := command.Stdout, command.Stderr
	var err error
	command.Stdout, err = output.pipe(stdout)
	if err != nil {
		output.close()
		return nil, err
	}
	if stdout != nil && reflect.ValueOf(stdout).Comparable() && stdout == stderr {
		command.Stderr = command.Stdout
	} else {
		command.Stderr, err = output.pipe(stderr)
		if err != nil {
			output.close()
			return nil, err
		}
	}
	return output, nil
}

func (output *approvedProcessOutput) pipe(destination io.Writer) (io.Writer, error) {
	if destination == nil {
		return nil, nil
	}
	if _, ok := destination.(*os.File); ok {
		return destination, nil
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	output.readers = append(output.readers, reader)
	output.writers = append(output.writers, writer)
	output.destinations = append(output.destinations, destination)
	return writer, nil
}

func (output *approvedProcessOutput) start() {
	results := make(chan error, len(output.readers))
	for index, reader := range output.readers {
		_ = output.writers[index].Close()
		destination := output.destinations[index]
		go func() {
			defer reader.Close()
			_, err := io.Copy(destination, reader)
			results <- err
		}()
	}
	go func() {
		for range output.readers {
			if err := <-results; output.err == nil {
				output.err = err
			}
		}
		close(output.done)
	}()
}

func (output *approvedProcessOutput) close() {
	for _, writer := range output.writers {
		_ = writer.Close()
	}
	for _, reader := range output.readers {
		_ = reader.Close()
	}
}

func (output *approvedProcessOutput) finish() {
	timer := time.NewTimer(approvedProcessKillGrace)
	defer timer.Stop()
	select {
	case <-output.done:
	case <-timer.C:
		output.close()
		<-output.done
	}
}
