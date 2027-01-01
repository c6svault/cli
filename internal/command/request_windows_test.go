//go:build windows

package command

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// Execute the real test binary instead of an implicit POSIX shell on Windows.
// Only synthetic inputs are read and stdout is checked through grant redaction.
func TestWindowsRequestFixture(t *testing.T) {
	if delay := os.Getenv("C6S_TEST_REQUEST_DELAY"); delay != "" {
		duration, err := time.ParseDuration(delay)
		if err != nil {
			os.Exit(5)
		}
		time.Sleep(duration)
		os.Exit(0)
	}
	if value := os.Getenv("SYNTHETIC_TOKEN"); value != "" {
		file := os.Getenv("SYNTHETIC_FILE")
		data, err := os.ReadFile(file)
		if err != nil {
			os.Exit(6)
		}
		fmt.Fprintln(os.Stdout, value)
		os.Stdout.Write(data)
		fmt.Fprintf(os.Stdout, "\n%s\n%s\n", os.Getenv("C6S_TEST_EXECUTION_CONTEXT"), file)
		os.Exit(7)
	}
	if value := os.Getenv("C6S_SYNTHETIC_SHORT"); value != "" {
		fmt.Fprintln(os.Stdout, value)
		os.Exit(0)
	}
}
