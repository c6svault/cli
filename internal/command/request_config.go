package command

import (
	"fmt"
	"github.com/c6svault/cli/internal/requestsettings"
	"io"
	"time"
)

func runRequestConfig(args []string, stdout, stderr io.Writer, path string) int {
	var approval, execution *time.Duration
	reset, machine := false, false
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		option := args[i]
		if seen[option] {
			fmt.Fprintln(stderr, "request config options must appear once")
			return 2
		}
		seen[option] = true
		switch option {
		case "--json":
			machine = true
		case "--reset":
			reset = true
		case "--approval-ttl", "--execution-ttl":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "timing option requires a duration")
				return 2
			}
			i++
			value, err := requestsettings.Parse(args[i])
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			if option == "--approval-ttl" {
				approval = &value
			} else {
				execution = &value
			}
		default:
			fmt.Fprintln(stderr, "usage: c6s request config [--approval-ttl <duration>] [--execution-ttl <duration>] [--reset] [--json]")
			return 2
		}
	}
	if reset && (approval != nil || execution != nil) {
		fmt.Fprintln(stderr, "--reset cannot be combined with timing options")
		return 2
	}
	var defaults requestsettings.Defaults
	var err error
	if reset || approval != nil || execution != nil {
		defaults, err = requestsettings.Update(path, approval, execution, reset)
	} else {
		defaults, err = requestsettings.Read(path)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if machine {
		return encodeDeviceResult(stdout, stderr, struct {
			ApprovalTTLSeconds  int64 `json:"approvalTTLSeconds"`
			ExecutionTTLSeconds int64 `json:"executionTTLSeconds"`
		}{int64(defaults.ApprovalTTL / time.Second), int64(defaults.ExecutionTTL / time.Second)})
	}
	fmt.Fprintf(stdout, "Approval window: %s\nExecution window: %s\n", defaults.ApprovalTTL, defaults.ExecutionTTL)
	return 0
}
