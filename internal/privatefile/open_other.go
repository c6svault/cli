//go:build !darwin && !linux && !windows

package privatefile

import "os"

// Attachment upload is released on macOS/Linux. Fail closed on unsupported hosts.
func openRegular(string) (*os.File, error) { return nil, ErrUnsafe }
