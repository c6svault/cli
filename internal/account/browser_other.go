//go:build !windows

package account

import "errors"

func openWindowsBrowser(string) error {
	return errors.New("automatic browser opening is unsupported on this platform")
}
