//go:build windows

package account

import "golang.org/x/sys/windows"

func openWindowsBrowser(value string) error {
	url, err := windows.UTF16PtrFromString(value)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), url, nil, nil, windows.SW_SHOWNORMAL)
}
