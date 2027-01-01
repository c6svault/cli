package actionintent

import "strings"

// IsAbsolutePath validates signed path syntax independently of the approver OS.
// Execution additionally applies the requester's platform-specific admission.
func IsAbsolutePath(value string) bool {
	if value == "" || strings.IndexByte(value, 0) >= 0 {
		return false
	}
	if value[0] == '/' {
		return !strings.HasPrefix(value, "//")
	}
	if len(value) < 3 || !((value[0] >= 'a' && value[0] <= 'z') || (value[0] >= 'A' && value[0] <= 'Z')) || value[1] != ':' || (value[2] != '\\' && value[2] != '/') {
		return false
	}
	return !strings.ContainsAny(value[2:], `:"<>|?*`) && !strings.ContainsAny(value, "\r\n\t")
}

func IsWindowsPath(value string) bool {
	return len(value) >= 3 && value[1] == ':' && IsAbsolutePath(value)
}
