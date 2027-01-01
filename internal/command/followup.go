package command

import (
	"runtime"
	"strings"
)

// profileCommand uses the resolved stable ID, never an alias or ambient default.
// Without an authenticated profile, do not offer an unbound executable retry.
// This binds account-scoped operations, not the shared channel-local vault.
func profileCommand(profileID string, args ...string) string {
	if strings.TrimSpace(profileID) == "" {
		return ""
	}
	words := []string{"c6s", "--profile", shellQuoteArgument(profileID)}
	for _, arg := range args {
		words = append(words, shellQuoteArgument(arg))
	}
	return strings.Join(words, " ")
}

func shellQuoteArgument(value string) string {
	if value != "" && strings.IndexFunc(value, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:-", r))
	}) == -1 {
		return value
	}
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(value, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
