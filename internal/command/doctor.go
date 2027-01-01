package command

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/releasechannel"
)

type doctorDependencies struct {
	executable func() (string, error)
	getenv     func(string) string
	diagnose   func() keystore.Diagnostic
}

type doctorOutput struct {
	Version         string              `json:"version"`
	Channel         string              `json:"channel"`
	Executable      string              `json:"executable"`
	ResolvedPath    string              `json:"resolvedPath"`
	PathCandidates  []string            `json:"pathCandidates"`
	SSH             bool                `json:"ssh"`
	CredentialStore keystore.Diagnostic `json:"credentialStore"`
	AccountVerified bool                `json:"accountVerified"`
	Guidance        []string            `json:"guidance"`
}

func runDoctor(args []string, stdout, stderr io.Writer, version string, channel releasechannel.Channel, deps doctorDependencies) int {
	if len(args) > 1 || (len(args) == 1 && args[0] != "--json") {
		fmt.Fprintln(stderr, "usage: c6s doctor [--json]")
		return 2
	}
	executable, err := deps.executable()
	if err != nil {
		fmt.Fprintln(stderr, "could not determine the running executable")
		return 1
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		resolved = executable
	}
	d := doctorOutput{
		Version: version, Channel: string(channel), Executable: executable, ResolvedPath: resolved,
		PathCandidates:  executableCandidates(deps.getenv("PATH"), channel.Executable()),
		SSH:             deps.getenv("SSH_CONNECTION") != "" || deps.getenv("SSH_TTY") != "",
		CredentialStore: deps.diagnose(),
		Guidance:        []string{"Diagnostic only: no credentials were read and no account, device or vault was verified."},
	}
	if d.CredentialStore.Backend == "linux_secret_service" {
		d.Guidance = append(d.Guidance, "Linux Secret Service stores software keys for this user. Local bus transfer uses the standard plain session; same-user processes and administrators are outside the isolation boundary. This diagnostic does not verify at-rest encryption or credential access.")
		switch d.CredentialStore.State {
		case "locked":
			d.Guidance = append(d.Guidance, "The default collection is locked in this execution context. The owner must unlock the existing keyring in this same login session before retrying; do not reset profiles or create replacement keys.")
		case "unlocked":
			d.Guidance = append(d.Guidance, "The default collection reports unlocked. Actual credential operations still decide access; the CLI does not prompt, unlock or create a keyring.")
		default:
			d.Guidance = append(d.Guidance, "Use the intended user's existing Unix session bus and persistent default keyring. A headless session without an available Secret Service cannot access credentials; no file fallback is enabled.")
		}
	} else if d.CredentialStore.Backend == "windows_credential_manager" {
		d.Guidance = append(d.Guidance, "Windows Credential Manager protects this user's data at rest. The exact credential operation decides access; session metadata does not prove account access, hardware protection or application isolation.")
	} else {
		switch d.CredentialStore.State {
		case "locked":
			d.Guidance = append(d.Guidance, "The default Keychain reports locked in this execution context. This is advisory metadata, not a credential-read result. Run whoami with the reviewed absolute CLI path to verify access without resetting state.")
		case "unlocked":
			d.Guidance = append(d.Guidance, "An unlocked Keychain does not prove item access. If access is denied, verify the signed CLI and item permissions; do not reset accounts or grant access to all applications.")
		default:
			d.Guidance = append(d.Guidance, "The default credential store could not be verified. Inspect local Keychain availability before retrying authentication; do not recreate credentials.")
		}
		if !d.CredentialStore.SessionKnown || !d.CredentialStore.GraphicalAccess {
			d.Guidance = append(d.Guidance, "Credential operations suppress authorization UI in non-graphical or unknown contexts. If the owner terminal works but a background caller fails, inspect that caller's execution context; do not repeat login or unlock in another terminal.")
		}
	}
	if len(d.PathCandidates) > 1 {
		d.Guidance = append(d.Guidance, "Multiple CLI paths exist; check the path chosen by the failing shell. Candidate binaries were not executed or trusted by this diagnostic.")
	}
	if len(args) == 1 {
		return encodeDeviceResult(stdout, stderr, d)
	}
	fmt.Fprintf(stdout, "c6s %s (%s)\nExecutable: %s\nResolved path: %s\nCredential store: %s\nSSH: %t\n", d.Version, d.Channel, d.Executable, d.ResolvedPath, d.CredentialStore.State, d.SSH)
	for _, candidate := range d.PathCandidates {
		fmt.Fprintf(stdout, "PATH candidate: %s\n", candidate)
	}
	for _, guidance := range d.Guidance {
		fmt.Fprintln(stdout, guidance)
	}
	return 0
}

// Discover paths only. Never execute an untrusted PATH candidate (even --version).
func executableCandidates(path, name string) []string {
	result := []string{}
	seen := map[string]bool{}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	for _, directory := range filepath.SplitList(path) {
		candidate, err := filepath.Abs(filepath.Join(directory, name))
		key := candidate
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if err != nil || seen[key] {
			continue
		}
		seen[key] = true
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
			result = append(result, candidate)
		}
	}
	return result
}
