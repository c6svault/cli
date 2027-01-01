//go:build windows

package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"

	"github.com/c6svault/cli/internal/windowspackage"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return fail()
	}
	options := flag.NewFlagSet("c6s-install", flag.ContinueOnError)
	// Flag parsing never copies caller paths or values to error diagnostics.
	options.SetOutput(discard{})
	directory := options.String("directory", "", "per-user installation directory")
	source := options.String("package", "", "verified development package directory")
	manifestHash := options.String("manifest-sha256", "", "separately trusted manifest hash")
	executableHash := options.String("executable-sha256", "", "expected installed executable hash")
	if options.Parse(args[1:]) != nil || options.NArg() != 0 {
		return fail()
	}
	if *directory == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return fail()
		}
		*directory = filepath.Join(base, "Programs", "c6s-dev")
	}
	if args[0] == "uninstall" {
		if *source != "" || *manifestHash != "" || windowspackage.Uninstall(*directory, *executableHash) != nil {
			return fail()
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"channel": "dev", "uninstalled": true, "statePreserved": true})
		return 0
	}
	if (args[0] != "verify" && args[0] != "install") || *executableHash != "" {
		return fail()
	}
	verified, err := windowspackage.Verify(*source, *manifestHash)
	if err != nil {
		return fail()
	}
	if args[0] == "install" && windowspackage.Install(*directory, verified) != nil {
		return fail()
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"verified": true, "installed": args[0] == "install", "unsigned": true, "channel": "dev", "version": verified.Manifest.Version, "architecture": verified.Manifest.Architecture, "executableSHA256": windowspackage.Hash(verified.Executable)})
	return 0
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func fail() int {
	_, _ = os.Stderr.WriteString("c6s-install: package verification or per-user install failed; no account state was changed\n")
	return 1
}
