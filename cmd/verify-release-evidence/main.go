// Command verify-release-evidence checks a release directory against independently
// supplied source identity without executing any release artifact.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/c6svault/cli/internal/releaseevidence"
)

const failureMessage = "release evidence verification failed"

type verifier func(string, releaseevidence.Expected) error

func run(args []string, stdout, stderr io.Writer, verify verifier) int {
	flags := flag.NewFlagSet("verify-release-evidence", flag.ContinueOnError)
	// Flag errors can contain caller-controlled values and filesystem paths.
	// The command's public error boundary deliberately discards those details.
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	version := flags.String("version", "", "expected release version")
	commit := flags.String("commit", "", "expected source commit")
	sourceDirectory := flags.String("source-dir", ".", "trusted source directory")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 ||
		*version == "" || *commit == "" || *sourceDirectory == "" || flags.Arg(0) == "" {
		_, _ = fmt.Fprintln(stderr, failureMessage)
		return 2
	}
	if err := verify(flags.Arg(0), releaseevidence.Expected{
		Version:         *version,
		Commit:          *commit,
		SourceDirectory: *sourceDirectory,
	}); err != nil {
		_, _ = fmt.Fprintln(stderr, failureMessage)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "c6s CLI release evidence verified")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, releaseevidence.Verify))
}
