package main

import (
	"os"

	"github.com/c6svault/cli/internal/command"
	"github.com/c6svault/cli/internal/releasechannel"
)

var version = "dev"
var channel = "dev"

func main() {
	releaseChannel, err := releasechannel.Parse(channel)
	if err != nil {
		_, _ = os.Stderr.WriteString("c6s: invalid release channel\n")
		os.Exit(1)
	}
	os.Exit(command.RunWithInputForChannel(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, version, releaseChannel))
}
